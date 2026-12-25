//! Per-node Pod watch stream and deduplicating work queue.
use crate::{invalid, pod, Result};
use serde_json::Value;
use std::collections::{HashMap, HashSet, VecDeque};
use tokio::sync::mpsc;

trait ValueAt {
    fn at(&self, key: &str) -> &Value;
}
impl ValueAt for Value {
    fn at(&self, key: &str) -> &Value {
        self.get(key).unwrap_or(&Value::Null)
    }
}

/// One parsed API watch event or a relist request.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Message {
    Changed { uid: String, pod: Value },
    Deleted { uid: String },
    Bookmark(String),
    Relist,
}
/// Deduplicates Pod UID work while retaining the latest watch object for each UID.
#[derive(Default)]
pub(crate) struct WorkQueue {
    order: VecDeque<String>,
    queued: HashSet<String>,
    pods: HashMap<String, Option<Value>>,
}
impl WorkQueue {
    pub(crate) fn enqueue(&mut self, uid: &str, pod: Option<Value>) {
        if uid.is_empty() {
            return;
        }
        if self.queued.insert(uid.to_owned()) {
            self.order.push_back(uid.to_owned());
        }
        self.pods.insert(uid.to_owned(), pod);
    }
    pub(crate) fn drain(&mut self) -> Vec<(String, Option<Value>)> {
        self.queued.clear();
        let mut batch = Vec::new();
        while let Some(uid) = self.order.pop_front() {
            if let Some(pod) = self.pods.remove(&uid) {
                batch.push((uid, pod));
            }
        }
        batch
    }
    pub(crate) fn clear(&mut self) {
        self.order.clear();
        self.queued.clear();
        self.pods.clear();
    }
}
/// # Errors
fn node_uid(pod: &Value, node: &str) -> Result<String> {
    let name = pod::text(pod.at("spec"), "nodeName")?;
    if name != node {
        return Err(invalid("watch event contains foreign Pod"));
    }
    let uid = pod::text(pod.at("metadata"), "uid")?;
    if !pod::safe_component(uid) {
        return Err(invalid("invalid Pod UID in watch event"));
    }
    Ok(uid.to_owned())
}
/// # Errors
fn parse_changed(event: &Value, node: &str) -> Result<Option<Message>> {
    let object = event.at("object");
    let uid = node_uid(object, node)?;
    Ok(Some(Message::Changed {
        uid,
        pod: object.clone(),
    }))
}
/// # Errors
fn parse_deleted(event: &Value, node: &str) -> Result<Option<Message>> {
    Ok(Some(Message::Deleted {
        uid: node_uid(event.at("object"), node)?,
    }))
}
fn parse_bookmark(event: &Value) -> Option<Message> {
    event
        .at("object")
        .at("metadata")
        .at("resourceVersion")
        .as_str()
        .filter(|value| !value.is_empty())
        .map(|value| Message::Bookmark(value.to_owned()))
}
/// # Errors
fn parse_event(event: &Value, node: &str) -> Result<Option<Message>> {
    let kind = event.at("type").as_str().unwrap_or("");
    if kind == "ERROR" {
        return Ok(Some(Message::Relist));
    }
    if kind == "BOOKMARK" {
        return Ok(parse_bookmark(event));
    }
    if kind == "DELETED" {
        return parse_deleted(event, node);
    }
    if matches!(kind, "ADDED" | "MODIFIED") {
        return parse_changed(event, node);
    }
    Ok(None)
}
/// Parse one watch event line; foreign or malformed events trigger a safe relist.
///
/// # Errors
/// Returns validation errors for malformed JSON or foreign Pod events.
pub(crate) fn parse_message(line: &str, node: &str) -> Result<Option<Message>> {
    let line = line.trim();
    if line.is_empty() {
        return Ok(None);
    }
    let event: Value =
        serde_json::from_str(line).map_err(|_| invalid("invalid watch event JSON"))?;
    parse_event(&event, node)
}
fn watch_path(node: &str, revision: &str) -> String {
    format!(
        "api/v1/pods?watch=true&fieldSelector=spec.nodeName%3D{node}&resourceVersion={revision}&allowWatchBookmarks=true"
    )
}
async fn send_relist(tx: &mpsc::Sender<Message>) {
    let _send = tx.send(Message::Relist).await;
}
async fn open_watch(
    client: &reqwest::Client,
    endpoint: &reqwest::Url,
    node: &str,
    revision: &str,
) -> Option<reqwest::Response> {
    let url = endpoint.join(&watch_path(node, revision)).ok()?;
    let response = client.get(url).send().await.ok()?;
    response.status().is_success().then_some(response)
}
/// # Errors
fn drain_buffer(buffer: &mut Vec<u8>, node: &str) -> Result<Vec<Message>> {
    let mut messages = Vec::new();
    while let Some(position) = buffer.iter().position(|byte| *byte == b'\n') {
        let line = String::from_utf8_lossy(buffer.get(..position).unwrap_or_default()).into_owned();
        buffer.drain(..=position);
        if let Some(message) = parse_message(&line, node)? {
            messages.push(message);
        }
    }
    Ok(messages)
}
/// # Errors
async fn send_message(tx: &mpsc::Sender<Message>, message: Message) -> Result<()> {
    tx.send(message)
        .await
        .map_err(|_| invalid("watch queue closed"))
}
/// # Errors
async fn stream_watch(
    response: &mut reqwest::Response,
    node: &str,
    tx: &mpsc::Sender<Message>,
) -> Result<()> {
    let mut buffer = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| invalid("watch stream interrupted"))?
    {
        buffer.extend_from_slice(&chunk);
        for message in drain_buffer(&mut buffer, node)? {
            send_message(tx, message).await?;
        }
    }
    Ok(())
}
/// Watch assigned Pods until disconnect, sending events to the reconciler queue.
pub(crate) async fn watch_pods(
    client: &reqwest::Client,
    endpoint: &reqwest::Url,
    node: &str,
    revision: &str,
    tx: &mpsc::Sender<Message>,
) {
    let Some(mut response) = open_watch(client, endpoint, node, revision).await else {
        send_relist(tx).await;
        return;
    };
    if stream_watch(&mut response, node, tx).await.is_err() {
        send_relist(tx).await;
        return;
    }
    send_relist(tx).await;
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    /// # Panics
    fn queue_deduplicates_and_keeps_latest_pod_or_tombstone() {
        let mut queue = WorkQueue::default();
        queue.enqueue("", Some(json!({})));
        queue.enqueue("a", Some(json!({"v": 1})));
        queue.enqueue("a", Some(json!({"v": 2})));
        queue.enqueue("b", None);
        let batch = queue.drain();
        assert_eq!(batch.len(), 2);
        assert!(batch
            .iter()
            .any(|(uid, pod)| uid == "a" && pod == &Some(json!({"v": 2}))));
        assert!(batch.iter().any(|(uid, pod)| uid == "b" && pod.is_none()));
        assert!(queue.drain().is_empty());
        queue.enqueue("c", None);
        queue.clear();
        assert!(queue.drain().is_empty());
    }

    #[test]
    /// # Panics
    fn parse_events_covers_changed_deleted_bookmark_error() {
        let changed = json!({"type":"ADDED","object":{"spec":{"nodeName":"worker"},"metadata":{"uid":"pod-uid"}}});
        assert!(matches!(
            parse_message(&changed.to_string(), "worker").unwrap(),
            Some(Message::Changed { uid, .. }) if uid == "pod-uid"
        ));
        let deleted = json!({"type":"DELETED","object":{"spec":{"nodeName":"worker"},"metadata":{"uid":"pod-uid"}}});
        assert_eq!(
            parse_message(&deleted.to_string(), "worker").unwrap(),
            Some(Message::Deleted {
                uid: "pod-uid".into()
            })
        );
        let bookmark = json!({"type":"BOOKMARK","object":{"metadata":{"resourceVersion":"42"}}});
        assert_eq!(
            parse_message(&bookmark.to_string(), "worker").unwrap(),
            Some(Message::Bookmark("42".into()))
        );
        assert_eq!(
            parse_message("{\"type\":\"ERROR\",\"object\":{\"code\":410}}", "worker").unwrap(),
            Some(Message::Relist)
        );
        assert_eq!(parse_message("", "worker").unwrap(), None);
        assert_eq!(parse_message("  ", "worker").unwrap(), None);
        assert_eq!(
            parse_message(
                "{\"type\":\"BOOKMARK\",\"object\":{\"metadata\":{}}}",
                "worker"
            )
            .unwrap(),
            None
        );
        assert_eq!(
            parse_message("{\"type\":\"UNKNOWN\"}", "worker").unwrap(),
            None
        );
    }

    #[test]
    /// # Panics
    fn parse_events_reject_malformed_foreign_pods_and_drain_buffer() {
        assert!(parse_message("not json", "worker").is_err());
        let foreign = json!({"type":"ADDED","object":{"spec":{"nodeName":"other"},"metadata":{"uid":"pod-uid"}}});
        assert!(parse_message(&foreign.to_string(), "worker").is_err());
        let bad_uid = json!({"type":"ADDED","object":{"spec":{"nodeName":"worker"},"metadata":{"uid":"../bad"}}});
        assert!(parse_message(&bad_uid.to_string(), "worker").is_err());
        let mut buffer = b"{\"type\":\"BOOKMARK\",\"object\":{\"metadata\":{\"resourceVersion\":\"9\"}}}\npartial".to_vec();
        let drained = drain_buffer(&mut buffer, "worker").unwrap();
        assert_eq!(drained, vec![Message::Bookmark("9".into())]);
        assert_eq!(buffer, b"partial");
        let mut bad = b"{bad}\n".to_vec();
        assert!(drain_buffer(&mut bad, "worker").is_err());
    }

    async fn reply(request: &mut tokio::net::TcpStream, status: u16, body: &str) {
        let mut head = [0u8; 1024];
        let _read = request.read(&mut head).await;
        let response = format!(
            "HTTP/1.1 {status} OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        let _write = request.write_all(response.as_bytes()).await;
    }

    #[tokio::test]
    /// # Panics
    async fn watch_pods_streams_events_and_reports_disconnect() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let body = "{\"type\":\"ADDED\",\"object\":{\"spec\":{\"nodeName\":\"worker\"},\"metadata\":{\"uid\":\"pod-1\"}}}\n{\"type\":\"BOOKMARK\",\"object\":{\"metadata\":{\"resourceVersion\":\"7\"}}}\n";
        let server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                reply(&mut stream, 200, body).await;
            }
        });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let endpoint = reqwest::Url::parse(&format!("http://{address}/")).unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        watch_pods(&client, &endpoint, "worker", "1", &tx).await;
        assert!(matches!(rx.recv().await, Some(Message::Changed { uid, .. }) if uid == "pod-1"));
        assert_eq!(rx.recv().await, Some(Message::Bookmark("7".into())));
        assert_eq!(rx.recv().await, Some(Message::Relist));
        server.await.unwrap();
    }

    #[tokio::test]
    /// # Panics
    async fn watch_pods_reports_status_failure_and_transport_failure() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                reply(&mut stream, 500, "{}").await;
            }
        });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let endpoint = reqwest::Url::parse(&format!("http://{address}/")).unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        watch_pods(&client, &endpoint, "worker", "1", &tx).await;
        assert_eq!(rx.recv().await, Some(Message::Relist));
        server.await.unwrap();
        let unreachable = reqwest::Url::parse("http://127.0.0.1:1/").unwrap();
        watch_pods(&client, &unreachable, "worker", "1", &tx).await;
        assert_eq!(rx.recv().await, Some(Message::Relist));
    }
    #[test]
    /// # Panics
    fn watch_path_encodes_node_revision_and_bookmarks() {
        assert_eq!(
            watch_path("worker", "7"),
            "api/v1/pods?watch=true&fieldSelector=spec.nodeName%3Dworker&resourceVersion=7&allowWatchBookmarks=true"
        );
    }
}
