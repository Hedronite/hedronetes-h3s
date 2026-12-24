use crate::{Error, Result};
use reqwest::{Client, Response, Url};
use serde_json::Value;
use std::{collections::BTreeSet, time::Duration};
use tokio::sync::mpsc;
const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_ITEMS: usize = 8192;
const WATCH_TIMEOUT_SECONDS: u64 = 60;
pub(crate) struct List {
    pub items: Vec<Value>,
    pub revision: String,
}
pub(crate) struct Snapshot {
    pub services: List,
    pub slices: List,
    pub nodes: List,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WatchEvent {
    Changed,
    Relist,
}
/// Validate an HTTPS API origin and join a fixed path.
///
/// # Errors
/// Returns `Error::Invalid` for non-origin URLs or invalid paths.
pub(crate) fn origin(endpoint: &Url, path: &str) -> Result<Url> {
    if endpoint.scheme() != "https"
        || endpoint.host_str().is_none()
        || endpoint.path() != "/"
        || endpoint.query().is_some()
        || endpoint.fragment().is_some()
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
    {
        return Err(Error::Invalid("API endpoint must be an HTTPS origin"));
    }
    endpoint
        .join(path)
        .map_err(|_| Error::Invalid("invalid API path"))
}
/// # Errors
/// Returns a proxy error.
fn page_url(endpoint: &Url, path: &str, continuation: &str) -> Result<Url> {
    let mut url = origin(endpoint, path)?;
    url.query_pairs_mut().append_pair("limit", "256");
    if !continuation.is_empty() {
        url.query_pairs_mut().append_pair("continue", continuation);
    }
    Ok(url)
}
/// # Errors
/// Returns a proxy error.
fn account_bytes(bytes: &mut usize, chunk_len: usize) -> Result<()> {
    *bytes += chunk_len;
    if *bytes > MAX_BYTES {
        return Err(Error::Invalid("API list exceeds byte limit"));
    }
    Ok(())
}
/// # Errors
/// Returns a proxy error.
async fn read_body(mut response: Response, mut bytes: usize) -> Result<(Vec<u8>, usize)> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        account_bytes(&mut bytes, chunk.len())?;
        body.extend_from_slice(&chunk);
    }
    Ok((body, bytes))
}
/// # Errors
/// Returns a proxy error.
async fn fetch_page(client: &Client, url: Url, bytes: usize) -> Result<(Value, usize)> {
    let response = client
        .get(url)
        .timeout(Duration::from_secs(10))
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(Error::Status(response.status().as_u16()));
    }
    let (body, bytes) = read_body(response, bytes).await?;
    Ok((serde_json::from_slice(&body)?, bytes))
}
/// # Errors
/// Returns a proxy error.
async fn list(client: &Client, endpoint: &Url, path: &str) -> Result<List> {
    let mut pages = Pages::default();
    let mut bytes = 0;
    loop {
        let url = page_url(endpoint, path, &pages.continuation)?;
        let (value, size) = fetch_page(client, url, bytes).await?;
        bytes = size;
        if pages.push(&value)? {
            let revision = pages
                .revision
                .ok_or(Error::Invalid("list resourceVersion missing"))?;
            return Ok(List {
                items: pages.items,
                revision,
            });
        }
    }
}
#[derive(Default)]
struct Pages {
    items: Vec<Value>,
    revision: Option<String>,
    continuation: String,
    cursors: BTreeSet<String>,
}
/// # Errors
/// Returns a proxy error.
fn page_revision(value: &Value) -> Result<&str> {
    value
        .pointer("/metadata/resourceVersion")
        .and_then(Value::as_str)
        .filter(|revision| !revision.is_empty() && revision.len() <= 128)
        .ok_or(Error::Invalid("list resourceVersion missing"))
}
/// # Errors
/// Returns a proxy error.
fn page_items(value: &Value) -> Result<&Vec<Value>> {
    value
        .get("items")
        .and_then(Value::as_array)
        .ok_or(Error::Invalid("list items missing"))
}
/// # Errors
/// Returns a proxy error.
fn page_continuation(value: &Value) -> Result<String> {
    match value.pointer("/metadata/continue") {
        Some(Value::Null) | None => Ok(String::new()),
        Some(Value::String(text)) => Ok(text.clone()),
        Some(_) => Err(Error::Invalid("invalid list continuation type")),
    }
}
impl Pages {
    /// # Errors
    /// Returns a proxy error.
    fn set_revision(&mut self, revision: &str) -> Result<()> {
        if self.revision.as_deref().is_some_and(|old| old != revision) {
            return Err(Error::Invalid("list pagination changed revision"));
        }
        self.revision = Some(revision.to_owned());
        Ok(())
    }
    /// # Errors
    /// Returns a proxy error.
    fn advance_cursor(&mut self) -> Result<()> {
        if self.continuation.is_empty() {
            return Ok(());
        }
        if self.continuation.len() > 4096
            || !self.cursors.insert(self.continuation.clone())
            || self.cursors.len() > 64
        {
            return Err(Error::Invalid("invalid or excessive list continuation"));
        }
        Ok(())
    }
    /// No partial list is exposed to the caller on any pagination failure.
    /// # Errors
    /// Returns a proxy error.
    fn push(&mut self, value: &Value) -> Result<bool> {
        self.set_revision(page_revision(value)?)?;
        let page = page_items(value)?;
        if self.items.len() + page.len() > MAX_ITEMS {
            return Err(Error::Invalid("API list exceeds item limit"));
        }
        self.items.extend(page.iter().cloned());
        self.continuation = page_continuation(value)?;
        self.advance_cursor()?;
        Ok(self.continuation.is_empty())
    }
}

/// # Errors
/// Returns a proxy error.
pub(crate) async fn snapshot(client: &Client, endpoint: &Url) -> Result<Snapshot> {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (services, slices, nodes) = tokio::try_join!(
            list(client, endpoint, "api/v1/services"),
            list(client, endpoint, "apis/discovery.k8s.io/v1/endpointslices"),
            list(client, endpoint, "api/v1/nodes")
        )?;
        Ok(Snapshot {
            services,
            slices,
            nodes,
        })
    })
    .await
    .map_err(|_| Error::Invalid("snapshot timed out"))?
}
/// # Errors
/// Returns a proxy error.
fn watch_url(endpoint: &Url, path: &str, revision: &str) -> Result<Url> {
    let mut url = origin(endpoint, path)?;
    url.query_pairs_mut()
        .append_pair("watch", "true")
        .append_pair("resourceVersion", revision)
        .append_pair("timeoutSeconds", &WATCH_TIMEOUT_SECONDS.to_string());
    Ok(url)
}
/// # Errors
/// Returns a proxy error.
async fn send_watch(client: &Client, url: Url) -> Result<Response> {
    Ok(client
        .get(url)
        .timeout(Duration::from_secs(
            WATCH_TIMEOUT_SECONDS.saturating_add(10),
        ))
        .send()
        .await?)
}
/// # Errors
/// Returns a proxy error.
async fn send_event(tx: &mpsc::Sender<WatchEvent>, event: WatchEvent) -> Result<()> {
    tx.send(event).await.map_err(|error| {
        let _ = error;
        Error::Invalid("watch consumer closed")
    })
}
fn drain_lines(buffer: &mut Vec<u8>) -> Vec<Vec<u8>> {
    let mut lines = Vec::new();
    while let Some(position) = buffer.iter().position(|byte| *byte == b'\n') {
        let tail = buffer.split_off(position + 1);
        let line = std::mem::replace(buffer, tail);
        lines.push(line);
    }
    lines
}
fn is_relist(value: &Value) -> bool {
    value.get("type").and_then(Value::as_str) == Some("ERROR")
}
fn update_revision(value: &Value, revision: &mut String) {
    if let Some(next) = value
        .pointer("/object/metadata/resourceVersion")
        .and_then(Value::as_str)
    {
        *revision = next.to_owned();
    }
}
/// # Errors
/// Returns a proxy error.
async fn handle_buffer(
    buffer: &mut Vec<u8>,
    revision: &mut String,
    tx: &mpsc::Sender<WatchEvent>,
) -> Result<bool> {
    for raw in drain_lines(buffer) {
        let text = String::from_utf8_lossy(&raw);
        if text.trim().is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(&text)?;
        if is_relist(&value) {
            return Ok(true);
        }
        update_revision(&value, revision);
        send_event(tx, WatchEvent::Changed).await?;
    }
    Ok(false)
}
/// # Errors
/// Returns a proxy error.
async fn watch_chunks(
    mut response: Response,
    revision: &mut String,
    tx: &mpsc::Sender<WatchEvent>,
) -> Result<bool> {
    let mut buffer = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        buffer.extend_from_slice(&chunk);
        if handle_buffer(&mut buffer, revision, tx).await? {
            return Ok(true);
        }
    }
    Ok(false)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WatchOutcome {
    Reopen,
    Relist,
}
/// # Errors
/// Returns a proxy error.
fn watch_status(status: reqwest::StatusCode) -> Result<WatchOutcome> {
    if status.as_u16() == 410 {
        return Ok(WatchOutcome::Relist);
    }
    if status.is_success() {
        return Ok(WatchOutcome::Reopen);
    }
    Err(Error::Status(status.as_u16()))
}
fn chunk_outcome(relist: bool) -> WatchOutcome {
    if relist {
        WatchOutcome::Relist
    } else {
        WatchOutcome::Reopen
    }
}
/// # Errors
/// Returns a proxy error.
async fn watch_once(
    client: &Client,
    endpoint: &Url,
    path: &str,
    revision: &mut String,
    tx: &mpsc::Sender<WatchEvent>,
) -> Result<WatchOutcome> {
    let url = watch_url(endpoint, path, revision)?;
    let response = send_watch(client, url).await?;
    let status = watch_status(response.status())?;
    if status == WatchOutcome::Relist {
        return Ok(status);
    }
    Ok(chunk_outcome(watch_chunks(response, revision, tx).await?))
}
/// Follow one resource watch across timeouts, reconnecting from the latest revision.
///
/// # Errors
/// Returns transport, status, decoding, or closed-channel failures.
pub(crate) async fn watch(
    client: &Client,
    endpoint: &Url,
    path: &str,
    mut revision: String,
    tx: mpsc::Sender<WatchEvent>,
) -> Result<()> {
    loop {
        match watch_once(client, endpoint, path, &mut revision, &tx).await? {
            WatchOutcome::Reopen => {}
            WatchOutcome::Relist => return send_event(&tx, WatchEvent::Relist).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    /// # Panics
    fn pagination_requires_complete_consistent_bounded_snapshots() {
        let mut pages = Pages::default();
        assert!(!pages
            .push(
                &json!({"metadata":{"resourceVersion":"7","continue":"next/+?"},"items":[{"id":1}]})
            )
            .unwrap());
        assert!(pages
            .push(&json!({"metadata":{"resourceVersion":"7"},"items":[{"id":2}]}))
            .unwrap());
        assert_eq!(pages.items, vec![json!({"id":1}), json!({"id":2})]);
        assert_eq!(pages.revision.as_deref(), Some("7"));
        for second in [
            json!({"metadata":{"resourceVersion":"8"},"items":[]}),
            json!({"metadata":{"resourceVersion":"7","continue":"again"},"items":[]}),
            json!({"metadata":{"resourceVersion":"7","continue":false},"items":[]}),
            json!({"metadata":{"resourceVersion":"7","continue":"x".repeat(4097)},"items":[]}),
            json!({"metadata":{"resourceVersion":"7"}}),
            json!({"metadata":{},"items":[]}),
        ] {
            let mut pages = Pages::default();
            assert!(!pages
                .push(&json!({"metadata":{"resourceVersion":"7","continue":"again"},"items":[]}))
                .unwrap());
            assert!(pages.push(&second).is_err());
        }
        assert!(Pages::default()
            .push(
                &json!({"metadata":{"resourceVersion":"7"},"items":vec![Value::Null;MAX_ITEMS+1]})
            )
            .is_err());
        let mut pages = Pages::default();
        for n in 0..64 {
            assert!(!pages.push(&json!({"metadata":{"resourceVersion":"7","continue":format!("page-{n}")},"items":[]})).unwrap());
        }
        assert!(pages
            .push(&json!({"metadata":{"resourceVersion":"7","continue":"page-65"},"items":[]}))
            .is_err());
    }
    #[test]
    /// # Panics
    fn pagination_metadata_helpers_reject_invalid_shapes() {
        assert!(matches!(
            page_revision(&json!({"metadata":{"resourceVersion":""}})),
            Err(Error::Invalid("list resourceVersion missing"))
        ));
        assert!(matches!(
            page_items(&json!({})),
            Err(Error::Invalid("list items missing"))
        ));
        assert!(matches!(
            page_continuation(&json!({"metadata":{"continue":3}})),
            Err(Error::Invalid("invalid list continuation type"))
        ));
        assert_eq!(page_continuation(&json!({"metadata":{}})).unwrap(), "");
    }
    #[test]
    /// # Panics
    /// Panics when a fixture or assertion fails.
    fn origin_and_continuation_cannot_redirect_discovery() {
        for endpoint in [
            "http://localhost/",
            "https://user:pass@localhost/",
            "https://localhost/path",
            "https://localhost/?q=x",
            "https://localhost/#fragment",
        ] {
            assert!(origin(&Url::parse(endpoint).unwrap(), "api/v1/services").is_err());
        }
        let mut url = origin(
            &Url::parse("https://localhost:6443/").unwrap(),
            "api/v1/services",
        )
        .unwrap();
        let cursor = "https://elsewhere/?watch=true&limit=999#x";
        url.query_pairs_mut().append_pair("continue", cursor);
        assert_eq!(url.host_str(), Some("localhost"));
        assert_eq!(url.path(), "/api/v1/services");
        assert_eq!(
            url.query_pairs().collect::<Vec<_>>(),
            vec![("continue".into(), cursor.into())]
        );
    }
    #[test]
    /// # Panics
    /// Panics when a fixture or assertion fails.
    fn page_url_and_watch_url_bound_queries() {
        let endpoint = Url::parse("https://localhost:6443/").unwrap();
        let page = page_url(&endpoint, "api/v1/services", "abc").unwrap();
        assert_eq!(page.path(), "/api/v1/services");
        assert!(page.query().unwrap().contains("limit=256"));
        assert!(page.query().unwrap().contains("continue=abc"));
        let watch = watch_url(&endpoint, "api/v1/services", "42").unwrap();
        assert!(watch.query().unwrap().contains("watch=true"));
        assert!(watch.query().unwrap().contains("resourceVersion=42"));
        assert!(watch.query().unwrap().contains("timeoutSeconds=60"));
    }
    #[test]
    /// # Panics
    /// Panics when a fixture or assertion fails.
    fn watch_buffers_decode_lines_update_revisions_and_flag_errors() {
        let mut buffer =
            b"{\"type\":\"ADDED\",\"object\":{\"metadata\":{\"resourceVersion\":\"9\"}}}\npartial"
                .to_vec();
        let lines = drain_lines(&mut buffer);
        assert_eq!(lines.len(), 1);
        assert_eq!(buffer, b"partial");
        let value: Value =
            serde_json::from_slice(lines.first().map(Vec::as_slice).unwrap_or_default()).unwrap();
        assert!(!is_relist(&value));
        let mut revision = "1".to_owned();
        update_revision(&value, &mut revision);
        assert_eq!(revision, "9");
        update_revision(&json!({"type":"BOOKMARK"}), &mut revision);
        assert_eq!(revision, "9");
        assert!(is_relist(&json!({"type":"ERROR","object":{"code":410}})));
        assert!(!is_relist(&json!({"type":"ADDED"})));
    }
    #[tokio::test]
    /// # Panics
    /// Panics when a fixture or assertion fails.
    async fn handle_buffer_ignores_blank_lines_and_reports_relist() {
        let (tx, mut rx) = mpsc::channel(4);
        let mut revision = "1".to_owned();
        let mut buffer =
            b"\n{\"type\":\"ADDED\",\"object\":{\"metadata\":{\"resourceVersion\":\"2\"}}}\n"
                .to_vec();
        assert!(!handle_buffer(&mut buffer, &mut revision, &tx)
            .await
            .unwrap());
        assert_eq!(rx.recv().await, Some(WatchEvent::Changed));
        assert_eq!(revision, "2");
        let mut error = b"{\"type\":\"ERROR\",\"object\":{\"code\":410}}\n".to_vec();
        assert!(handle_buffer(&mut error, &mut revision, &tx).await.unwrap());
        drop(rx);
        let mut closed = b"{\"type\":\"ADDED\"}\n".to_vec();
        assert!(handle_buffer(&mut closed, &mut revision, &tx)
            .await
            .is_err());
    }
    #[test]
    /// # Panics
    /// Panics when a fixture or assertion fails.
    fn byte_accounting_rejects_oversized_lists() {
        let mut bytes = 0;
        assert!(account_bytes(&mut bytes, MAX_BYTES).is_ok());
        assert!(matches!(
            account_bytes(&mut bytes, 1),
            Err(Error::Invalid("API list exceeds byte limit"))
        ));
    }
    #[tokio::test]
    /// # Panics
    /// Panics when a fixture or assertion fails.
    async fn list_and_snapshot_cover_transport_status_and_decode_errors() {
        let mock = crate::support::MockApi::start().await;
        let path = "api/v1/services";
        mock.set_list(
            path,
            json!({"metadata":{"resourceVersion":"5"},"items":[{"id":1}]}),
        );
        let result = list(&mock.client, &mock.endpoint, path).await.unwrap();
        assert_eq!(result.items.len(), 1);
        assert_eq!(result.revision, "5");
        mock.set_list_status(path, 500);
        assert!(matches!(
            list(&mock.client, &mock.endpoint, path).await,
            Err(Error::Status(500))
        ));
        mock.set_list_status(path, 200);
        mock.set_raw(path, "not-json");
        assert!(matches!(
            list(&mock.client, &mock.endpoint, path).await,
            Err(Error::Json(_))
        ));
        mock.set_list(
            "apis/discovery.k8s.io/v1/endpointslices",
            json!({"metadata":{"resourceVersion":"1"},"items":[]}),
        );
        mock.set_list(
            "api/v1/nodes",
            json!({"metadata":{"resourceVersion":"1"},"items":[]}),
        );
        mock.set_raw(
            path,
            "{\"metadata\":{\"resourceVersion\":\"5\"},\"items\":[]}",
        );
        let snapshot = snapshot(&mock.client, &mock.endpoint).await.unwrap();
        assert_eq!(snapshot.services.revision, "5");
        assert_eq!(snapshot.slices.items.len(), 0);
    }
    #[tokio::test]
    /// # Panics
    async fn watch_streams_events_reconnects_and_reports_error_events() {
        let mock = crate::support::MockApi::start().await;
        let path = "api/v1/services";
        let (tx, mut rx) = mpsc::channel(4);
        let client = mock.client.clone();
        let endpoint = mock.endpoint.clone();
        let handle =
            tokio::spawn(async move { watch(&client, &endpoint, path, "1".into(), tx).await });
        mock.wait_watcher(path).await;
        mock.push(
            path,
            "{\"type\":\"ADDED\",\"object\":{\"metadata\":{\"resourceVersion\":\"2\"}}}\n",
        );
        assert_eq!(rx.recv().await, Some(WatchEvent::Changed));
        mock.disconnect_watchers(path);
        mock.wait_watcher(path).await;
        mock.push(
            path,
            "{\"type\":\"ADDED\",\"object\":{\"metadata\":{\"resourceVersion\":\"3\"}}}\n",
        );
        assert_eq!(rx.recv().await, Some(WatchEvent::Changed));
        mock.push(path, "{\"type\":\"ERROR\",\"object\":{\"code\":410}}\n");
        assert_eq!(rx.recv().await, Some(WatchEvent::Relist));
        assert!(handle.await.unwrap().is_ok());
    }
    #[tokio::test]
    /// # Panics
    async fn watch_status_410_500_and_closed_channel_contract() {
        let mock = crate::support::MockApi::start().await;
        let path = "api/v1/services";
        mock.set_watch_status(path, 410);
        let (tx, mut rx) = mpsc::channel(2);
        assert!(watch(&mock.client, &mock.endpoint, path, "1".into(), tx)
            .await
            .is_ok());
        assert_eq!(rx.recv().await, Some(WatchEvent::Relist));
        mock.set_watch_status(path, 500);
        let (tx, _rx) = mpsc::channel(2);
        assert!(matches!(
            watch(&mock.client, &mock.endpoint, path, "1".into(), tx).await,
            Err(Error::Status(500))
        ));
        mock.set_watch_status(path, 410);
        let (tx, rx) = mpsc::channel(2);
        drop(rx);
        assert!(watch(&mock.client, &mock.endpoint, path, "1".into(), tx)
            .await
            .is_err());
    }
}

#[cfg(test)]
mod mutation_tests {
    use super::*;
    use serde_json::json;

    #[test]
    /// # Panics
    fn pages_allows_exact_item_limit_and_rejects_one_more() {
        let mut pages = Pages::default();
        let exact =
            json!({"metadata":{"resourceVersion":"7"},"items":vec![Value::Null; MAX_ITEMS]});
        assert!(pages.push(&exact).unwrap());
        let mut over = Pages::default();
        let too_many =
            json!({"metadata":{"resourceVersion":"7"},"items":vec![Value::Null; MAX_ITEMS + 1]});
        assert!(over.push(&too_many).is_err());
    }
}
