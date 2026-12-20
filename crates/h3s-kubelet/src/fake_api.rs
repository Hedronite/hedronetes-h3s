//! Minimal TLS fake Kubernetes API for kubelet unit tests.
use h3s_certs::ClusterPki;
use serde_json::{json, Value};
use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use tokio_rustls::server::TlsStream;

const LEASES: &str = "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases";
const LEASE: &str = "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/worker";

/// One recorded HTTP request body and route.
#[derive(Clone, Debug)]
pub(crate) struct Recorded {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) body: Value,
}

/// Shared fake API state asserted by kubelet tests.
pub(crate) struct State {
    node: Option<Value>,
    lease: Option<Value>,
    pub(crate) requests: Vec<Recorded>,
    pub(crate) token_error: bool,
    pub(crate) h3s_hits: usize,
    pub(crate) node_gets: usize,
}

/// Running loopback TLS fake API.
pub(crate) struct FakeApi {
    pub(crate) endpoint: String,
    pub(crate) pki: Arc<ClusterPki>,
    pub(crate) state: Arc<Mutex<State>>,
    task: JoinHandle<()>,
}
impl Drop for FakeApi {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeApi {
    /// Start a loopback TLS server implementing Node/Lease/Token routes.
    ///
    /// # Panics
    /// Panics when the test PKI, listener or TLS server cannot start.
    pub(crate) async fn start(dir: &Path) -> Self {
        let pki = Arc::new(
            ClusterPki::open_or_create(&dir.join("tls"), &["localhost".into(), "127.0.0.1".into()])
                .expect("fake pki"),
        );
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("fake listener");
        let address = listener.local_addr().expect("fake address");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(
            pki.server_config().expect("fake server tls"),
        ));
        let state = Arc::new(Mutex::new(State {
            node: None,
            lease: None,
            requests: Vec::new(),
            token_error: false,
            h3s_hits: 0,
            node_gets: 0,
        }));
        let task = tokio::spawn(serve(listener, acceptor, Arc::clone(&state)));
        Self {
            endpoint: format!("https://{address}/"),
            pki,
            state,
            task,
        }
    }

    /// Number of recorded requests for one method and path.
    pub(crate) fn count(&self, method: &str, path: &str) -> usize {
        let Ok(state) = self.state.lock() else {
            return 0;
        };
        state
            .requests
            .iter()
            .filter(|request| request.method == method && request.path == path)
            .count()
    }

    /// Recorded JSON body for the last matching method and path.
    pub(crate) fn last_body(&self, method: &str, path: &str) -> Option<Value> {
        let state = self.state.lock().ok()?;
        state
            .requests
            .iter()
            .rev()
            .find(|request| request.method == method && request.path == path)
            .map(|request| request.body.clone())
    }
}

async fn serve(
    listener: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    state: Arc<Mutex<State>>,
) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let acceptor = acceptor.clone();
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let Ok(mut tls) = acceptor.accept(stream).await else {
                return;
            };
            let Some(request) = read_request(&mut tls).await else {
                return;
            };
            let response = {
                let Ok(mut guard) = state.lock() else {
                    return;
                };
                guard.requests.push(request.clone());
                respond(&mut guard, &request)
            };
            drop(write_response(&mut tls, response.0, &response.1).await);
            drop(tls.shutdown().await);
        });
    }
}

fn set_uid(node: &mut Value) {
    if let Some(metadata) = node.pointer_mut("/metadata").and_then(Value::as_object_mut) {
        metadata.insert("uid".into(), json!("node-uid-1"));
    }
}

fn respond(state: &mut State, request: &Recorded) -> (u16, Value) {
    if request.path.starts_with("/v1-h3s/") {
        state.h3s_hits += 1;
        return (404, json!({"kind":"Status","code":404}));
    }
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/api/v1/nodes/worker")
        | ("POST", "/api/v1/nodes")
        | ("PUT", "/api/v1/nodes/worker/status") => respond_node(state, request),
        ("GET", LEASE) | ("POST", LEASES) | ("PUT", LEASE) => respond_lease(state, request),
        ("POST", path) if path.ends_with("/token") => respond_token(state),
        _ => (404, json!({})),
    }
}

fn respond_node(state: &mut State, request: &Recorded) -> (u16, Value) {
    if request.method == "GET" {
        state.node_gets += 1;
        return match &state.node {
            Some(node) => (200, node.clone()),
            None => (404, json!({})),
        };
    }
    let mut node = request.body.clone();
    set_uid(&mut node);
    state.node = Some(node.clone());
    if request.method == "POST" {
        (201, node)
    } else {
        (200, node)
    }
}

fn respond_lease(state: &mut State, request: &Recorded) -> (u16, Value) {
    if request.method == "GET" {
        return match &state.lease {
            Some(lease) => (200, lease.clone()),
            None => (404, json!({})),
        };
    }
    state.lease = Some(request.body.clone());
    if request.method == "POST" {
        (201, request.body.clone())
    } else {
        (200, request.body.clone())
    }
}

fn respond_token(state: &State) -> (u16, Value) {
    if state.token_error {
        (500, json!({"status":{"token":"error-token"}}))
    } else {
        (
            201,
            json!({"status":{"token":"fake-token-0123456789abcdef"}}),
        )
    }
}

fn header_end(data: &[u8]) -> Option<usize> {
    data.windows(4).position(|window| window == b"\r\n\r\n")
}

fn finish_head(data: Vec<u8>, position: usize) -> Option<(String, usize, Vec<u8>)> {
    let head = String::from_utf8_lossy(data.get(..position)?).into_owned();
    Some((head, position + 4, data))
}

async fn read_chunk(tls: &mut TlsStream<TcpStream>, buffer: &mut [u8]) -> Option<usize> {
    match tls.read(buffer).await {
        Ok(0) | Err(_) => None,
        Ok(read) => Some(read),
    }
}

async fn read_head(tls: &mut TlsStream<TcpStream>) -> Option<(String, usize, Vec<u8>)> {
    let mut data = Vec::new();
    let mut buffer = [0_u8; 4096];
    loop {
        let read = read_chunk(tls, &mut buffer).await?;
        data.extend_from_slice(buffer.get(..read)?);
        if let Some(position) = header_end(&data) {
            return finish_head(data, position);
        }
    }
}

fn header_length(head: &str) -> usize {
    head.lines()
        .find_map(|line| {
            let lower = line.to_ascii_lowercase();
            lower
                .strip_prefix("content-length:")
                .and_then(|value| value.trim().parse::<usize>().ok())
        })
        .unwrap_or(0)
}

async fn read_body(
    tls: &mut TlsStream<TcpStream>,
    data: &mut Vec<u8>,
    start: usize,
    length: usize,
) -> Option<()> {
    let mut buffer = [0_u8; 4096];
    while data.len() < start + length {
        let read = tls.read(&mut buffer).await.ok()?;
        if read == 0 {
            break;
        }
        data.extend_from_slice(buffer.get(..read)?);
    }
    Some(())
}

fn parse_request(head: &str, body: &[u8]) -> Option<Recorded> {
    let mut line = head.lines().next()?.split_whitespace();
    let method = line.next()?.to_owned();
    let path = line.next()?.to_owned();
    let body = serde_json::from_slice(body).unwrap_or(Value::Null);
    Some(Recorded { method, path, body })
}

async fn read_request(tls: &mut TlsStream<TcpStream>) -> Option<Recorded> {
    let (head, start, mut data) = read_head(tls).await?;
    let length = header_length(&head);
    read_body(tls, &mut data, start, length).await?;
    let body = data.get(start..start + length).unwrap_or(&[]);
    parse_request(&head, body)
}

/// Write one JSON HTTP response on a test TLS stream.
///
/// # Errors
/// Returns serialization, write or flush errors.
async fn write_response(
    tls: &mut TlsStream<TcpStream>,
    status: u16,
    body: &Value,
) -> std::io::Result<()> {
    let body = serde_json::to_string(body).map_err(std::io::Error::other)?;
    let response = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        if status == 200 || status == 201 {
            "OK"
        } else {
            "Error"
        },
        body.len()
    );
    tls.write_all(response.as_bytes()).await?;
    tls.flush().await
}

/// Short test timeout helper for pending loops.
pub(crate) async fn pending_timeout<F: std::future::Future>(future: F) -> bool {
    tokio::time::timeout(Duration::from_millis(20), future)
        .await
        .is_err()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics when h3s or unknown routes do not return 404 and count hits.
    #[test]
    fn respond_covers_h3s_and_unknown_routes() {
        let mut state = State {
            node: None,
            lease: None,
            requests: Vec::new(),
            token_error: false,
            h3s_hits: 0,
            node_gets: 0,
        };
        let h3s = Recorded {
            method: "GET".into(),
            path: "/v1-h3s/join".into(),
            body: Value::Null,
        };
        assert_eq!(respond(&mut state, &h3s).0, 404);
        assert_eq!(state.h3s_hits, 1);
        let unknown = Recorded {
            method: "DELETE".into(),
            path: "/unknown".into(),
            body: Value::Null,
        };
        assert_eq!(respond(&mut state, &unknown).0, 404);
    }
}
