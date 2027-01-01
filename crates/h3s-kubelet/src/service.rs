#![expect(
    clippy::expect_used,
    reason = "kubelet state is validated by the pod/volume lifecycle before this module unwraps it"
)]
//! Private, mutually authenticated kubelet API. Runtime readiness comes from the
//! actual current implementation state; no successful Pod/runtime is fabricated.
use crate::{runtime, Agent, Error, Result};
use bytes::Bytes;
use h3s_certs::{private, Identity};
use http_body_util::Full;
use hyper::{body::Incoming, service::service_fn, Request, Response};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, convert::Infallible, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::Semaphore, task::JoinSet};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Serving {
    version: u32,
    node: String,
    ca_pem: String,
    private_key_pem: String,
    csr_pem: String,
    certificate_pem: Option<String>,
}
/// # Errors
/// Returns transport, status or response decoding failures from serving certificate issuance.
async fn fetch_serving(agent: &Agent, csr_pem: &str) -> Result<h3s_api::ServingResponse> {
    let request = serde_json::json!({"csr_pem": csr_pem});
    let (code, value) = agent
        .request_with(reqwest::Method::POST, "v1-h3s/serving", Some(request), true)
        .await?;
    if code != 200 {
        return Err(Error::Status(code));
    }
    serde_json::from_value(value)
        .map_err(|error| Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, error)))
}

/// Build the kubelet server TLS config with a live-swappable serving cert resolver.
///
/// # Errors
/// Returns serving identity I/O, issuance, validation, or TLS configuration failures.
/// # Errors
async fn load_serving_identity(agent: &Agent) -> Result<Identity> {
    let path = agent.agent_dir.join("serving.json");
    let mut state = load_or_create_serving(agent, &path)?;
    validate_serving(agent, &state)?;
    let cert_pem =
        ensure_serving_cert(agent, &path, &mut state, h3s_certs::SERVING_RENEWAL_WINDOW).await?;
    Ok(Identity::from_pem(cert_pem, state.private_key_pem)?)
}

/// # Errors
pub(crate) async fn configuration_with_resolver(
    agent: &Agent,
) -> Result<(rustls::ServerConfig, h3s_certs::ReloadableServerCert)> {
    let identity = load_serving_identity(agent).await?;
    Ok(h3s_certs::kubelet_server_config_with_resolver(
        &agent.ca_pem,
        &identity,
        &agent.name,
    )?)
}

/// # Errors
fn serving_needs_renewal(state: &Serving, window: time::Duration) -> Result<bool> {
    match state.certificate_pem.as_deref() {
        Some(cert) => serving_cert_expiring(cert, &state.private_key_pem, window),
        None => Ok(true),
    }
}

/// # Errors
async fn fetch_and_swap_serving(
    agent: &Agent,
    path: &std::path::Path,
    state: &mut Serving,
    resolver: &h3s_certs::ReloadableServerCert,
) -> Result<bool> {
    let cert_pem = fetch_and_store_serving(agent, path, state).await?;
    let identity = Identity::from_pem(cert_pem, state.private_key_pem.clone())?;
    resolver.update(&identity)?;
    Ok(true)
}

/// # Errors
async fn rotate_serving_state(
    agent: &Agent,
    resolver: &h3s_certs::ReloadableServerCert,
    window: time::Duration,
) -> Result<bool> {
    let path = agent.agent_dir.join("serving.json");
    let mut state = read_serving(&path)?;
    validate_serving(agent, &state)?;
    if !serving_needs_renewal(&state, window)? {
        return Ok(false);
    }
    fetch_and_swap_serving(agent, &path, &mut state, resolver).await
}

/// Renew the kubelet serving certificate when expiring within `window` and swap it live.
///
/// Always returns `Ok(false)` in `JoinMode::Kubeconfig`.
///
/// # Errors
/// Returns serving identity I/O, issuance, validation, or resolver update failures.
pub(crate) async fn renew_serving_cert_if_expiring(
    agent: &Agent,
    resolver: &h3s_certs::ReloadableServerCert,
    window: time::Duration,
) -> Result<bool> {
    if agent.join_mode != crate::JoinMode::H3s {
        return Ok(false);
    }
    rotate_serving_state(agent, resolver, window).await
}
/// # Errors
fn load_or_create_serving(agent: &Agent, path: &std::path::Path) -> Result<Serving> {
    if path.try_exists()? {
        read_serving(path)
    } else {
        create_serving(agent, path)
    }
}
/// # Errors
fn read_serving(path: &std::path::Path) -> Result<Serving> {
    let bytes = private::read(path, 1024 * 1024)?;
    serde_json::from_slice(&bytes)
        .map_err(|error| Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, error)))
}
/// # Errors
fn create_serving(agent: &Agent, path: &std::path::Path) -> Result<Serving> {
    let (key, csr) = h3s_certs::node_key_and_csr()?;
    let state = Serving {
        version: 1,
        node: agent.name.clone(),
        ca_pem: agent.ca_pem.clone(),
        private_key_pem: key,
        csr_pem: csr,
        certificate_pem: None,
    };
    write_serving(path, &state, false)?;
    Ok(state)
}
/// # Errors
fn validate_serving(agent: &Agent, state: &Serving) -> Result<()> {
    if state.version != 1 || state.node != agent.name || state.ca_pem != agent.ca_pem {
        return Err(Error::Configuration(
            "kubelet identity belongs to another node/CA or unsupported format",
        ));
    }
    Ok(())
}
/// # Errors
fn serving_cert_expiring(cert_pem: &str, key_pem: &str, window: time::Duration) -> Result<bool> {
    let identity = Identity::from_pem(cert_pem.to_owned(), key_pem.to_owned())?;
    Ok(identity.not_after()? <= time::OffsetDateTime::now_utc() + window)
}
/// # Errors
async fn ensure_serving_cert(
    agent: &Agent,
    path: &std::path::Path,
    state: &mut Serving,
    window: time::Duration,
) -> Result<String> {
    if let Some(cert) = state.certificate_pem.as_deref() {
        if !serving_cert_expiring(cert, &state.private_key_pem, window)? {
            return Ok(cert.to_owned());
        }
    }
    fetch_and_store_serving(agent, path, state).await
}
/// # Errors
async fn fetch_and_store_serving(
    agent: &Agent,
    path: &std::path::Path,
    state: &mut Serving,
) -> Result<String> {
    let response = fetch_serving(agent, &state.csr_pem).await?;
    verify_serving_cert(agent, &response.certificate_pem, &state.private_key_pem)?;
    state.certificate_pem = Some(response.certificate_pem.clone());
    write_serving(path, state, true)?;
    Ok(response.certificate_pem)
}
/// # Errors
fn verify_serving_cert(agent: &Agent, cert_pem: &str, key_pem: &str) -> Result<()> {
    let identity = Identity::from_pem(cert_pem.to_owned(), key_pem.to_owned())?;
    h3s_certs::kubelet_server_config(&agent.ca_pem, &identity, &agent.name)?;
    Ok(())
}
/// # Errors
fn write_serving(path: &std::path::Path, state: &Serving, replace: bool) -> Result<()> {
    let bytes = serde_json::to_vec(state)
        .map_err(|error| Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, error)))?;
    Ok(private::write(path, &bytes, replace)?)
}

pub async fn serve(
    listener: TcpListener,
    tls: rustls::ServerConfig,
    node: String,
    ready: Arc<std::sync::atomic::AtomicBool>,
    runtime: Option<Arc<runtime::Runtime>>,
) -> Result<()> {
    if !listener.local_addr()?.ip().is_loopback() {
        return Err(Error::Configuration("kubelet listener must be loopback"));
    }
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let slots = Arc::new(Semaphore::new(16));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            accepted=listener.accept()=>{
                let (stream,_)=accepted?;
                let Ok(permit)=slots.clone().try_acquire_owned() else {drop(stream);continue;};
                let acceptor=acceptor.clone();let node=node.clone();let ready=ready.clone();let runtime=runtime.clone();
                tasks.spawn(async move {
                    let _permit=permit;
                    let Ok(Ok(tls))=tokio::time::timeout(Duration::from_secs(5),acceptor.accept(stream)).await else {return;};
                    let allowed=tls.get_ref().1.peer_certificates().and_then(|p|p.first()).and_then(|der|h3s_auth::User::from_verified_certificate(der.as_ref()).ok()).is_some_and(|u|u.name==h3s_api::KUBELET_CLIENT_ID);
                    let handler=service_fn(move |request|handle(request,allowed,node.clone(),ready.clone(),runtime.clone()));
                    let _=hyper::server::conn::http1::Builder::new().timer(TokioTimer::new()).header_read_timeout(Duration::from_secs(5)).keep_alive(false).serve_connection(TokioIo::new(tls),handler).await;
                });
            },
            Some(_)=tasks.join_next(),if !tasks.is_empty()=>{},
        }
    }
}
fn text(status: u16, body: &'static str) -> Response<Full<Bytes>> {
    reply(
        status,
        "text/plain; charset=utf-8",
        Bytes::from_static(body.as_bytes()),
    )
}
fn reply(status: u16, content_type: &'static str, body: Bytes) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", content_type)
        .header("cache-control", "no-store")
        .body(Full::new(body))
        .expect("fixed response")
}
fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.contains("..")
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
}
struct HttpReply {
    status: u16,
    content_type: &'static str,
    body: Bytes,
}
impl HttpReply {
    fn text(status: u16, body: &'static str) -> Self {
        Self {
            status,
            content_type: "text/plain; charset=utf-8",
            body: Bytes::from_static(body.as_bytes()),
        }
    }
    fn into_response(self) -> Response<Full<Bytes>> {
        reply(self.status, self.content_type, self.body)
    }
}
struct HttpError(u16, &'static str);
struct LogQuery<'a> {
    uid: &'a str,
    container: &'a str,
    attempt: u32,
    timestamps: bool,
    tail_lines: Option<usize>,
    since_seconds: Option<u64>,
    limit_bytes: Option<usize>,
}
struct ExecQuery {
    container_id: String,
    timeout: i64,
    cmd: Vec<String>,
}
async fn handle(
    request: Request<Incoming>,
    allowed: bool,
    node: String,
    ready: Arc<std::sync::atomic::AtomicBool>,
    runtime: Option<Arc<runtime::Runtime>>,
) -> std::result::Result<Response<Full<Bytes>>, Infallible> {
    if !authorized_request(allowed, request.headers()) {
        return Ok(text(403, "kubelet client identity required\n"));
    }
    let path = request.uri().path().to_owned();
    let method = request.method().as_str().to_owned();
    let query = request.uri().query().unwrap_or("").to_owned();
    if matches!(path.as_str(), "/healthz" | "/readyz") {
        return Ok(health_response(&path, &method, &query, &node, &ready).into_response());
    }
    let pairs: Vec<(String, String)> = serde_urlencoded::from_str(&query).unwrap_or_default();
    Ok(dispatch_runtime(&path, &method, &pairs, runtime.as_deref())
        .await
        .into_response())
}
fn authorized_request(allowed: bool, headers: &hyper::HeaderMap) -> bool {
    allowed
        && !headers.contains_key("authorization")
        && !headers
            .keys()
            .any(|k| k.as_str().starts_with("impersonate-"))
}
fn health_response(
    path: &str,
    method: &str,
    query: &str,
    node: &str,
    ready: &std::sync::atomic::AtomicBool,
) -> HttpReply {
    if method != "GET" {
        return HttpReply::text(405, "GET required\n");
    }
    if !query.is_empty() {
        return HttpReply::text(400, "query parameters are not supported\n");
    }
    if path == "/healthz" {
        eprintln!("h3s kubelet node={node}: GET /healthz -> 200");
        return HttpReply::text(200, "ok\n");
    }
    if ready.load(std::sync::atomic::Ordering::Relaxed) {
        eprintln!("h3s kubelet node={node}: GET /readyz -> 200");
        return HttpReply::text(200, "ok\n");
    }
    eprintln!("h3s kubelet node={node}: GET /readyz -> 503");
    HttpReply::text(
        503,
        "runtime not ready: CRI runtime is absent or not ready\n",
    )
}
async fn dispatch_runtime(
    path: &str,
    method: &str,
    pairs: &[(String, String)],
    runtime: Option<&runtime::Runtime>,
) -> HttpReply {
    match path {
        "/containerLogs" => container_logs(method, pairs, runtime),
        "/exec" => exec_sync(method, pairs, runtime).await,
        _ => HttpReply::text(404, "kubelet endpoint is not implemented\n"),
    }
}
fn container_logs(
    method: &str,
    pairs: &[(String, String)],
    runtime: Option<&runtime::Runtime>,
) -> HttpReply {
    if method != "GET" {
        return HttpReply::text(405, "GET required\n");
    }
    let Some(runtime) = runtime else {
        return HttpReply::text(501, "runtime is not configured\n");
    };
    let query = match parse_log_query(pairs) {
        Ok(q) => q,
        Err(HttpError(code, msg)) => return HttpReply::text(code, msg),
    };
    match runtime.read_container_log(query.uid, query.container, query.attempt) {
        Ok(bytes) => HttpReply {
            status: 200,
            content_type: "text/plain; charset=utf-8",
            body: Bytes::from(runtime::format_container_log(
                &bytes,
                query.timestamps,
                query.tail_lines,
                query.since_seconds,
                query.limit_bytes,
            )),
        },
        Err(_) => HttpReply::text(404, "container log not found\n"),
    }
}
/// # Errors
/// Returns HTTP 400 for duplicate or unsupported query parameters.
fn parse_log_params(
    pairs: &[(String, String)],
) -> std::result::Result<BTreeMap<&str, &str>, HttpError> {
    let mut q = BTreeMap::new();
    for (k, v) in pairs {
        if q.insert(k.as_str(), v.as_str()).is_some() {
            return Err(HttpError(400, "duplicate query parameter\n"));
        }
        if !matches!(
            k.as_str(),
            "uid"
                | "container"
                | "attempt"
                | "timestamps"
                | "tailLines"
                | "sinceSeconds"
                | "limitBytes"
        ) {
            return Err(HttpError(400, "unsupported log query parameter\n"));
        }
    }
    Ok(q)
}
/// # Errors
/// Returns HTTP 400 for missing or malformed log query fields.
fn parse_log_query(pairs: &[(String, String)]) -> std::result::Result<LogQuery<'_>, HttpError> {
    let q = parse_log_params(pairs)?;
    let (uid, container) = parse_log_ids(&q)?;
    parse_log_values(&q, uid, container)
}
/// # Errors
/// Returns HTTP 400 when a log query parameter is malformed.
fn parse_log_values<'a>(
    q: &BTreeMap<&'a str, &'a str>,
    uid: &'a str,
    container: &'a str,
) -> std::result::Result<LogQuery<'a>, HttpError> {
    Ok(LogQuery {
        uid,
        container,
        attempt: parse_u32_param(q.get("attempt").copied())?,
        timestamps: matches!(q.get("timestamps").copied(), Some("true" | "1")),
        tail_lines: parse_tail_lines(q.get("tailLines").copied())?,
        since_seconds: parse_since_seconds(q.get("sinceSeconds").copied())?,
        limit_bytes: parse_limit_bytes(q.get("limitBytes").copied())?,
    })
}
/// # Errors
/// Returns HTTP 400 when `sinceSeconds` is not a valid non-negative integer.
fn parse_since_seconds(value: Option<&str>) -> std::result::Result<Option<u64>, HttpError> {
    let Some(raw) = value else {
        return Ok(None);
    };
    raw.parse::<u64>()
        .map(Some)
        .map_err(|_error| HttpError(400, "invalid sinceSeconds\n"))
}
/// # Errors
/// Returns HTTP 400 when `limitBytes` is not a valid non-negative integer.
fn parse_limit_bytes(value: Option<&str>) -> std::result::Result<Option<usize>, HttpError> {
    let Some(raw) = value else {
        return Ok(None);
    };
    raw.parse::<usize>()
        .map(Some)
        .map_err(|_error| HttpError(400, "invalid limitBytes\n"))
}
/// # Errors
/// Returns HTTP 400 when `uid` or `container` is missing or invalid.
fn parse_log_ids<'a>(
    q: &BTreeMap<&'a str, &'a str>,
) -> std::result::Result<(&'a str, &'a str), HttpError> {
    let uid = q.get("uid").copied().unwrap_or("");
    let container = q.get("container").copied().unwrap_or("");
    if !valid_id(uid) || !valid_id(container) {
        return Err(HttpError(400, "uid and container are required\n"));
    }
    Ok((uid, container))
}
/// # Errors
/// Returns HTTP 400 when `attempt` is not a valid unsigned 32-bit integer.
fn parse_u32_param(value: Option<&str>) -> std::result::Result<u32, HttpError> {
    match value.unwrap_or("0").parse::<u32>() {
        Ok(n) => Ok(n),
        Err(_error) => Err(HttpError(400, "invalid attempt\n")),
    }
}
/// # Errors
/// Returns HTTP 400 when `tailLines` is not a valid non-negative integer.
fn parse_tail_lines(value: Option<&str>) -> std::result::Result<Option<usize>, HttpError> {
    let Some(raw) = value else {
        return Ok(None);
    };
    match raw.parse::<usize>() {
        Ok(n) => Ok(Some(n)),
        Err(_error) => Err(HttpError(400, "invalid tailLines\n")),
    }
}
/// # Errors
/// Returns HTTP 400 for invalid or duplicate exec query parameters.
fn parse_exec_query(pairs: &[(String, String)]) -> std::result::Result<ExecQuery, HttpError> {
    let mut query = ExecQuery {
        container_id: String::new(),
        timeout: 10,
        cmd: Vec::new(),
    };
    let mut seen_id = false;
    let mut seen_timeout = false;
    for (k, v) in pairs {
        apply_exec_entry(&mut query, &mut seen_id, &mut seen_timeout, k, v)?;
    }
    if !valid_id(&query.container_id) || query.cmd.is_empty() {
        return Err(HttpError(400, "containerId and command are required\n"));
    }
    Ok(query)
}
/// # Errors
/// Returns HTTP 400 for invalid or duplicate exec query parameters.
fn apply_exec_entry(
    query: &mut ExecQuery,
    seen_id: &mut bool,
    seen_timeout: &mut bool,
    key: &str,
    value: &str,
) -> std::result::Result<(), HttpError> {
    match key {
        "containerId" => set_once(seen_id, || query.container_id = value.to_owned()),
        "timeoutSeconds" => {
            let parsed = parse_exec_timeout(value)?;
            set_once(seen_timeout, || query.timeout = parsed)
        }
        "command" => apply_exec_command(query, value),
        _ => Err(HttpError(400, "unsupported exec query parameter\n")),
    }
}
/// # Errors
/// Returns HTTP 400 if a command element is empty.
fn apply_exec_command(query: &mut ExecQuery, value: &str) -> std::result::Result<(), HttpError> {
    if value.is_empty() {
        return Err(HttpError(400, "command must not be empty\n"));
    }
    query.cmd.push(value.to_owned());
    Ok(())
}
/// # Errors
/// Returns HTTP 400 when a single-value parameter is provided twice.
fn set_once(seen: &mut bool, apply: impl FnOnce()) -> std::result::Result<(), HttpError> {
    if *seen {
        return Err(HttpError(400, "duplicate query parameter\n"));
    }
    *seen = true;
    apply();
    Ok(())
}
/// # Errors
/// Returns HTTP 400 if `timeoutSeconds` is not an integer in `1..=30`.
fn parse_exec_timeout(value: &str) -> std::result::Result<i64, HttpError> {
    match value.parse::<i64>() {
        Ok(n) if (1..=30).contains(&n) => Ok(n),
        _ => Err(HttpError(400, "invalid timeoutSeconds\n")),
    }
}
async fn exec_sync(
    method: &str,
    pairs: &[(String, String)],
    runtime: Option<&runtime::Runtime>,
) -> HttpReply {
    if method != "POST" {
        return HttpReply::text(405, "POST required\n");
    }
    let Some(runtime) = runtime else {
        return HttpReply::text(501, "runtime is not configured\n");
    };
    let query = match parse_exec_query(pairs) {
        Ok(parsed) => parsed,
        Err(HttpError(code, msg)) => return HttpReply::text(code, msg),
    };
    match runtime
        .exec_sync(&query.container_id, query.cmd, query.timeout)
        .await
    {
        Ok(result) => encode_exec_result(&result),
        Err(_) => HttpReply::text(502, "exec failed\n"),
    }
}
fn encode_exec_result(result: &h3s_cri::v1::ExecSyncResponse) -> HttpReply {
    let body = serde_json::json!({
        "stdout": String::from_utf8_lossy(&result.stdout),
        "stderr": String::from_utf8_lossy(&result.stderr),
        "exitCode": result.exit_code
    });
    match serde_json::to_vec(&body) {
        Ok(bytes) => HttpReply {
            status: 200,
            content_type: "application/json",
            body: Bytes::from(bytes),
        },
        Err(_) => HttpReply::text(500, "exec encoding failed\n"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runtime(root: &std::path::Path) -> Option<runtime::Runtime> {
        runtime::Runtime::new(
            "unix:///nonexistent/h3s-cri.sock".into(),
            root.join("pods"),
            None,
            "youki".into(),
        )
        .ok()
    }

    fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
        items
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    /// # Panics
    /// Panics when container log validation returns the wrong status.
    #[test]
    fn container_logs_validates_method_runtime_and_query() {
        let dir = tempfile::tempdir();
        assert!(dir.is_ok(), "tempdir: {:?}", dir.as_ref().err());
        let Ok(dir) = dir else {
            return;
        };
        let runtime = runtime(dir.path());
        assert!(runtime.is_some(), "runtime fixture");
        let Some(runtime) = runtime else {
            return;
        };
        let ok = pairs(&[("uid", "u"), ("container", "c")]);
        assert_eq!(container_logs("POST", &ok, Some(&runtime)).status, 405);
        assert_eq!(container_logs("GET", &ok, None).status, 501);
        let cases = [
            (pairs(&[("uid", "a"), ("uid", "b")]), 400),
            (pairs(&[("other", "x")]), 400),
            (pairs(&[("uid", "../x"), ("container", "c")]), 400),
            (
                pairs(&[("uid", "u"), ("container", "c"), ("attempt", "x")]),
                400,
            ),
            (
                pairs(&[("uid", "u"), ("container", "c"), ("tailLines", "x")]),
                400,
            ),
            (ok, 404),
        ];
        for (query, expected) in cases {
            assert_eq!(
                container_logs("GET", &query, Some(&runtime)).status,
                expected,
                "query status for {query:?}"
            );
        }
    }

    fn exec_error_cases(ok: Vec<(String, String)>) -> Vec<(Vec<(String, String)>, u16)> {
        vec![
            (
                pairs(&[("containerId", "a"), ("containerId", "b"), ("command", "x")]),
                400,
            ),
            (
                pairs(&[
                    ("containerId", "a"),
                    ("timeoutSeconds", "1"),
                    ("timeoutSeconds", "2"),
                    ("command", "x"),
                ]),
                400,
            ),
            (
                pairs(&[
                    ("containerId", "a"),
                    ("timeoutSeconds", "0"),
                    ("command", "x"),
                ]),
                400,
            ),
            (pairs(&[("containerId", "a"), ("command", "")]), 400),
            (pairs(&[("containerId", "a"), ("other", "x")]), 400),
            (pairs(&[("command", "x")]), 400),
            (ok, 502),
        ]
    }

    /// # Panics
    /// Panics when exec validation returns the wrong status.
    #[tokio::test]
    async fn exec_sync_validates_method_runtime_and_query() {
        let dir = tempfile::tempdir();
        assert!(dir.is_ok(), "tempdir: {:?}", dir.as_ref().err());
        let Ok(dir) = dir else {
            return;
        };
        let runtime = runtime(dir.path());
        assert!(runtime.is_some(), "runtime fixture");
        let Some(runtime) = runtime else {
            return;
        };
        let ok = pairs(&[("containerId", "c"), ("command", "true")]);
        assert_eq!(exec_sync("GET", &ok, Some(&runtime)).await.status, 405);
        assert_eq!(exec_sync("POST", &ok, None).await.status, 501);
        for (query, expected) in exec_error_cases(ok) {
            assert_eq!(
                exec_sync("POST", &query, Some(&runtime)).await.status,
                expected,
                "exec status for {query:?}"
            );
        }
    }
    fn tls_client(pki: &h3s_certs::ClusterPki) -> Option<reqwest::Client> {
        let certs = reqwest::Certificate::from_pem_bundle(pki.ca_pem().as_bytes()).ok()?;
        reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .tls_certs_only(certs)
            .build()
            .ok()
    }

    async fn serve_status(
        pki: &h3s_certs::ClusterPki,
        status_line: &'static str,
        body: &'static str,
    ) -> Option<String> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.ok()?;
        let address = listener.local_addr().ok()?;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(pki.server_config().ok()?));
        tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut tls) = acceptor.accept(stream).await else {
                return;
            };
            let mut buffer = [0u8; 4096];
            drop(tokio::io::AsyncReadExt::read(&mut tls, &mut buffer).await);
            let response = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            drop(tokio::io::AsyncWriteExt::write_all(&mut tls, response.as_bytes()).await);
            drop(tokio::io::AsyncWriteExt::shutdown(&mut tls).await);
        });
        Some(format!("https://{address}/"))
    }

    async fn agent_for_status(
        pki: &h3s_certs::ClusterPki,
        dir: &std::path::Path,
        status_line: &'static str,
        body: &'static str,
    ) -> Option<Agent> {
        let endpoint = serve_status(pki, status_line, body).await?;
        let client = tls_client(pki)?;
        crate::test_agent(dir, Some(&endpoint), client)
    }

    /// # Panics
    /// Panics when configuration accepts wrong node/CA state or an unavailable serving API.
    #[tokio::test]
    async fn configuration_rejects_wrong_node_and_unavailable_serving_api() {
        let dir = tempfile::tempdir();
        assert!(dir.is_ok(), "tempdir: {:?}", dir.as_ref().err());
        let Ok(dir) = dir else {
            return;
        };
        let client = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .build();
        assert!(
            client.is_ok(),
            "client fixture: {:?}",
            client.as_ref().err()
        );
        let Ok(client) = client else {
            return;
        };
        let Some(agent) = crate::test_agent(dir.path(), None, client.clone()) else {
            return;
        };
        let wrong = serde_json::json!({"version":1,"node":"other","ca_pem":"","private_key_pem":"","csr_pem":"","certificate_pem":null});
        let write = std::fs::write(dir.path().join("serving.json"), wrong.to_string());
        assert!(write.is_ok(), "write serving fixture: {write:?}");
        let result = configuration_with_resolver(&agent).await.map(|(t, _)| t);
        assert!(result.is_err(), "wrong serving node rejected");
        let fresh = tempfile::tempdir();
        assert!(fresh.is_ok(), "fresh tempdir: {:?}", fresh.as_ref().err());
        let Ok(fresh) = fresh else {
            return;
        };
        let Some(fresh_agent) = crate::test_agent(fresh.path(), None, client) else {
            return;
        };
        let result = configuration_with_resolver(&fresh_agent)
            .await
            .map(|(t, _)| t);
        assert!(result.is_err(), "unavailable serving API rejected");
        let direct = fetch_serving(&fresh_agent, "csr").await;
        assert!(direct.is_err(), "fetch_serving fails without endpoints");
    }

    /// # Panics
    /// Panics when fetch_serving accepts a non-success HTTP status.
    #[tokio::test]
    async fn fetch_serving_rejects_non_success_status() {
        let root = tempfile::tempdir();
        assert!(root.is_ok(), "pki root: {:?}", root.as_ref().err());
        let Ok(root) = root else {
            return;
        };
        let pki = h3s_certs::ClusterPki::open_or_create(
            &root.path().join("tls"),
            &["localhost".into(), "127.0.0.1".into()],
        );
        assert!(pki.is_ok(), "pki fixture: {:?}", pki.as_ref().err());
        let Ok(pki) = pki else {
            return;
        };
        let agent = agent_for_status(&pki, root.path(), "500 Internal Server Error", "{}").await;
        assert!(agent.is_some(), "500 fixture");
        let Some(agent) = agent else {
            return;
        };
        let error = fetch_serving(&agent, "csr").await;
        assert!(
            matches!(error, Err(Error::Status(500))),
            "500 status rejected: {:?}",
            error.as_ref().err().map(ToString::to_string)
        );
    }

    /// # Panics
    /// Panics when fetch_serving does not parse a successful certificate response.
    #[tokio::test]
    async fn fetch_serving_parses_certificate() {
        let root = tempfile::tempdir();
        assert!(root.is_ok(), "pki root: {:?}", root.as_ref().err());
        let Ok(root) = root else {
            return;
        };
        let pki = h3s_certs::ClusterPki::open_or_create(
            &root.path().join("tls"),
            &["localhost".into(), "127.0.0.1".into()],
        );
        assert!(pki.is_ok(), "pki fixture: {:?}", pki.as_ref().err());
        let Ok(pki) = pki else {
            return;
        };
        let agent =
            agent_for_status(&pki, root.path(), "200 OK", r#"{"certificate_pem":"cert"}"#).await;
        assert!(agent.is_some(), "200 fixture");
        let Some(agent) = agent else {
            return;
        };
        let response = fetch_serving(&agent, "csr").await;
        assert_eq!(
            response.ok().map(|response| response.certificate_pem),
            Some("cert".into()),
            "certificate parsed"
        );
    }

    /// # Panics
    /// Panics if auth header checks or health responses regress.
    #[test]
    fn authorized_request_and_health_responses() {
        let empty = hyper::HeaderMap::new();
        assert!(authorized_request(true, &empty), "allowed clean headers");
        assert!(!authorized_request(false, &empty), "disallowed rejected");
        let mut auth = hyper::HeaderMap::new();
        auth.insert(
            "authorization",
            hyper::header::HeaderValue::from_static("Bearer x"),
        );
        assert!(
            !authorized_request(true, &auth),
            "authorization header rejected"
        );
        let mut imp = hyper::HeaderMap::new();
        imp.insert(
            "impersonate-user",
            hyper::header::HeaderValue::from_static("a"),
        );
        assert!(
            !authorized_request(true, &imp),
            "impersonate header rejected"
        );
        let ready = std::sync::atomic::AtomicBool::new(false);
        assert_eq!(
            health_response("/healthz", "POST", "", "n", &ready).status,
            405
        );
        assert_eq!(
            health_response("/healthz", "GET", "a=1", "n", &ready).status,
            400
        );
        assert_eq!(
            health_response("/healthz", "GET", "", "n", &ready).status,
            200
        );
        assert_eq!(
            health_response("/readyz", "GET", "", "n", &ready).status,
            503
        );
        ready.store(true, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(
            health_response("/readyz", "GET", "", "n", &ready).status,
            200
        );
    }

    /// # Panics
    /// Panics if runtime routing, exec encoding, or 200 log reading regresses.
    #[tokio::test]
    async fn dispatch_encode_and_container_logs_success() {
        assert_eq!(
            dispatch_runtime("/unknown", "GET", &[], None).await.status,
            404
        );
        assert_eq!(
            dispatch_runtime("/containerLogs", "GET", &[], None)
                .await
                .status,
            501
        );
        assert_eq!(
            dispatch_runtime("/exec", "POST", &[], None).await.status,
            501
        );
        let resp = encode_exec_result(&h3s_cri::v1::ExecSyncResponse {
            stdout: b"ok".to_vec(),
            stderr: b"err".to_vec(),
            exit_code: 3,
        });
        assert_eq!(resp.status, 200, "exec encoding status");
        let Some(dir) = tempfile::tempdir().ok() else {
            return;
        };
        let Some(rt) = runtime(dir.path()) else {
            return;
        };
        let log_file = rt.container_log_file("u", "c", 0);
        if let Some(parent) = log_file.parent() {
            assert!(std::fs::create_dir_all(parent).is_ok(), "create log dir");
        }
        assert!(
            std::fs::write(&log_file, b"hello\nworld\n").is_ok(),
            "write log"
        );
        let q = pairs(&[
            ("uid", "u"),
            ("container", "c"),
            ("tailLines", "1"),
            ("timestamps", "true"),
        ]);
        assert_eq!(container_logs("GET", &q, Some(&rt)).status, 200);
    }

    /// # Panics
    /// Panics when sinceSeconds/limitBytes query parsing or filtering regresses.
    #[tokio::test]
    async fn container_logs_applies_since_seconds_and_limit_bytes() {
        let Some(dir) = tempfile::tempdir().ok() else {
            return;
        };
        let Some(rt) = runtime(dir.path()) else {
            return;
        };
        let log_file = rt.container_log_file("u", "c", 0);
        if let Some(parent) = log_file.parent() {
            assert!(std::fs::create_dir_all(parent).is_ok(), "create log dir");
        }
        let content = b"2999-01-01T00:00:00Z stdout F newer\n";
        assert!(std::fs::write(&log_file, content).is_ok(), "write log");
        let path = pairs(&[
            ("uid", "u"),
            ("container", "c"),
            ("sinceSeconds", "60"),
            ("limitBytes", "5"),
        ]);
        let reply = container_logs("GET", &path, Some(&rt));
        assert_eq!(reply.status, 200, "window success");
        assert_eq!(reply.body.as_ref(), b"newer", "limitBytes truncation");
        for (name, value) in [("sinceSeconds", "x"), ("limitBytes", "x")] {
            let bad = pairs(&[("uid", "u"), ("container", "c"), (name, value)]);
            assert_eq!(
                container_logs("GET", &bad, Some(&rt)).status,
                400,
                "invalid {name}"
            );
        }
    }

    /// # Panics
    /// Panics if serving identity validation or persistence regresses.
    #[tokio::test]
    async fn serving_validation_and_reload_checks() {
        let Some(root) = tempfile::tempdir().ok() else {
            return;
        };
        let Some(pki) = h3s_certs::ClusterPki::open_or_create(
            &root.path().join("tls"),
            &["localhost".into(), "127.0.0.1".into()],
        )
        .ok() else {
            return;
        };
        let Some(mut agent) = agent_for_status(&pki, root.path(), "200 OK", "{}").await else {
            return;
        };
        agent.ca_pem = pki.ca_pem().to_owned();
        let mut s = Serving {
            version: 1,
            node: agent.name.clone(),
            ca_pem: agent.ca_pem.clone(),
            private_key_pem: "k".repeat(3000),
            csr_pem: "c".into(),
            certificate_pem: None,
        };
        assert!(validate_serving(&agent, &s).is_ok(), "matching serving");
        s.version = 2;
        assert!(validate_serving(&agent, &s).is_err(), "wrong version");
        assert!(
            verify_serving_cert(&agent, "bad", "bad").is_err(),
            "bad cert"
        );
        let path = agent.agent_dir.join("serving.json");
        use std::os::unix::fs::PermissionsExt;
        assert!(
            std::fs::set_permissions(&agent.agent_dir, std::fs::Permissions::from_mode(0o700))
                .is_ok(),
            "chmod"
        );
        s.version = 1;
        assert!(
            write_serving(&path, &s, false).is_ok(),
            "write >2KiB serving"
        );
        assert!(
            load_or_create_serving(&agent, &path).is_ok(),
            "read >2KiB serving"
        );
        let q = pairs(&[
            ("containerId", "a"),
            ("timeoutSeconds", "15"),
            ("command", "x"),
        ]);
        assert_eq!(parse_exec_query(&q).ok().map(|p| p.timeout), Some(15));
        assert_eq!(HttpReply::text(204, "").into_response().status(), 204);
    }

    /// # Panics
    /// Panics if configuration fails to fetch, persist, or reload a cached cert.
    #[tokio::test]
    async fn configuration_fetches_and_caches_serving_cert() {
        let Some(root) = tempfile::tempdir().ok() else {
            return;
        };
        let Some(pki) = h3s_certs::ClusterPki::open_or_create(
            &root.path().join("tls"),
            &["localhost".into(), "127.0.0.1".into()],
        )
        .ok() else {
            return;
        };
        let Some((key, csr)) = h3s_certs::node_key_and_csr().ok() else {
            return;
        };
        let Some(cert) = pki.sign_kubelet_csr("worker", &csr).ok() else {
            return;
        };
        let body: &'static str = Box::leak(
            serde_json::json!({"certificate_pem": cert})
                .to_string()
                .into_boxed_str(),
        );
        let Some(mut agent) = agent_for_status(&pki, root.path(), "200 OK", body).await else {
            return;
        };
        agent.ca_pem = pki.ca_pem().to_owned();
        use std::os::unix::fs::PermissionsExt;
        assert!(
            std::fs::set_permissions(&agent.agent_dir, std::fs::Permissions::from_mode(0o700))
                .is_ok(),
            "chmod 0700"
        );
        let path = agent.agent_dir.join("serving.json");
        let s = Serving {
            version: 1,
            node: agent.name.clone(),
            ca_pem: agent.ca_pem.clone(),
            private_key_pem: key,
            csr_pem: csr,
            certificate_pem: None,
        };
        assert!(write_serving(&path, &s, false).is_ok(), "write serving");
        assert!(
            configuration_with_resolver(&agent)
                .await
                .map(|(t, _)| t)
                .is_ok(),
            "fetch and save cert"
        );
        assert!(
            configuration_with_resolver(&agent)
                .await
                .map(|(t, _)| t)
                .is_ok(),
            "reload cached cert"
        );
    }

    /// # Panics
    /// Panics if serving refuses valid loopback mTLS health checks.
    #[tokio::test]
    async fn serve_and_handle_loopback_healthz() {
        let root = tempfile::tempdir().expect("tempdir");
        let pki =
            h3s_certs::ClusterPki::open_or_create(&root.path().join("tls"), &["localhost".into()])
                .expect("pki");
        let (key, csr) = h3s_certs::node_key_and_csr().expect("csr");
        let cert = pki.sign_kubelet_csr("worker", &csr).expect("sign");
        let srv_id = h3s_certs::Identity::from_pem(cert, key).expect("srv_id");
        let cli_id = pki
            .issue_client(h3s_api::KUBELET_CLIENT_ID, None)
            .expect("cli_id");
        let tls = h3s_certs::kubelet_server_config(pki.ca_pem(), &srv_id, "worker").expect("tls");
        let cli_tls = pki.client_config(Some(&cli_id)).expect("cli_tls");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let ready = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let task = tokio::spawn(serve(listener, tls, "worker".into(), ready, None));
        let dns = h3s_certs::kubelet_dns_name("worker");
        let http = reqwest::Client::builder()
            .use_preconfigured_tls(cli_tls)
            .no_proxy()
            .resolve(&dns, ([127, 0, 0, 1], port).into())
            .build()
            .expect("http");
        let ok = http
            .get(format!("https://{dns}:{port}/healthz"))
            .send()
            .await
            .expect("get")
            .status()
            .as_u16();
        let nf = http
            .get(format!("https://{dns}:{port}/unknown"))
            .send()
            .await
            .expect("get2")
            .status()
            .as_u16();
        task.abort();
        assert_eq!((ok, nf), (200, 404));
    }
    /// # Panics
    async fn serving_renew_fixture(
        dir: &std::path::Path,
    ) -> (
        Agent,
        h3s_certs::ReloadableServerCert,
        Identity,
        tokio::task::JoinHandle<()>,
    ) {
        let pki =
            h3s_certs::ClusterPki::open_or_create(&dir.join("pki"), &["localhost".to_owned()])
                .expect("pki");
        let agent_dir = dir.join("agent");
        private::directory(&agent_dir).expect("agent dir");
        let (key, csr) = h3s_certs::node_key_and_csr().expect("csr");
        let first_cert = pki.sign_kubelet_csr("worker", &csr).expect("serving 1");
        let second_cert = pki.sign_kubelet_csr("worker", &csr).expect("serving 2");
        let first_id = Identity::from_pem(first_cert.clone(), key.clone()).expect("id 1");
        let second_id = Identity::from_pem(second_cert.clone(), key.clone()).expect("id 2");
        let state = Serving {
            version: 1,
            node: "worker".to_owned(),
            ca_pem: pki.ca_pem().to_owned(),
            private_key_pem: key,
            csr_pem: csr,
            certificate_pem: Some(first_cert),
        };
        write_serving(&agent_dir.join("serving.json"), &state, false).expect("write serving");
        let (endpoint, task) = spawn_serving_reply(second_cert).await;
        let client = reqwest::Client::new();
        let mut agent = crate::test_agent(&agent_dir, Some(&endpoint), client).expect("agent");
        agent.ca_pem = pki.ca_pem().to_owned();
        let resolver = h3s_certs::ReloadableServerCert::from_identity(&first_id).expect("resolver");
        (agent, resolver, second_id, task)
    }

    /// # Panics
    /// Panics when serving renewal skips an expiring certificate or touches kubeconfig mode.
    #[tokio::test]
    async fn serving_renewal_swaps_live_resolver_and_skips_kubeconfig() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut agent, resolver, second_id, task) = serving_renew_fixture(dir.path()).await;
        agent.join_mode = crate::JoinMode::Kubeconfig;
        assert!(
            !agent
                .renew_serving_cert_if_expiring(&resolver, time::Duration::days(400))
                .await
                .expect("kubeconfig noop"),
            "kubeconfig mode never calls /v1-h3s/serving"
        );
        agent.join_mode = crate::JoinMode::H3s;
        assert!(
            !agent
                .renew_serving_cert_if_expiring(&resolver, time::Duration::days(1))
                .await
                .expect("fresh serving"),
            "fresh serving cert is skipped"
        );
        assert!(
            agent
                .renew_serving_cert_if_expiring(&resolver, time::Duration::days(400))
                .await
                .expect("rotate serving"),
            "expiring serving cert rotates"
        );
        assert_eq!(
            resolver.current().cert.first().expect("leaf").as_ref(),
            second_id.certificate_der().expect("der").as_ref(),
            "serving resolver updated"
        );
        task.abort();
    }

    /// # Panics
    async fn spawn_serving_reply(cert_pem: String) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let body = serde_json::json!({"certificate_pem": cert_pem}).to_string();
        let task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                drop(sock.read(&mut buf).await);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                drop(sock.write_all(resp.as_bytes()).await);
            }
        });
        (format!("http://{addr}"), task)
    }
}
