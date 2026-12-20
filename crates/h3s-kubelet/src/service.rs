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

/// Caller holds the agent directory's lifetime process lock.
pub async fn configuration(agent: &Agent) -> Result<rustls::ServerConfig> {
    let path = agent.agent_dir.join("serving.json");
    let mut state: Serving = if path.try_exists()? {
        serde_json::from_slice(&private::read(&path, 1024 * 1024)?)
            .map_err(|_| Error::Configuration("corrupt kubelet serving identity"))?
    } else {
        let (key, csr) = h3s_certs::node_key_and_csr()?;
        let state = Serving {
            version: 1,
            node: agent.name.clone(),
            ca_pem: agent.ca_pem.clone(),
            private_key_pem: key,
            csr_pem: csr,
            certificate_pem: None,
        };
        private::write(
            &path,
            &serde_json::to_vec(&state).expect("serving identity serialization"),
            false,
        )?;
        state
    };
    if state.version != 1 || state.node != agent.name || state.ca_pem != agent.ca_pem {
        return Err(Error::Configuration(
            "kubelet identity belongs to another node/CA or unsupported format",
        ));
    }
    if state.certificate_pem.is_none() {
        let certificate = fetch_serving(agent, &state.csr_pem).await?;
        let identity = Identity::from_pem(
            certificate.certificate_pem.clone(),
            state.private_key_pem.clone(),
        )?;
        h3s_certs::kubelet_server_config(&agent.ca_pem, &identity, &agent.name)?;
        state.certificate_pem = Some(certificate.certificate_pem);
        private::write(
            &path,
            &serde_json::to_vec(&state).expect("serving identity serialization"),
            true,
        )?;
    }
    let identity = Identity::from_pem(
        state.certificate_pem.expect("serving certificate"),
        state.private_key_pem,
    )?;
    Ok(h3s_certs::kubelet_server_config(
        &agent.ca_pem,
        &identity,
        &agent.name,
    )?)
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
async fn handle(
    request: Request<Incoming>,
    allowed: bool,
    node: String,
    ready: Arc<std::sync::atomic::AtomicBool>,
    runtime: Option<Arc<runtime::Runtime>>,
) -> std::result::Result<Response<Full<Bytes>>, Infallible> {
    if !allowed
        || request.headers().contains_key("authorization")
        || request
            .headers()
            .keys()
            .any(|k| k.as_str().starts_with("impersonate-"))
    {
        return Ok(text(403, "kubelet client identity required\n"));
    }
    let path = request.uri().path().to_owned();
    let method = request.method().as_str().to_owned();
    let query = request.uri().query().unwrap_or("").to_owned();
    if matches!(path.as_str(), "/healthz" | "/readyz") {
        if method != "GET" {
            return Ok(text(405, "GET required\n"));
        }
        if !query.is_empty() {
            return Ok(text(400, "query parameters are not supported\n"));
        }
        return Ok(match path.as_str() {
            "/healthz" => {
                eprintln!("h3s kubelet node={node}: GET /healthz -> 200");
                text(200, "ok\n")
            }
            "/readyz" if ready.load(std::sync::atomic::Ordering::Relaxed) => {
                eprintln!("h3s kubelet node={node}: GET /readyz -> 200");
                text(200, "ok\n")
            }
            _ => {
                eprintln!("h3s kubelet node={node}: GET /readyz -> 503");
                text(
                    503,
                    "runtime not ready: CRI runtime is absent or not ready\n",
                )
            }
        });
    }
    let pairs: Vec<(String, String)> = serde_urlencoded::from_str(&query).unwrap_or_default();
    if path == "/containerLogs" {
        return Ok(container_logs(method, &pairs, runtime.as_deref()));
    }
    if path == "/exec" {
        return Ok(exec_sync(method, &pairs, runtime.as_deref()).await);
    }
    Ok(text(404, "kubelet endpoint is not implemented\n"))
}
fn container_logs(
    method: String,
    pairs: &[(String, String)],
    runtime: Option<&runtime::Runtime>,
) -> Response<Full<Bytes>> {
    if method != "GET" {
        return text(405, "GET required\n");
    }
    let Some(runtime) = runtime else {
        return text(501, "runtime is not configured\n");
    };
    let mut q = BTreeMap::new();
    for (k, v) in pairs {
        if q.insert(k.as_str(), v.as_str()).is_some() {
            return text(400, "duplicate query parameter\n");
        }
        if !matches!(
            k.as_str(),
            "uid" | "container" | "attempt" | "timestamps" | "tailLines"
        ) {
            return text(400, "unsupported log query parameter\n");
        }
    }
    let uid = q.get("uid").copied().unwrap_or("");
    let container = q.get("container").copied().unwrap_or("");
    if !valid_id(uid) || !valid_id(container) {
        return text(400, "uid and container are required\n");
    }
    let attempt = match q.get("attempt").copied().unwrap_or("0").parse::<u32>() {
        Ok(n) => n,
        Err(_) => return text(400, "invalid attempt\n"),
    };
    let timestamps = matches!(q.get("timestamps").copied(), Some("true") | Some("1"));
    let tail_lines = match q.get("tailLines") {
        None => None,
        Some(v) => match v.parse::<usize>() {
            Ok(n) => Some(n),
            Err(_) => return text(400, "invalid tailLines\n"),
        },
    };
    match runtime.read_container_log(uid, container, attempt) {
        Ok(bytes) => reply(
            200,
            "text/plain; charset=utf-8",
            Bytes::from(runtime::format_container_log(
                &bytes, timestamps, tail_lines,
            )),
        ),
        Err(_) => text(404, "container log not found\n"),
    }
}
async fn exec_sync(
    method: String,
    pairs: &[(String, String)],
    runtime: Option<&runtime::Runtime>,
) -> Response<Full<Bytes>> {
    if method != "POST" {
        return text(405, "POST required\n");
    }
    let Some(runtime) = runtime else {
        return text(501, "runtime is not configured\n");
    };
    let mut container_id = "";
    let mut timeout = 10i64;
    let mut cmd = Vec::new();
    let mut seen_id = false;
    let mut seen_timeout = false;
    for (k, v) in pairs {
        match k.as_str() {
            "containerId" => {
                if seen_id {
                    return text(400, "duplicate query parameter\n");
                }
                seen_id = true;
                container_id = v;
            }
            "timeoutSeconds" => {
                if seen_timeout {
                    return text(400, "duplicate query parameter\n");
                }
                seen_timeout = true;
                match v.parse::<i64>() {
                    Ok(n) if (1..=30).contains(&n) => timeout = n,
                    _ => return text(400, "invalid timeoutSeconds\n"),
                }
            }
            "command" => {
                if v.is_empty() {
                    return text(400, "command must not be empty\n");
                }
                cmd.push(v.clone());
            }
            _ => return text(400, "unsupported exec query parameter\n"),
        }
    }
    if !valid_id(container_id) || cmd.is_empty() {
        return text(400, "containerId and command are required\n");
    }
    match runtime.exec_sync(container_id, cmd, timeout).await {
        Ok(result) => reply(
            200,
            "application/json",
            Bytes::from(
                serde_json::to_vec(&serde_json::json!({
                    "stdout": String::from_utf8_lossy(&result.stdout),
                    "stderr": String::from_utf8_lossy(&result.stderr),
                    "exitCode": result.exit_code
                }))
                .expect("exec JSON"),
            ),
        ),
        Err(_) => text(502, "exec failed\n"),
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
        assert_eq!(
            container_logs("POST".into(), &ok, Some(&runtime)).status(),
            405
        );
        assert_eq!(container_logs("GET".into(), &ok, None).status(), 501);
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
                container_logs("GET".into(), &query, Some(&runtime)).status(),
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
        assert_eq!(
            exec_sync("GET".into(), &ok, Some(&runtime)).await.status(),
            405
        );
        assert_eq!(exec_sync("POST".into(), &ok, None).await.status(), 501);
        for (query, expected) in exec_error_cases(ok) {
            assert_eq!(
                exec_sync("POST".into(), &query, Some(&runtime))
                    .await
                    .status(),
                expected,
                "exec status for {query:?}"
            );
        }
    }
    fn tls_client(pki: &h3s_certs::ClusterPki) -> Option<reqwest::Client> {
        let cert = reqwest::Certificate::from_pem(pki.ca_pem().as_bytes()).ok()?;
        reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .tls_certs_only([cert])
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
        let result = configuration(&agent).await;
        assert!(result.is_err(), "wrong serving node rejected");
        let fresh = tempfile::tempdir();
        assert!(fresh.is_ok(), "fresh tempdir: {:?}", fresh.as_ref().err());
        let Ok(fresh) = fresh else {
            return;
        };
        let Some(fresh_agent) = crate::test_agent(fresh.path(), None, client) else {
            return;
        };
        let result = configuration(&fresh_agent).await;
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
}
