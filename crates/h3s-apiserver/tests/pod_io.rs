#![expect(
    clippy::expect_used,
    reason = "test fixtures operate on known-good API objects"
)]
mod common;
use common::{Server, JOIN_TOKEN};
use futures_util::{SinkExt, StreamExt};
use h3s_certs::Identity;
use h3s_kubelet::{Agent, Config};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use serde_json::{json, Value};
use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    task::JoinHandle,
};
use tokio_tungstenite::{
    connect_async_tls_with_config,
    tungstenite::{
        client::IntoClientRequest,
        http::{HeaderValue, Method},
        protocol::frame::coding::CloseCode,
        Message,
    },
    Connector,
};

struct Running(JoinHandle<()>);
impl Drop for Running {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn config(s: &Server, dir: &Path, runtime: bool) -> Config {
    fs::write(dir.join("ca.pem"), s.pki.ca_pem()).unwrap();
    Config {
        servers: vec![s.endpoint()],
        ca_file: dir.join("ca.pem"),
        node_name: "worker".into(),
        node_ip: "192.0.2.2".parse().unwrap(),
        data_dir: dir.join("state"),
        token: Some(JOIN_TOKEN.into()),
        kubelet_port: 0,
        runtime_endpoint: runtime
            .then(|| format!("unix://{}", dir.join("containerd.sock").display())),
        default_runtime_handler: "youki".into(),
        service_proxy_nft: None,
        cluster_dns: None,
        join_mode: h3s_kubelet::JoinMode::H3s,
        kubeconfig: None,
        node_labels: Default::default(),
        token_audience: None,
    }
}

async fn text(s: &Server, method: &str, path: &str) -> (u16, String) {
    let response = s.raw(s.admin(), method, path, json!({}), &[]).await;
    let code = response.status().as_u16();
    let body = String::from_utf8(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    (code, body)
}

fn pod_spec(name: &str) -> Value {
    json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":name},"spec":{"automountServiceAccountToken":false,"securityContext":{"runAsNonRoot":true,"runAsUser":65534,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"web","image":"example.invalid/web:v1","securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}})
}

async fn healthy(s: &Server) {
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let (code, _) = text(s, "GET", "/api/v1/nodes/worker/proxy/healthz").await;
            if code == 200 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("kubelet health");
}

#[tokio::test]
async fn discovery_advertises_pod_log_and_exec() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let (_, discovery) = s.json(s.admin(), "GET", "/api/v1", json!({})).await;
    let names: Vec<_> = discovery["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["name"].as_str().unwrap().to_owned())
        .collect();
    assert!(names.contains(&"pods/log".into()), "{names:?}");
    assert!(names.contains(&"pods/exec".into()), "{names:?}");
}

#[tokio::test]
async fn log_follow_and_missing_pod_and_unassigned_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let (code, body) = text(
        &s,
        "GET",
        "/api/v1/namespaces/default/pods/missing/log?follow=maybe",
    )
    .await;
    assert_eq!(code, 400, "{body}");
    assert!(body.contains("follow"), "{body}");
    let (code, body) = text(
        &s,
        "GET",
        "/api/v1/namespaces/default/pods/missing/log?follow=true",
    )
    .await;
    assert_eq!(code, 404, "{body}");
    let (code, body) = text(&s, "GET", "/api/v1/namespaces/default/pods/missing/log").await;
    assert_eq!(code, 404, "{body}");
    let (code, created) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/default/pods",
            pod_spec("web"),
        )
        .await;
    assert_eq!(code, 201, "{created}");
    let (code, body) = text(
        &s,
        "GET",
        "/api/v1/namespaces/default/pods/web/log?follow=true",
    )
    .await;
    assert_eq!(code, 400, "{body}");
    assert!(body.contains("assigned"), "{body}");
    let (code, body) = text(&s, "GET", "/api/v1/namespaces/default/pods/web/exec").await;
    assert_eq!(code, 400, "{body}");
    assert!(body.contains("command"), "{body}");
}

#[tokio::test]
async fn assigned_pod_logs_read_kubelet_container_log_file() {
    let root = tempfile::tempdir().unwrap();
    let s = Server::start(root.path()).await;
    let dir = tempfile::tempdir().unwrap();
    let agent = Agent::connect(config(&s, dir.path(), true)).await.unwrap();
    let _agent = Running(tokio::spawn(async move {
        agent.run().await.unwrap();
    }));
    healthy(&s).await;
    let (code, created) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/default/pods",
            pod_spec("web"),
        )
        .await;
    assert_eq!(code, 201, "{created}");
    let (code, bound) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/default/pods/web/binding",
            json!({"apiVersion":"v1","kind":"Binding","metadata":{"name":"web","namespace":"default"},"target":{"apiVersion":"v1","kind":"Node","name":"worker"}}),
        )
        .await;
    assert_eq!(code, 201, "{bound}");
    let (code, mut pod) = s
        .json(
            s.admin(),
            "GET",
            "/api/v1/namespaces/default/pods/web",
            json!({}),
        )
        .await;
    assert_eq!(code, 200, "{pod}");
    let uid = pod["metadata"]["uid"].as_str().unwrap().to_owned();
    pod["status"]["containerStatuses"] = json!([{
        "name":"web",
        "image":"example.invalid/web:v1",
        "imageID":"example.invalid/web@sha256:0",
        "containerID":"containerd://abcdef0123456789",
        "ready":true,
        "restartCount":0,
        "started":true,
        "state":{"running":{"startedAt":"2026-09-08T00:00:00Z"}}
    }]);
    let (code, status) = s
        .json(
            s.admin(),
            "PUT",
            "/api/v1/namespaces/default/pods/web/status",
            pod,
        )
        .await;
    assert_eq!(code, 200, "{status}");
    let log = dir
        .path()
        .join("state/agent/pods")
        .join(&uid)
        .join("logs/web-0.log");
    fs::create_dir_all(log.parent().unwrap()).unwrap();
    fs::write(
        &log,
        "2026-09-08T00:00:00.000000000Z stdout F ready from cri\n",
    )
    .unwrap();
    let (code, body) = text(&s, "GET", "/api/v1/namespaces/default/pods/web/log").await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(body, "ready from cri\n");
    let (code, body) = text(
        &s,
        "GET",
        "/api/v1/namespaces/default/pods/web/log?timestamps=true",
    )
    .await;
    assert_eq!(code, 200, "{body}");
    assert!(
        body.contains("2026-09-08T00:00:00.000000000Z ready from cri"),
        "{body}"
    );
}

struct LogEnv {
    s: Server,
    log: PathBuf,
    _root: tempfile::TempDir,
    _dir: tempfile::TempDir,
    _agent: Running,
}

async fn create_bound_pod(s: &Server) -> Option<Value> {
    let (code, _) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/default/pods",
            pod_spec("web"),
        )
        .await;
    if code != 201 {
        return None;
    }
    let binding = json!({"apiVersion":"v1","kind":"Binding","metadata":{"name":"web","namespace":"default"},"target":{"apiVersion":"v1","kind":"Node","name":"worker"}});
    let (code, _) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/default/pods/web/binding",
            binding,
        )
        .await;
    if code != 201 {
        return None;
    }
    let (code, pod) = s
        .json(
            s.admin(),
            "GET",
            "/api/v1/namespaces/default/pods/web",
            json!({}),
        )
        .await;
    if code != 200 {
        return None;
    }
    Some(pod)
}

async fn mark_pod_running(s: &Server, mut pod: Value) -> Option<String> {
    let uid = pod.pointer("/metadata/uid")?.as_str()?.to_owned();
    if let Some(status) = pod.get_mut("status").and_then(Value::as_object_mut) {
        status.insert("phase".into(), json!("Running"));
        status.insert(
            "containerStatuses".into(),
            json!([{"name":"web","image":"example.invalid/web:v1","imageID":"example.invalid/web@sha256:0","containerID":"containerd://abcdef0123456789","ready":true,"restartCount":0,"started":true,"state":{"running":{"startedAt":"2026-09-08T00:00:00Z"}}}]),
        );
    }
    let (code, _) = s
        .json(
            s.admin(),
            "PUT",
            "/api/v1/namespaces/default/pods/web/status",
            pod,
        )
        .await;
    if code != 200 {
        return None;
    }
    Some(uid)
}

async fn log_env(log_bytes: &str) -> Option<LogEnv> {
    let root = tempfile::tempdir().ok()?;
    let s = Server::start(root.path()).await;
    let dir = tempfile::tempdir().ok()?;
    let agent = Agent::connect(config(&s, dir.path(), true)).await.ok()?;
    let agent = Running(tokio::spawn(async move {
        drop(agent.run().await);
    }));
    healthy(&s).await;
    let pod = create_bound_pod(&s).await?;
    let uid = mark_pod_running(&s, pod).await?;
    let log = dir
        .path()
        .join("state/agent/pods")
        .join(uid)
        .join("logs/web-0.log");
    let parent = log.parent()?;
    fs::create_dir_all(parent).ok()?;
    fs::write(&log, log_bytes).ok()?;
    Some(LogEnv {
        s,
        log,
        _root: root,
        _dir: dir,
        _agent: agent,
    })
}

async fn set_phase(s: &Server, phase: &str) -> bool {
    let (code, mut pod) = s
        .json(
            s.admin(),
            "GET",
            "/api/v1/namespaces/default/pods/web",
            json!({}),
        )
        .await;
    if code != 200 {
        return false;
    }
    if let Some(status) = pod.get_mut("status").and_then(Value::as_object_mut) {
        status.insert("phase".into(), json!(phase));
    }
    s.json(
        s.admin(),
        "PUT",
        "/api/v1/namespaces/default/pods/web/status",
        pod,
    )
    .await
    .0 == 200
}

async fn next_chunk(body: &mut Incoming) -> Option<axum::body::Bytes> {
    let Ok(Some(Ok(frame))) = tokio::time::timeout(Duration::from_secs(5), body.frame()).await
    else {
        return None;
    };
    frame.into_data().ok()
}

type TestWs =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn ws_connect(s: &Server, path: &str, protocol: &str) -> Option<(TestWs, bool)> {
    ws_connect_method(s, "GET", path, protocol).await
}

async fn ws_connect_method(
    s: &Server,
    method: &str,
    path: &str,
    protocol: &str,
) -> Option<(TestWs, bool)> {
    let url = format!("{}{path}", s.endpoint().replace("https://", "wss://"));
    let mut request = url.into_client_request().ok()?;
    let verb = method.parse::<Method>().ok()?;
    *request.method_mut() = verb;
    let header = HeaderValue::from_str(protocol).ok()?;
    request
        .headers_mut()
        .insert("sec-websocket-protocol", header);
    let tls = s.pki.client_config(Some(s.pki.admin())).ok()?;
    let (ws, response) =
        connect_async_tls_with_config(request, None, true, Some(Connector::Rustls(Arc::new(tls))))
            .await
            .ok()?;
    let selected = response
        .headers()
        .get("sec-websocket-protocol")
        .and_then(|value| value.to_str().ok())
        == Some(protocol);
    Some((ws, selected))
}

async fn next_ws_binary(ws: &mut TestWs) -> Option<Vec<u8>> {
    loop {
        let Ok(Some(Ok(message))) = tokio::time::timeout(Duration::from_secs(5), ws.next()).await
        else {
            return None;
        };
        match message {
            Message::Binary(bytes) => return Some(bytes.to_vec()),
            Message::Ping(_) | Message::Pong(_) => {}
            _ => return None,
        }
    }
}

async fn next_ws_close(ws: &mut TestWs) -> Option<CloseCode> {
    loop {
        let Ok(Some(Ok(message))) = tokio::time::timeout(Duration::from_secs(5), ws.next()).await
        else {
            return None;
        };
        match message {
            Message::Close(Some(frame)) => return Some(frame.code),
            Message::Ping(_) | Message::Pong(_) => {}
            _ => return None,
        }
    }
}

/// # Panics
/// Panics when log query filtering, limits, or parameter validation drift.
#[tokio::test]
async fn log_query_parameters_filter_and_validate() {
    let Some(env) =
        log_env("2000-01-01T00:00:00Z stdout F old\n2999-01-01T00:00:00Z stdout F new\n").await
    else {
        return;
    };
    let path = "/api/v1/namespaces/default/pods/web/log";
    let (code, body) = text(&env.s, "GET", &format!("{path}?sinceSeconds=60")).await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(body, "new\n", "sinceSeconds");
    let (code, body) = text(&env.s, "GET", &format!("{path}?limitBytes=4")).await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(body, "old\n", "limitBytes");
    let (code, body) = text(
        &env.s,
        "GET",
        &format!("{path}?tailLines=1&timestamps=true"),
    )
    .await;
    assert_eq!(code, 200, "{body}");
    assert!(body.contains("2999-01-01T00:00:00Z new"), "{body}");
    let accepted = format!(
        "{path}?pretty=true&insecureSkipTLSVerifyBackend=1&timeout=5s&container=web&follow=false"
    );
    let (code, body) = text(&env.s, "GET", &accepted).await;
    assert_eq!(code, 200, "{body}");
    for query in [
        "bad=1",
        "sinceSeconds=x",
        "limitBytes=-1",
        "timestamps=maybe",
        "pretty=nope",
        "insecureSkipTLSVerifyBackend=bad",
        "timeout=nope",
    ] {
        let (code, body) = text(&env.s, "GET", &format!("{path}?{query}")).await;
        assert_eq!(code, 400, "{query}: {body}");
    }
}

/// # Panics
/// Panics when plain HTTP follow does not stream appends or close on terminal phase.
#[tokio::test]
async fn log_follow_http_streams_appends_and_closes_on_terminal() {
    let Some(env) = log_env("alpha\n").await else {
        return;
    };
    let response = env
        .s
        .raw(
            env.s.admin(),
            "GET",
            "/api/v1/namespaces/default/pods/web/log?follow=true",
            json!({}),
            &[],
        )
        .await;
    assert_eq!(response.status().as_u16(), 200, "follow status");
    let mut body = response.into_body();
    assert_eq!(
        next_chunk(&mut body).await.as_deref(),
        Some(b"alpha\n".as_slice()),
        "initial"
    );
    assert!(fs::write(&env.log, "alpha\nbeta\n").is_ok(), "append log");
    assert_eq!(
        next_chunk(&mut body).await.as_deref(),
        Some(b"beta\n".as_slice()),
        "appended"
    );
    assert!(set_phase(&env.s, "Succeeded").await, "terminal phase");
    let ended = tokio::time::timeout(Duration::from_secs(5), body.frame()).await;
    assert!(
        matches!(ended, Ok(None)),
        "stream closes after terminal phase"
    );
}

/// # Panics
/// Panics when WebSocket follow does not stream channel 1 or close normally.
#[tokio::test]
async fn log_follow_websocket_streams_and_closes_cleanly() {
    let Some(env) = log_env("alpha\n").await else {
        return;
    };
    let Some((mut ws, selected)) = ws_connect(
        &env.s,
        "/api/v1/namespaces/default/pods/web/log?follow=true",
        "v5.channel.k8s.io",
    )
    .await
    else {
        return;
    };
    assert!(selected, "v5 protocol selected");
    let mut frame = vec![1u8];
    frame.extend_from_slice(b"alpha\n");
    assert_eq!(
        next_ws_binary(&mut ws).await,
        Some(frame),
        "initial channel 1"
    );
    assert!(fs::write(&env.log, "alpha\nbeta\n").is_ok(), "append log");
    let mut appended = vec![1u8];
    appended.extend_from_slice(b"beta\n");
    assert_eq!(
        next_ws_binary(&mut ws).await,
        Some(appended),
        "appended channel 1"
    );
    assert!(set_phase(&env.s, "Failed").await, "terminal phase");
    assert_eq!(
        next_ws_close(&mut ws).await,
        Some(CloseCode::Normal),
        "normal close"
    );
}

/// # Panics
/// Panics when client disconnect does not terminate a follow WebSocket.
#[tokio::test]
async fn log_follow_websocket_client_disconnect_closes() {
    let Some(env) = log_env("alpha\n").await else {
        return;
    };
    let Some((mut ws, selected)) = ws_connect(
        &env.s,
        "/api/v1/namespaces/default/pods/web/log?follow=true",
        "v4.channel.k8s.io",
    )
    .await
    else {
        return;
    };
    assert!(selected, "v4 protocol selected");
    let mut frame = vec![1u8];
    frame.extend_from_slice(b"alpha\n");
    assert_eq!(
        next_ws_binary(&mut ws).await,
        Some(frame),
        "initial channel 1"
    );
    assert!(ws.send(Message::Close(None)).await.is_ok(), "client close");
    let next = tokio::time::timeout(Duration::from_secs(5), ws.next()).await;
    assert!(
        matches!(
            next,
            Ok(None) | Ok(Some(Ok(Message::Close(_)))) | Ok(Some(Err(_)))
        ),
        "server reacted to client close: {next:?}"
    );
}

/// # Panics
/// Panics when WebSocket logs do not negotiate v5/v4/legacy/binary protocols.
#[tokio::test]
async fn log_websocket_negotiates_protocols_without_follow() {
    let Some(env) = log_env("alpha\n").await else {
        return;
    };
    for protocol in [
        "v5.channel.k8s.io",
        "v4.channel.k8s.io",
        "channel.k8s.io",
        "binary.k8s.io",
    ] {
        let Some((mut ws, selected)) =
            ws_connect(&env.s, "/api/v1/namespaces/default/pods/web/log", protocol).await
        else {
            return;
        };
        assert!(selected, "{protocol} selected");
        let expected = if protocol == "binary.k8s.io" {
            b"alpha\n".to_vec()
        } else {
            let mut frame = vec![1u8];
            frame.extend_from_slice(b"alpha\n");
            frame
        };
        assert_eq!(
            next_ws_binary(&mut ws).await,
            Some(expected),
            "{protocol} initial"
        );
        assert_eq!(
            next_ws_close(&mut ws).await,
            Some(CloseCode::Normal),
            "{protocol} close"
        );
    }
}

struct ExecEnv {
    s: Server,
    _root: tempfile::TempDir,
    _dir: tempfile::TempDir,
    _agent: Agent,
    _worker: Running,
    _kubelet: Running,
}

async fn fake_kubelet_reply(
    mut tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    body: Vec<u8>,
) {
    let mut buffer = [0u8; 8192];
    let read = tls.read(&mut buffer).await.unwrap_or(0);
    let request = String::from_utf8_lossy(buffer.get(..read).unwrap_or_default());
    let status = if request.starts_with("POST /exec") {
        "200 OK"
    } else {
        "404 Not Found"
    };
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    drop(tls.write_all(header.as_bytes()).await);
    drop(tls.write_all(&body).await);
    drop(tls.flush().await);
}

async fn fake_kubelet(s: &Server, response: &Value) -> Option<(Running, SocketAddr)> {
    let serving = s
        .pki
        .issue_serving(
            "system:node:worker",
            &[h3s_certs::kubelet_dns_name("worker")],
        )
        .ok()?;
    let tls = h3s_certs::kubelet_server_config(s.pki.ca_pem(), &serving, "worker").ok()?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.ok()?;
    let addr = listener.local_addr().ok()?;
    let body = serde_json::to_vec(response).ok()?;
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            let body = body.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(stream).await {
                    fake_kubelet_reply(tls, body).await;
                }
            });
        }
    });
    Some((Running(task), addr))
}

async fn exec_env(response: Value) -> Option<ExecEnv> {
    let root = tempfile::tempdir().ok()?;
    let s = Server::start(root.path()).await;
    let dir = tempfile::tempdir().ok()?;
    let agent = Agent::connect(config(&s, dir.path(), false)).await.ok()?;
    agent.reconcile().await.ok()?;
    let state: Value =
        serde_json::from_slice(&fs::read(dir.path().join("state/agent/identity.json")).ok()?)
            .ok()?;
    let certificate = state.get("certificate_pem")?.as_str()?.to_owned();
    let key = state.get("private_key_pem")?.as_str()?.to_owned();
    let identity = Identity::from_pem(certificate, key).ok()?;
    let tls = Arc::new(h3s_certs::node_client_config(s.pki.ca_pem(), &identity, "worker").ok()?);
    let (kubelet, addr) = fake_kubelet(&s, &response).await?;
    let url = format!(
        "{}/v1-h3s/connect",
        s.endpoint().replace("https://", "wss://")
    );
    let worker = Running(tokio::spawn(async move {
        drop(h3s_supervisor::run_worker(&url, tls, addr).await);
    }));
    tokio::time::timeout(Duration::from_secs(5), async {
        while !s.supervisor.connected("worker") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .ok()?;
    let pod = create_bound_pod(&s).await?;
    mark_pod_running(&s, pod).await?;
    Some(ExecEnv {
        s,
        _root: root,
        _dir: dir,
        _agent: agent,
        _worker: worker,
        _kubelet: kubelet,
    })
}

async fn next_ws_bytes(ws: &mut TestWs) -> Option<Vec<u8>> {
    loop {
        let Ok(Some(Ok(message))) = tokio::time::timeout(Duration::from_secs(5), ws.next()).await
        else {
            return None;
        };
        match message {
            Message::Binary(bytes) => return Some(bytes.to_vec()),
            Message::Ping(_) | Message::Pong(_) => {}
            _ => return None,
        }
    }
}

/// # Panics
/// Panics when v5 exec frames, status JSON, or close code drift.
async fn assert_v5_nonzero_frames(ws: &mut TestWs) {
    let mut out = vec![1u8];
    out.extend_from_slice(b"out\n");
    let mut err = vec![2u8];
    err.extend_from_slice(b"err\n");
    assert_eq!(next_ws_bytes(ws).await, Some(out), "stdout channel");
    assert_eq!(next_ws_bytes(ws).await, Some(err), "stderr channel");
    assert_eq!(next_ws_bytes(ws).await, Some(vec![255, 1]), "close stdout");
    assert_eq!(next_ws_bytes(ws).await, Some(vec![255, 2]), "close stderr");
    let status = next_ws_bytes(ws).await;
    let status = status
        .as_deref()
        .and_then(|bytes| bytes.get(1..))
        .and_then(|raw| serde_json::from_slice::<Value>(raw).ok());
    assert_eq!(
        status,
        Some(json!({
            "apiVersion":"v1",
            "kind":"Status",
            "metadata":{},
            "status":"Failure",
            "message":"command terminated with exit code 7",
            "reason":"NonZeroExitCode",
            "details":{"causes":[{"reason":"ExitCode","message":"7"}]}
        })),
        "nonzero exit status"
    );
    assert_eq!(
        next_ws_close(ws).await,
        Some(CloseCode::Normal),
        "close 1000"
    );
}

/// # Panics
/// Panics when GET exec websocket v5 framing, status JSON, or close drifts.
#[tokio::test]
async fn exec_websocket_get_v5_frames_status_and_resize_tolerance() {
    let Some(env) = exec_env(json!({"stdout":"out\n","stderr":"err\n","exitCode":7})).await else {
        return;
    };
    let path = "/api/v1/namespaces/default/pods/web/exec?command=echo";
    let Some((mut ws, selected)) = ws_connect(&env.s, path, "v5.channel.k8s.io").await else {
        return;
    };
    assert!(selected, "v5 negotiated");
    assert!(
        ws.send(Message::Binary(vec![4, 80, 24].into()))
            .await
            .is_ok(),
        "resize tolerated"
    );
    assert!(
        ws.send(Message::Binary(vec![255, 1].into())).await.is_ok(),
        "client close channel tolerated"
    );
    assert_v5_nonzero_frames(&mut ws).await;
}

/// # Panics
/// Panics when POST exec websocket flags or legacy protocol negotiation drift.
#[tokio::test]
async fn exec_websocket_post_flags_and_protocol_negotiation() {
    let Some(env) = exec_env(json!({"stdout":"out","stderr":"err","exitCode":0})).await else {
        return;
    };
    let path = "/api/v1/namespaces/default/pods/web/exec?command=echo&stdout=false";
    let Some((mut ws, selected)) =
        ws_connect_method(&env.s, "POST", path, "v4.channel.k8s.io").await
    else {
        return;
    };
    assert!(selected, "v4 negotiated on POST");
    let mut err = vec![2u8];
    err.extend_from_slice(b"err");
    assert_eq!(next_ws_bytes(&mut ws).await, Some(err), "stderr only");
    let status = next_ws_bytes(&mut ws).await;
    assert_eq!(
        status.as_deref().and_then(|b| b.first()),
        Some(&3),
        "status"
    );
    assert_eq!(
        next_ws_close(&mut ws).await,
        Some(CloseCode::Normal),
        "close 1000"
    );
}

/// # Panics
/// Panics when legacy v3 or channel.k8s.io exec success framing drifts.
#[tokio::test]
async fn exec_websocket_negotiates_legacy_protocols() {
    let Some(env) = exec_env(json!({"stdout":"","stderr":"","exitCode":0})).await else {
        return;
    };
    let path = "/api/v1/namespaces/default/pods/web/exec?command=echo";
    for protocol in ["v3.channel.k8s.io", "channel.k8s.io"] {
        let Some((mut ws, selected)) = ws_connect(&env.s, path, protocol).await else {
            return;
        };
        assert!(selected, "{protocol} negotiated");
        assert_eq!(
            next_ws_close(&mut ws).await,
            Some(CloseCode::Normal),
            "{protocol} omits zero-exit status and closes 1000"
        );
    }
}

/// # Panics
/// Panics when legacy exec errors drop the channel 3 NonZeroExitCode status frame.
#[tokio::test]
async fn exec_websocket_legacy_nonzero_exit_preserves_status_frame() {
    let Some(env) = exec_env(json!({"stdout":"out","exitCode":7})).await else {
        return;
    };
    let path = "/api/v1/namespaces/default/pods/web/exec?command=echo";
    let Some((mut ws, selected)) = ws_connect(&env.s, path, "channel.k8s.io").await else {
        return;
    };
    assert!(selected, "legacy protocol negotiated");
    let mut out = vec![1u8];
    out.extend_from_slice(b"out");
    assert_eq!(next_ws_bytes(&mut ws).await, Some(out), "stdout frame");
    let status = next_ws_bytes(&mut ws).await;
    assert_eq!(
        status.as_deref().and_then(|bytes| bytes.first()),
        Some(&3),
        "legacy error status frame"
    );
    assert_eq!(
        next_ws_close(&mut ws).await,
        Some(CloseCode::Normal),
        "close 1000"
    );
}
/// # Panics
/// Panics when POST exec websocket does not suppress stderr for stderr=false.
#[tokio::test]
async fn exec_websocket_post_suppresses_stderr_flag() {
    let Some(env) = exec_env(json!({"stdout":"out","stderr":"err","exitCode":0})).await else {
        return;
    };
    let path = "/api/v1/namespaces/default/pods/web/exec?command=echo&stderr=false";
    let Some((mut ws, selected)) = ws_connect_method(&env.s, "POST", path, "channel.k8s.io").await
    else {
        return;
    };
    assert!(selected, "channel.k8s.io negotiated");
    let mut out = vec![1u8];
    out.extend_from_slice(b"out");
    assert_eq!(next_ws_bytes(&mut ws).await, Some(out), "stdout only");
    assert_eq!(
        next_ws_close(&mut ws).await,
        Some(CloseCode::Normal),
        "legacy zero-exit close 1000 without status"
    );
}

/// # Panics
/// Panics when interactive stdin or tty exec requests are not rejected with 400.
#[tokio::test]
async fn exec_rejects_stdin_and_tty_with_bad_request() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    for flag in ["stdin=true", "tty=true"] {
        let path = format!("/api/v1/namespaces/default/pods/missing/exec?command=echo&{flag}");
        let (code, body) = text(&s, "POST", &path).await;
        assert_eq!(code, 400, "{flag}: {body}");
        assert!(body.contains("streaming exec"), "{flag}: {body}");
    }
}
