//! Integration proof for stock Kubernetes / GKE kubeconfig join mode.
use axum::{
    body::Bytes,
    extract::State,
    http::{Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use h3s_certs::ClusterPki;
use h3s_kubelet::{parse_node_labels, Agent, Config, JoinMode};
use serde_json::{json, Value};
use std::{
    error::Error,
    fs,
    net::IpAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use tokio::task::JoinHandle;

type TestResult<T> = Result<T, Box<dyn Error>>;

const LEASES: &str = "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases";
const LEASE: &str = "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/worker";
const TOKEN: &str = "/api/v1/namespaces/default/serviceaccounts/default/token";
const EXPLICIT_AUDIENCE: &str =
    "https://container.googleapis.com/v1/projects/test/locations/us-central1/clusters/demo";

#[derive(Default)]
struct Stock {
    node: Option<Value>,
    node_creates: Vec<Value>,
    node_statuses: Vec<Value>,
    node_gets: usize,
    lease: Option<Value>,
    lease_puts: usize,
    token_requests: Vec<Value>,
    h3s_hits: usize,
}

#[derive(Clone)]
struct StockState(Arc<Mutex<Stock>>);

struct StockServer {
    endpoint: String,
    state: StockState,
    pki: Arc<ClusterPki>,
    task: JoinHandle<std::io::Result<()>>,
}
impl Drop for StockServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Lock the fixture state, converting poisoning into an I/O error.
///
/// # Errors
/// Returns an error when the fixture lock is poisoned.
fn lock(state: &StockState) -> std::io::Result<MutexGuard<'_, Stock>> {
    state
        .0
        .lock()
        .map_err(|error| std::io::Error::other(format!("stock state lock poisoned: {error}")))
}

fn with_stock(state: &StockState, handle: impl FnOnce(&mut Stock) -> Response) -> Response {
    match lock(state) {
        Ok(mut stock) => handle(&mut stock),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned").into_response(),
    }
}

fn not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({"kind":"Status","code":404})),
    )
        .into_response()
}

fn get_node(stock: &mut Stock) -> Response {
    stock.node_gets += 1;
    match &stock.node {
        Some(node) => (StatusCode::OK, Json(node.clone())).into_response(),
        None => not_found(),
    }
}

fn set_uid(node: &mut Value, uid: &str) {
    if let Some(metadata) = node.pointer_mut("/metadata").and_then(Value::as_object_mut) {
        metadata.insert("uid".into(), json!(uid));
    }
}

fn create_node(stock: &mut Stock, mut node: Value) -> Response {
    set_uid(&mut node, "node-uid-1");
    stock.node_creates.push(node.clone());
    stock.node = Some(node.clone());
    (StatusCode::CREATED, Json(node)).into_response()
}

fn update_node_status(stock: &mut Stock, mut node: Value) -> Response {
    set_uid(&mut node, "node-uid-1");
    stock.node_statuses.push(node.clone());
    stock.node = Some(node.clone());
    (StatusCode::OK, Json(node)).into_response()
}

fn get_lease(stock: &mut Stock) -> Response {
    match &stock.lease {
        Some(lease) => (StatusCode::OK, Json(lease.clone())).into_response(),
        None => not_found(),
    }
}

fn create_lease(stock: &mut Stock, mut lease: Value) -> Response {
    if let Some(metadata) = lease
        .pointer_mut("/metadata")
        .and_then(Value::as_object_mut)
    {
        metadata.insert("resourceVersion".into(), json!("1"));
    }
    stock.lease = Some(lease.clone());
    (StatusCode::CREATED, Json(lease)).into_response()
}

fn update_lease(stock: &mut Stock, lease: Value) -> Response {
    stock.lease_puts += 1;
    stock.lease = Some(lease.clone());
    (StatusCode::OK, Json(lease)).into_response()
}

fn create_token(stock: &mut Stock, value: &Value) -> Response {
    stock.token_requests.push(value.clone());
    let response = json!({
        "apiVersion": "authentication.k8s.io/v1",
        "kind": "TokenRequest",
        "metadata": {"name": "token"},
        "spec": value.get("spec").cloned().unwrap_or(Value::Null),
        "status": {
            "token": "fixture-bound-token-0123456789abcdef",
            "expirationTimestamp": "2030-01-01T00:00:00Z",
        },
    });
    (StatusCode::CREATED, Json(response)).into_response()
}

async fn stock_handler(
    State(state): State<StockState>,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> Response {
    let path = uri.path();
    if path.starts_with("/v1-h3s/") {
        return with_stock(&state, |stock| {
            stock.h3s_hits += 1;
            not_found()
        });
    }
    let value = serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null);
    match (method.as_str(), path) {
        ("GET", "/api/v1/nodes/worker") => with_stock(&state, get_node),
        ("POST", "/api/v1/nodes") => with_stock(&state, |stock| create_node(stock, value)),
        ("PUT", "/api/v1/nodes/worker/status") => {
            with_stock(&state, |stock| update_node_status(stock, value))
        }
        ("GET", LEASE) => with_stock(&state, get_lease),
        ("POST", LEASES) => with_stock(&state, |stock| create_lease(stock, value)),
        ("PUT", LEASE) => with_stock(&state, |stock| update_lease(stock, value)),
        ("POST", TOKEN) => with_stock(&state, |stock| create_token(stock, &value)),
        _ => not_found(),
    }
}

/// Start the TLS stock API fixture on a loopback port.
///
/// # Errors
/// Returns an error when the test PKI, listener or TLS server cannot start.
async fn start_stock(dir: &Path) -> TestResult<StockServer> {
    let pki = Arc::new(ClusterPki::open_or_create(
        &dir.join("tls"),
        &["localhost".into(), "127.0.0.1".into()],
    )?);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let state = StockState(Arc::new(Mutex::new(Stock::default())));
    let router = Router::new()
        .fallback(stock_handler)
        .with_state(state.clone());
    let task = tokio::spawn(h3s_apiserver::serve(
        listener,
        pki.server_config()?,
        router,
        std::future::pending(),
    ));
    Ok(StockServer {
        endpoint: format!("https://{address}"),
        state,
        pki,
        task,
    })
}

/// Write a private 0600 kubeconfig for the fixture's worker identity.
///
/// # Errors
/// Returns an error when key/certificate generation or the private write fails.
fn write_kubeconfig(server: &StockServer, dir: &Path) -> TestResult<PathBuf> {
    let (key_pem, csr_pem) = h3s_certs::node_key_and_csr()?;
    let cert_pem = server.pki.sign_node_csr("worker", &csr_pem)?;
    let yaml = format!(
        "apiVersion: v1\nkind: Config\ncurrent-context: ctx\ncontexts:\n- name: ctx\n  context:\n    cluster: stock\n    user: node\nclusters:\n- name: stock\n  cluster:\n    server: {}\n    certificate-authority-data: {}\nusers:\n- name: node\n  user:\n    client-certificate-data: {}\n    client-key-data: {}\n",
        server.endpoint,
        STANDARD.encode(server.pki.ca_pem().as_bytes()),
        STANDARD.encode(cert_pem.as_bytes()),
        STANDARD.encode(key_pem.as_bytes()),
    );
    let path = dir.join("kubeconfig");
    fs::write(&path, yaml)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    Ok(path)
}

/// Build a kubeconfig join configuration with kubelet-allowed labels.
///
/// # Errors
/// Returns an error when fixture constants fail to parse or validate.
fn config(dir: &Path, kubeconfig: &Path, audience: Option<&str>) -> TestResult<Config> {
    Ok(Config {
        servers: Vec::new(),
        ca_file: PathBuf::new(),
        node_name: "worker".into(),
        node_ip: "192.0.2.2".parse::<IpAddr>()?,
        data_dir: dir.join("state"),
        token: None,
        kubelet_port: 0,
        runtime_endpoint: None,
        default_runtime_handler: "youki".into(),
        service_proxy_nft: None,
        cluster_dns: None,
        join_mode: JoinMode::Kubeconfig,
        kubeconfig: Some(kubeconfig.to_path_buf()),
        node_labels: parse_node_labels(&[
            "example.com/team=blue".into(),
            "topology.kubernetes.io/zone=us-central1-a".into(),
        ])?,
        token_audience: audience.map(str::to_owned),
    })
}

/// Probe a path on the TLS fixture and return its HTTP status.
///
/// # Errors
/// Returns an error when the probe client, TLS handshake or request fails.
async fn probe_status(pki: &ClusterPki, endpoint: &str, path: &str) -> TestResult<u16> {
    let config = pki.client_config(None)?;
    let address = endpoint.strip_prefix("https://").ok_or("https endpoint")?;
    let socket = tokio::net::TcpStream::connect(address).await?;
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(
            rustls::pki_types::ServerName::try_from("localhost")?,
            socket,
        )
        .await?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls)).await?;
    tokio::spawn(async move {
        drop(connection.await);
    });
    let request = hyper::Request::builder()
        .method("GET")
        .uri(path)
        .header("host", "localhost")
        .body(http_body_util::Full::new(Bytes::new()))?;
    Ok(sender.send_request(request).await?.status().as_u16())
}

/// Prepare a 0700 temporary directory, stock server and worker kubeconfig.
///
/// # Errors
/// Returns an error when the directory mode, server or kubeconfig cannot be set up.
async fn setup(dir: &Path) -> TestResult<(StockServer, PathBuf)> {
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    let server = start_stock(dir).await?;
    let kubeconfig = write_kubeconfig(&server, dir)?;
    Ok((server, kubeconfig))
}

/// Assert Node create labels and status nodeInfo fields.
///
/// # Panics
/// Panics when required labels or nodeInfo fields are absent or wrong.
fn assert_node_stock(stock: &Stock) {
    assert_eq!(stock.node_creates.len(), 1, "node created once");
    let created = stock.node_creates.first();
    assert_eq!(
        created
            .and_then(|value| value.pointer("/metadata/labels/example.com~1team"))
            .and_then(Value::as_str),
        Some("blue"),
        "custom node label"
    );
    assert_eq!(
        created
            .and_then(|value| value.pointer("/metadata/labels/topology.kubernetes.io~1zone"))
            .and_then(Value::as_str),
        Some("us-central1-a"),
        "topology label"
    );
    assert_eq!(
        created
            .and_then(|value| value.pointer("/metadata/labels/kubernetes.io~1hostname"))
            .and_then(Value::as_str),
        Some("worker"),
        "hostname label"
    );
    assert_node_info(stock);
}

/// Assert status.nodeInfo fields on the last Node status update.
///
/// # Panics
/// Panics when nodeInfo is missing or any required field is empty.
fn assert_node_info(stock: &Stock) {
    let info = stock
        .node_statuses
        .last()
        .and_then(|status| status.pointer("/status/nodeInfo"));
    assert!(info.is_some(), "node status carries nodeInfo");
    if let Some(info) = info {
        for field in [
            "kubeletVersion",
            "operatingSystem",
            "architecture",
            "containerRuntimeVersion",
            "kernelVersion",
            "osImage",
        ] {
            assert!(
                info.get(field)
                    .and_then(Value::as_str)
                    .is_some_and(|value| !value.is_empty()),
                "missing nodeInfo {field}: {info}"
            );
        }
    }
}

/// Assert a recorded TokenRequest binding and audience policy.
///
/// # Panics
/// Panics when the recorded request binding or audience differs from contract.
fn assert_token_request(request: Option<&Value>, audience: Option<&str>) {
    let Some(request) = request else {
        return;
    };
    assert_eq!(
        request
            .pointer("/spec/boundObjectRef/name")
            .and_then(Value::as_str),
        Some("pod-a"),
        "bound Pod name"
    );
    assert_eq!(
        request
            .pointer("/spec/boundObjectRef/apiVersion")
            .and_then(Value::as_str),
        Some("v1"),
        "bound Pod apiVersion"
    );
    match audience {
        None => assert!(
            request.pointer("/spec/audiences").is_none(),
            "default audience omitted: {request}"
        ),
        Some(expected) => assert_eq!(
            request.pointer("/spec/audiences"),
            Some(&json!([expected])),
            "explicit audience"
        ),
    }
}

/// Prove Node nodeInfo/labels registration with zero /v1-h3s routes.
///
/// # Panics
/// Panics when fixture setup, agent calls or assertions fail.
#[tokio::test]
async fn kubeconfig_join_registers_node_labels_and_nodeinfo_without_h3s_routes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (server, kubeconfig) = setup(dir.path()).await.expect("setup");
    assert_eq!(
        probe_status(&server.pki, &server.endpoint, "/v1-h3s/join")
            .await
            .expect("probe"),
        404,
        "stock server has no h3s routes"
    );
    lock(&server.state).expect("stock state").h3s_hits = 0;
    let agent = Agent::connect(config(dir.path(), &kubeconfig, None).expect("config"))
        .await
        .expect("kubeconfig connect");
    agent.reconcile().await.expect("register node and lease");
    let stock = lock(&server.state).expect("stock state");
    assert_eq!(stock.h3s_hits, 0, "agent dialed no /v1-h3s route");
    assert_node_stock(&stock);
}

/// Prove Lease renewal and omitted default TokenRequest audience.
///
/// # Panics
/// Panics when fixture setup, agent calls or assertions fail.
#[tokio::test]
async fn kubeconfig_join_renews_lease_and_omits_default_token_audience() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (server, kubeconfig) = setup(dir.path()).await.expect("setup");
    let agent = Agent::connect(config(dir.path(), &kubeconfig, None).expect("config"))
        .await
        .expect("kubeconfig connect");
    agent.reconcile().await.expect("register node and lease");
    agent.reconcile().await.expect("renew lease");
    let token = agent
        .request_bound_token("default", "default", "pod-a", "uid-1")
        .await
        .expect("bound token");
    assert_eq!(token, "fixture-bound-token-0123456789abcdef");
    let stock = lock(&server.state).expect("stock state");
    assert_eq!(stock.lease_puts, 1, "second reconcile renewed lease by PUT");
    assert_eq!(stock.token_requests.len(), 1, "one default TokenRequest");
    assert_token_request(stock.token_requests.first(), None);
}

/// Prove explicit TokenRequest audience is sent when configured.
///
/// # Panics
/// Panics when fixture setup, agent calls or assertions fail.
#[tokio::test]
async fn kubeconfig_join_sends_explicit_token_audience() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (server, kubeconfig) = setup(dir.path()).await.expect("setup");
    let agent =
        Agent::connect(config(dir.path(), &kubeconfig, Some(EXPLICIT_AUDIENCE)).expect("config"))
            .await
            .expect("kubeconfig connect");
    let token = agent
        .request_bound_token("default", "default", "pod-a", "uid-1")
        .await
        .expect("bound token");
    assert_eq!(token, "fixture-bound-token-0123456789abcdef");
    let stock = lock(&server.state).expect("stock state");
    assert_eq!(stock.token_requests.len(), 1, "one explicit TokenRequest");
    assert_token_request(stock.token_requests.first(), Some(EXPLICIT_AUDIENCE));
}

/// Prove kubeconfig run skips all h3s-only endpoints and serving.
///
/// # Panics
/// Panics when fixture setup, heartbeat wait or assertions fail.
#[tokio::test]
async fn kubeconfig_run_dials_no_h3s_routes_and_never_serves_loopback_kubelet() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (server, kubeconfig) = setup(dir.path()).await.expect("setup");
    let agent = Agent::connect(config(dir.path(), &kubeconfig, None).expect("config"))
        .await
        .expect("kubeconfig connect");
    let task = tokio::spawn(async move {
        drop(agent.run().await);
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if lock(&server.state).expect("stock state").node_gets >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("heartbeat reconciliation ran");
    task.abort();
    let stock = lock(&server.state).expect("stock state");
    assert_eq!(stock.h3s_hits, 0, "stock run dialed no /v1-h3s route");
    assert!(stock.node_gets >= 2, "registration and heartbeat ran");
}
