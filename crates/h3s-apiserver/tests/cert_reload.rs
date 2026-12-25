//! Live server-certificate hot-reload and authenticated `/v1-h3s/renew` proofs.
use h3s_apiserver::Api;
use h3s_certs::{node_key_and_csr, ClusterPki, Identity};
use h3s_storage::{SqliteStore, Storage};
use rustls::pki_types::ServerName;
use std::{net::SocketAddr, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::TlsConnector;

const JOIN_TOKEN: &str = "bootstrap-join-token-for-cert-reload-test-012345";

type TestResult<T> = std::result::Result<T, Box<dyn std::error::Error>>;

struct TestServer {
    _dir: tempfile::TempDir,
    addr: SocketAddr,
    pki: Arc<ClusterPki>,
    resolver: h3s_certs::ReloadableServerCert,
    task: tokio::task::JoinHandle<()>,
}

/// # Errors
fn ensure(cond: bool, message: impl Into<String>) -> TestResult<()> {
    if cond {
        Ok(())
    } else {
        Err(message.into().into())
    }
}

/// # Errors
async fn handshake_leaf_der(
    addr: SocketAddr,
    client_tls: Arc<rustls::ClientConfig>,
) -> TestResult<Vec<u8>> {
    let tcp = TcpStream::connect(addr).await?;
    let server_name = ServerName::try_from("localhost")?;
    let stream = TlsConnector::from(client_tls)
        .connect(server_name, tcp)
        .await?;
    let leaf = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .ok_or("missing peer leaf certificate")?;
    Ok(leaf.as_ref().to_vec())
}

/// # Errors
async fn https_request(
    addr: SocketAddr,
    client_tls: Arc<rustls::ClientConfig>,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<&str>,
) -> TestResult<(u16, String)> {
    let tcp = TcpStream::connect(addr).await?;
    let server_name = ServerName::try_from("localhost")?;
    let mut stream = TlsConnector::from(client_tls)
        .connect(server_name, tcp)
        .await?;
    let payload = body.unwrap_or("");
    let auth = bearer.map_or_else(String::new, |t| format!("Authorization: Bearer {t}\r\n"));
    let content = body.map_or_else(String::new, |b| {
        format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            b.len()
        )
    });
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{auth}{content}\r\n{payload}"
    );
    stream.write_all(req.as_bytes()).await?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await?;
    let status: u16 = raw
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .ok_or("missing HTTP status line")?
        .parse()?;
    let resp_body = raw.split_once("\r\n\r\n").map_or("", |(_, b)| b).to_owned();
    Ok((status, resp_body))
}

/// # Errors
async fn start_api() -> TestResult<TestServer> {
    let store: Arc<dyn Storage> = Arc::new(SqliteStore::open_backend("memory", "").await?);
    let dir = tempfile::tempdir()?;
    let sans = vec!["localhost".to_owned(), "127.0.0.1".to_owned()];
    let pki = Arc::new(ClusterPki::open_or_create(&dir.path().join("pki"), &sans)?);
    let api = Api::new(store)
        .await?
        .with_bootstrap(Arc::clone(&pki), JOIN_TOKEN)?;
    let (tls, resolver) = pki.server_config_with_resolver()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        drop(h3s_apiserver::serve(listener, tls, api.router(), std::future::pending()).await);
    });
    Ok(TestServer {
        _dir: dir,
        addr,
        pki,
        resolver,
        task,
    })
}

/// # Errors
async fn enroll_worker(server: &TestServer, name: &str) -> TestResult<(String, String, Identity)> {
    let anon = Arc::new(server.pki.client_config(None)?);
    let (key, csr) = node_key_and_csr()?;
    let body = serde_json::json!({
        "node_name": name,
        "password": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "csr_pem": csr,
    })
    .to_string();
    let (code, resp) = https_request(
        server.addr,
        anon,
        "POST",
        "/v1-h3s/join",
        Some(JOIN_TOKEN),
        Some(&body),
    )
    .await?;
    ensure(
        matches!(code, 200 | 201),
        format!("join failed: {code} {resp}"),
    )?;
    let joined: h3s_api::JoinResponse = serde_json::from_str(&resp)?;
    let id = Identity::from_pem(joined.certificate_pem, key.clone())?;
    Ok((key, csr, id))
}

/// # Errors
async fn create_node_fixture(server: &TestServer, name: &str) -> TestResult<()> {
    let admin = Arc::new(server.pki.client_config(Some(server.pki.admin()))?);
    let node_obj = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": {"name": name}
    })
    .to_string();
    let (code, resp) = https_request(
        server.addr,
        admin,
        "POST",
        "/api/v1/nodes",
        None,
        Some(&node_obj),
    )
    .await?;
    ensure(code == 201, format!("create node fixture: {resp}"))
}

/// # Errors
async fn verify_renew_guards(
    server: &TestServer,
    node_tls: &Arc<rustls::ClientConfig>,
    csr: &str,
) -> TestResult<()> {
    let anon = Arc::new(server.pki.client_config(None)?);
    let admin = Arc::new(server.pki.client_config(Some(server.pki.admin()))?);
    let renew_body = serde_json::json!({"csr_pem": csr}).to_string();
    let cross_body = serde_json::json!({"node_name": "worker-2", "csr_pem": csr}).to_string();
    let (c, _) = https_request(
        server.addr,
        anon,
        "POST",
        "/v1-h3s/renew",
        None,
        Some(&renew_body),
    )
    .await?;
    ensure(c == 401, format!("expected 401 for anon renew, got {c}"))?;
    let (c, _) = https_request(
        server.addr,
        admin,
        "POST",
        "/v1-h3s/renew",
        None,
        Some(&renew_body),
    )
    .await?;
    ensure(c == 403, format!("expected 403 for admin renew, got {c}"))?;
    let (c, _) = https_request(
        server.addr,
        Arc::clone(node_tls),
        "POST",
        "/v1-h3s/renew",
        None,
        Some(&cross_body),
    )
    .await?;
    ensure(
        c == 403,
        format!("expected 403 for cross-node renew, got {c}"),
    )
}

/// # Errors
/// Returns an error if server startup, TLS handshakes, or rotation fail.
///
/// # Panics
/// Panics if the tokio test runtime fails to build.
#[tokio::test]
async fn live_server_cert_resolver_swaps_leaf_without_restart() -> TestResult<()> {
    let server = start_api().await?;
    let client_tls = Arc::new(server.pki.client_config(None)?);
    let first_leaf = handshake_leaf_der(server.addr, Arc::clone(&client_tls)).await?;
    let sans = vec!["localhost".to_owned(), "127.0.0.1".to_owned()];
    let renewed = server.pki.issue_serving("h3s-apiserver", &sans)?;
    server.resolver.update(&renewed)?;
    let second_leaf = handshake_leaf_der(server.addr, client_tls).await?;
    ensure(
        first_leaf != second_leaf,
        "same listener must serve rotated certificate",
    )?;
    server.task.abort();
    Ok(())
}

/// # Errors
async fn verify_renew_rotation(
    server: &TestServer,
    node_tls: Arc<rustls::ClientConfig>,
    renew_body: &str,
    node_key: String,
    initial_id: &Identity,
) -> TestResult<()> {
    let (code, resp) = https_request(
        server.addr,
        node_tls,
        "POST",
        "/v1-h3s/renew",
        None,
        Some(renew_body),
    )
    .await?;
    ensure(
        code == 200,
        format!("expected 200 for renew, got {code}: {resp}"),
    )?;
    let renewed: h3s_api::ServingResponse = serde_json::from_str(&resp)?;
    let renewed_id = Identity::from_pem(renewed.certificate_pem, node_key)?;
    ensure(
        renewed_id.serial_number()? != initial_id.serial_number()?,
        "expected fresh serial",
    )?;
    let renewed_tls = Arc::new(h3s_certs::node_client_config(
        server.pki.ca_pem(),
        &renewed_id,
        "worker-1",
    )?);
    let (get_code, _) = https_request(
        server.addr,
        renewed_tls,
        "GET",
        "/api/v1/nodes/worker-1",
        None,
        None,
    )
    .await?;
    ensure(
        get_code == 200,
        format!("expected 200 with renewed cert, got {get_code}"),
    )
}

/// # Errors
/// Returns an error if enrollment, guards, or renewal TLS requests fail.
///
/// # Panics
/// Panics if the tokio test runtime fails to build.
#[tokio::test]
async fn renew_endpoint_rotates_enrolled_node_and_enforces_identity_guards() -> TestResult<()> {
    let server = start_api().await?;
    let (node_key, node_csr, initial_id) = enroll_worker(&server, "worker-1").await?;
    let node_tls = Arc::new(h3s_certs::node_client_config(
        server.pki.ca_pem(),
        &initial_id,
        "worker-1",
    )?);
    let renew_body = serde_json::json!({"csr_pem": node_csr}).to_string();
    let (pre, _) = https_request(
        server.addr,
        Arc::clone(&node_tls),
        "POST",
        "/v1-h3s/renew",
        None,
        Some(&renew_body),
    )
    .await?;
    ensure(
        pre == 403,
        format!("expected 403 for unregistered node, got {pre}"),
    )?;
    create_node_fixture(&server, "worker-1").await?;
    verify_renew_guards(&server, &node_tls, &node_csr).await?;
    verify_renew_rotation(&server, node_tls, &renew_body, node_key, &initial_id).await?;
    server.task.abort();
    Ok(())
}
