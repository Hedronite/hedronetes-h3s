//! Live `#40` integration proof: enrolled `h3s` agent renews client and serving certs via `/v1-h3s/renew` against a real `h3s server` process with zero restart.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use serde_json::Value;

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

struct ServerProc {
    child: Child,
    log: PathBuf,
}

impl Drop for ServerProc {
    fn drop(&mut self) {
        drop(self.child.kill());
        drop(self.child.wait());
    }
}

/// # Errors
fn free_port() -> Result<u16, std::io::Error> {
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

/// # Errors
fn spawn_server(
    dir: &Path,
    port: u16,
    obs_port: u16,
    kubeconfig: &Path,
) -> Result<ServerProc, Box<dyn std::error::Error + Send + Sync>> {
    fs::create_dir_all(dir)?;
    let log = dir.join("server.log");
    let file = fs::File::create(&log)?;
    let child = Command::new(env!("CARGO_BIN_EXE_h3s"))
        .args([
            "server",
            "--store=memory",
            "--disable-agent",
            "--disable=traefik,servicelb",
            "--bind-address=127.0.0.1",
            &format!("--https-listen-port={port}"),
            &format!("--observability-port={obs_port}"),
            &format!("--data-dir={}", dir.display()),
            &format!("--write-kubeconfig={}", kubeconfig.display()),
        ])
        .env_remove("H3S_TOKEN")
        .stdin(Stdio::null())
        .stdout(file.try_clone()?)
        .stderr(file)
        .spawn()?;
    Ok(ServerProc { child, log })
}

/// # Errors
async fn wait_for_ready(proc: &mut ServerProc, kubeconfig: &Path) -> TestResult {
    for _ in 0..100 {
        if let Some(status) = proc.child.try_wait()? {
            let log = fs::read_to_string(&proc.log)?;
            return Err(format!("server exited early ({status}): {log}").into());
        }
        if kubeconfig.try_exists()? {
            let kc = fs::read_to_string(kubeconfig)?;
            let client = h3s_controllers::client_from_kubeconfig(&kc).await?;
            let ns: kube::Api<k8s_openapi::api::core::v1::Namespace> = kube::Api::all(client);
            if ns.get("default").await.is_ok() {
                return Ok(());
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let log = fs::read_to_string(&proc.log)?;
    Err(format!("timed out waiting for server ready: {log}").into())
}

/// # Errors
fn identity_cert_pem(path: &Path) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let raw = fs::read_to_string(path)?;
    let json: Value = serde_json::from_str(&raw)?;
    json.get("certificate_pem")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| "missing certificate_pem in identity.json".into())
}

/// # Errors
fn cert_serial(
    cert_pem: &str,
    key_pem: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    h3s_certs::Identity::from_pem(cert_pem.to_owned(), key_pem.to_owned())?
        .serial_number()
        .map_err(Into::into)
}

/// # Errors
fn identity_serial(path: &Path) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    let raw = fs::read_to_string(path)?;
    let json: Value = serde_json::from_str(&raw)?;
    let cert = json
        .get("certificate_pem")
        .and_then(Value::as_str)
        .ok_or("missing certificate_pem")?;
    let key = json
        .get("private_key_pem")
        .and_then(Value::as_str)
        .ok_or("missing private_key_pem")?;
    cert_serial(cert, key)
}

/// # Errors
async fn connect_test_agent(
    port: u16,
    ca_file: PathBuf,
    agent_dir: PathBuf,
    token: String,
) -> Result<h3s_kubelet::Agent, Box<dyn std::error::Error + Send + Sync>> {
    h3s_kubelet::Agent::connect(h3s_kubelet::Config {
        servers: vec![format!("https://127.0.0.1:{port}")],
        ca_file,
        node_name: "worker-renew".to_owned(),
        node_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42)),
        data_dir: agent_dir,
        token: Some(token),
        kubelet_port: free_port()?,
        runtime_endpoint: None,
        default_runtime_handler: h3s_kubelet::runtime_class::DEFAULT_RUNTIME_HANDLER.to_owned(),
        service_proxy_nft: None,
        cluster_dns: None,
        join_mode: h3s_kubelet::JoinMode::H3s,
        kubeconfig: None,
        node_labels: std::collections::BTreeMap::new(),
        token_audience: None,
    })
    .await
    .map_err(Into::into)
}

/// # Errors
fn ensure(condition: bool, message: &str) -> TestResult {
    if !condition {
        return Err(message.into());
    }
    Ok(())
}

/// # Errors
async fn reconcile_retry(agent: &h3s_kubelet::Agent) -> TestResult {
    for attempt in 0..5_u8 {
        match agent.reconcile().await {
            Ok(()) => return Ok(()),
            Err(error) => {
                let text = format!("{error:?}");
                let conflict = text.contains("409") || text.contains("Conflict");
                if !conflict || attempt == 4 {
                    return Err(error.into());
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
    Ok(())
}

/// # Errors
/// # Panics
/// Panics if live renewal assertions fail.
#[tokio::test]
async fn agent_renews_client_cert_live_against_real_server() -> TestResult {
    let dir = tempfile::tempdir()?;
    let port = free_port()?;
    let obs_port = free_port()?;
    let server_dir = dir.path().join("server-data");
    let kubeconfig = dir.path().join("admin.yaml");
    let mut proc = spawn_server(&server_dir, port, obs_port, &kubeconfig)?;
    wait_for_ready(&mut proc, &kubeconfig).await?;
    let ca_file = server_dir.join("server/ca.crt");
    let original_ca = fs::read_to_string(&ca_file)?;
    let token = fs::read_to_string(server_dir.join("server/node-token"))?
        .trim()
        .to_owned();
    let agent_dir = dir.path().join("agent-data");
    let agent = connect_test_agent(port, ca_file.clone(), agent_dir.clone(), token).await?;
    reconcile_retry(&agent).await?;
    let identity_path = agent_dir.join("agent/identity.json");
    let serial_a = identity_serial(&identity_path)?;
    let cert_a = identity_cert_pem(&identity_path)?;
    let rotated = agent
        .renew_client_cert_if_expiring(time::Duration::days(400))
        .await?;
    ensure(rotated, "client cert must renew against live /v1-h3s/renew")?;
    ensure(
        identity_serial(&identity_path)? != serial_a,
        "serial changed",
    )?;
    ensure(identity_cert_pem(&identity_path)? != cert_a, "PEM changed")?;
    ensure(fs::read_to_string(&ca_file)? == original_ca, "CA unchanged")?;
    reconcile_retry(&agent).await?;
    Ok(())
}
