//! Real binary leader-election startup and graceful Lease release on signals.
use h3s_storage::{SqliteStore, Storage, StoreKey};
use k8s_openapi::api::coordination::v1::Lease;
use kube::api::Api;
use std::{
    fs,
    net::TcpListener,
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio::time::{sleep, timeout};

const LEASE_PATH: &str = "/registry/leases/kube-system/h3s-controller-leader";

struct Process {
    child: Child,
    log: std::path::PathBuf,
}
impl Process {
    fn start(dir: &Path, args: &[String]) -> Option<Self> {
        let log = dir.join("server.log");
        let file = fs::File::create(&log).ok()?;
        let child = Command::new(env!("CARGO_BIN_EXE_h3s"))
            .args(args)
            .env_remove("H3S_TOKEN")
            .stdin(Stdio::null())
            .stdout(file.try_clone().ok()?)
            .stderr(file)
            .spawn()
            .ok()?;
        Some(Self { child, log })
    }
    fn stop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            drop(self.child.kill());
        }
        drop(self.child.wait());
    }
    fn log(&self) -> String {
        fs::read_to_string(&self.log).unwrap_or_default()
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        self.stop();
    }
}

fn server_args(dir: &Path, port: u16) -> Vec<String> {
    vec![
        "server".into(),
        "--data-dir".into(),
        dir.join("runtime").display().to_string(),
        "--write-kubeconfig".into(),
        dir.join("admin.kubeconfig").display().to_string(),
        "--bind-address".into(),
        "127.0.0.1".into(),
        "--https-listen-port".into(),
        port.to_string(),
        "--observability-port".into(),
        "0".into(),
        "--disable-agent".into(),
    ]
}

/// # Errors
/// Returns listener or address lookup failures.
fn free_port() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|error| error.to_string())?;
    let port = listener
        .local_addr()
        .map(|addr| addr.port())
        .map_err(|error| error.to_string())?;
    drop(listener);
    Ok(port)
}

/// # Errors
/// Returns process, kubeconfig or lease polling failures.
async fn wait_lease(process: &mut Process, dir: &Path) -> Result<Lease, String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(Some(status)) = process.child.try_wait() {
            return Err(format!("server exited early {status}: {}", process.log()));
        }
        if let Ok(config) = fs::read_to_string(dir.join("admin.kubeconfig")) {
            if let Ok(client) = h3s_controllers::client_from_kubeconfig(&config).await {
                let leases = Api::<Lease>::namespaced(client, "kube-system");
                if let Ok(Some(lease)) = leases.get_opt("h3s-controller-leader").await {
                    return Ok(lease);
                }
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("leader lease missing: {}", process.log()));
        }
        sleep(Duration::from_millis(50)).await;
    }
}

/// # Errors
/// Returns when the Lease holder or duration is unexpected.
fn check_lease(lease: &Lease, pid: u32) -> Result<(), String> {
    let spec = lease.spec.as_ref();
    let holder = spec
        .and_then(|spec| spec.holder_identity.as_deref())
        .ok_or_else(|| format!("lease has no holder: {lease:?}"))?;
    let pid_marker = format!("-{pid}-");
    if !holder.contains(&pid_marker) {
        return Err(format!(
            "holder identity {holder} lacks process id {marker}",
            marker = pid_marker
        ));
    }
    if spec.and_then(|spec| spec.lease_duration_seconds) != Some(15) {
        return Err(format!("unexpected lease duration: {lease:?}"));
    }
    Ok(())
}

/// # Errors
/// Returns when the leader gateway never reports listening.
async fn wait_gateway(process: &Process) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !process.log().contains("h3s traefik listening") {
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("leader gateway never started: {}", process.log()));
        }
        sleep(Duration::from_millis(50)).await;
    }
    Ok(())
}

/// # Errors
/// Returns when the signal cannot be sent, exit times out or exits non-zero.
async fn terminate(process: &mut Process, signal: &str) -> Result<(), String> {
    let status = Command::new("kill")
        .args([signal, &process.child.id().to_string()])
        .status()
        .map_err(|error| error.to_string())?;
    if !status.success() {
        return Err(format!("kill {signal} failed: {status}"));
    }
    let exit = timeout(Duration::from_secs(10), async {
        loop {
            match process.child.try_wait() {
                Ok(Some(status)) => return Some(status),
                Ok(None) => {}
                Err(_) => return None,
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .map_err(|error| {
        format!(
            "server did not exit on {signal} after {error}: {}",
            process.log()
        )
    })?;
    let exit = exit.ok_or_else(|| "server exit status unavailable".to_owned())?;
    if !exit.success() {
        return Err(format!("server exited with {exit}: {}", process.log()));
    }
    Ok(())
}

/// # Errors
/// Returns when the persisted Lease cannot be opened or parsed.
async fn released_holder(dir: &Path) -> Result<String, String> {
    let store = SqliteStore::open(dir.join("runtime/server/db/h3s.db"))
        .await
        .map_err(|error| error.to_string())?;
    let key = StoreKey::new(LEASE_PATH).map_err(|error| error.to_string())?;
    let stored = store
        .get(&key)
        .await
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "released lease disappeared from the store".to_owned())?;
    let value: serde_json::Value =
        serde_json::from_slice(&stored.value).map_err(|error| error.to_string())?;
    let holder = value
        .get("spec")
        .and_then(|spec| spec.get("holderIdentity"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();
    Ok(holder)
}

/// # Errors
/// Returns when startup, lease, signal, exit or store inspection fails.
async fn graceful_release_case(signal: &str) -> Result<(), String> {
    let dir = tempfile::tempdir().map_err(|error| error.to_string())?;
    let port = free_port()?;
    let process = Process::start(dir.path(), &server_args(dir.path(), port));
    let Some(mut process) = process else {
        return Err("server process did not start".into());
    };
    let lease = wait_lease(&mut process, dir.path()).await?;
    check_lease(&lease, process.child.id())?;
    wait_gateway(&process).await?;
    terminate(&mut process, signal).await?;
    let holder = released_holder(dir.path()).await?;
    if !holder.is_empty() {
        return Err(format!(
            "graceful {signal} did not clear holderIdentity: {holder}"
        ));
    }
    Ok(())
}

/// # Panics
/// Panics when graceful release fails for either signal.
#[tokio::test]
async fn real_server_releases_leader_lease_on_sigterm_and_sigint() {
    for signal in ["-TERM", "-INT"] {
        let outcome = graceful_release_case(signal).await;
        assert!(outcome.is_ok(), "{}", outcome.err().unwrap_or_default());
    }
}
