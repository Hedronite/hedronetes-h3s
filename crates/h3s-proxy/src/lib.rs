//! Native Service reconciliation with node-scoped API credentials and owned nftables.
mod api;
mod endpoint;
pub mod netpol;
mod netpol_api;
mod nft;
mod plan;
use api::Snapshot;
pub use endpoint::Endpoints;
pub use netpol_api::{netpol_applies, run_netpol};
pub use plan::{plan, Plan};
use reqwest::Client;
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{sync::mpsc, task::JoinHandle};
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");
pub const TABLE: &str = "h3s_proxy";
pub const MAX_RULESET: usize = 2 * 1024 * 1024;
static APPLIES: AtomicU64 = AtomicU64::new(0);
const DRIFT_RESYNC: Duration = Duration::from_secs(45);
/// Rulesets this process has successfully installed, for `/metrics`. The
/// exporter lives outside this crate.
pub fn applies() -> u64 {
    APPLIES.load(Ordering::Relaxed)
}
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("service proxy: {0}")]
    Invalid(&'static str),
    #[error("service proxy API transport failed")]
    Transport(#[from] reqwest::Error),
    #[error("service proxy API status {0}")]
    Status(u16),
    #[error("service proxy I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("service proxy JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("service proxy private state: {0}")]
    Private(#[from] h3s_certs::Error),
    #[error("nft helper failed: {0}")]
    Nft(String),
}
pub type Result<T> = std::result::Result<T, Error>;
pub struct Config {
    pub nft_binary: PathBuf,
    pub state_dir: PathBuf,
    pub node_name: String,
    /// Hex digest of cluster CA and node name; never private material.
    pub owner: String,
}
struct Rendered {
    plan: Plan,
    rules: String,
}
/// Controls shared by the proxy runtime loop and its drift reconciliation.
struct Runtime {
    config: Config,
    backend: nft::Backend,
    attempted: Option<Vec<u8>>,
    installed: Option<Vec<u8>>,
    status: Option<Vec<u8>>,
    rules: Option<String>,
    valid: bool,
}
/// Signal from a long-lived watch stream to the reconciler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wait {
    Event,
    Relist,
    Drift,
}
impl Runtime {
    fn new(config: Config, backend: nft::Backend) -> Self {
        Self {
            config,
            backend,
            attempted: None,
            installed: None,
            status: None,
            rules: None,
            valid: false,
        }
    }
    /// # Errors
    /// Returns a proxy error.
    async fn record_installed(
        &mut self,
        snapshot: &Snapshot,
        plan: &Plan,
        rules: &str,
    ) -> Result<()> {
        for warning in plan.warnings() {
            eprintln!("h3s Service proxy: {warning}");
        }
        let status = status_bytes(snapshot, plan)?;
        persist_cached(
            self.config.state_dir.join("status.json"),
            status,
            &mut self.status,
        )
        .await?;
        APPLIES.fetch_add(1, Ordering::Relaxed);
        persist_cached(
            self.config.state_dir.join("rules.nft"),
            rules.as_bytes().to_vec(),
            &mut self.installed,
        )
        .await?;
        eprintln!(
            "h3s Service proxy: installed {} bytes of owned nftables rules",
            rules.len()
        );
        Ok(())
    }
    /// # Errors
    /// Returns a proxy error.
    fn rendered(&self, snapshot: &Snapshot) -> Result<Rendered> {
        let plan = plan(
            &snapshot.services.items,
            &snapshot.slices.items,
            &snapshot.nodes.items,
            &self.config.node_name,
        )?;
        let rules = plan.render(&self.config.owner)?;
        Ok(Rendered { plan, rules })
    }
    /// # Errors
    /// Returns a proxy error.
    async fn write_attempted(&mut self, rules: &str) -> Result<()> {
        persist_cached(
            self.config.state_dir.join("attempted.nft"),
            rules.as_bytes().to_vec(),
            &mut self.attempted,
        )
        .await
    }
    /// # Errors
    /// Returns a proxy error.
    async fn apply_snapshot(&mut self, snapshot: &Snapshot, ready: &AtomicBool) -> Result<()> {
        let rendered = self.rendered(snapshot)?;
        self.write_attempted(&rendered.rules).await?;
        if self.backend.reconcile(&rendered.rules, false).await? {
            self.record_installed(snapshot, &rendered.plan, &rendered.rules)
                .await?;
        }
        self.rules = Some(rendered.rules);
        self.valid = true;
        ready.store(true, Ordering::Relaxed);
        Ok(())
    }
    fn invalidate(&mut self, ready: &AtomicBool) {
        self.valid = false;
        ready.store(false, Ordering::Relaxed);
    }
    async fn drift(&mut self, ready: &AtomicBool) {
        let Some(rules) = self.rules.clone() else {
            return;
        };
        match self.backend.reconcile(&rules, true).await {
            Ok(_) => ready.store(self.valid, Ordering::Relaxed),
            Err(error) => {
                ready.store(false, Ordering::Relaxed);
                eprintln!("{error}; retrying");
            }
        }
    }
}
/// # Errors
/// Returns a proxy error.
fn status_bytes(snapshot: &Snapshot, plan: &Plan) -> Result<Vec<u8>> {
    let resolved = plan
        .status()
        .iter()
        .map(|service| {
            serde_json::json!({
                "namespace": service.namespace,
                "name": service.name,
                "port": service.port,
                "backends": service.backends,
            })
        })
        .collect::<Vec<_>>();
    Ok(serde_json::to_vec_pretty(&serde_json::json!({
        "services_seen": snapshot.services.items.len(),
        "slices_seen": snapshot.slices.items.len(),
        "nodes_seen": snapshot.nodes.items.len(),
        "service_revision": snapshot.services.revision,
        "slice_revision": snapshot.slices.revision,
        "resolved": resolved,
        "warnings": plan.warnings(),
        "resolved_ports": plan.status().len(),
    }))?)
}
/// # Errors
/// Returns a proxy error.
async fn persist(path: PathBuf, bytes: Vec<u8>) -> Result<()> {
    let write = tokio::task::spawn_blocking(move || h3s_certs::private::write(&path, &bytes, true))
        .await
        .map_err(|error| {
            let _ = error;
            Error::Invalid("state write task failed")
        })?;
    write?;
    Ok(())
}
/// # Errors
/// Returns a proxy error.
async fn persist_cached(path: PathBuf, bytes: Vec<u8>, cache: &mut Option<Vec<u8>>) -> Result<()> {
    if cache.as_deref() == Some(bytes.as_slice()) {
        return Ok(());
    }
    persist(path, bytes.clone()).await?;
    *cache = Some(bytes);
    Ok(())
}
async fn watch_resource(
    client: Client,
    endpoint: reqwest::Url,
    path: &'static str,
    revision: String,
    tx: mpsc::Sender<api::WatchEvent>,
) {
    if api::watch(&client, &endpoint, path, revision, tx.clone())
        .await
        .is_err()
    {
        let _send = tx.send(api::WatchEvent::Relist).await;
    }
}
fn spawn_watches(
    client: &Client,
    endpoint: &reqwest::Url,
    snapshot: &Snapshot,
) -> (mpsc::Receiver<api::WatchEvent>, Vec<JoinHandle<()>>) {
    let (tx, rx) = mpsc::channel(16);
    let specs = [
        ("api/v1/services", snapshot.services.revision.clone()),
        (
            "apis/discovery.k8s.io/v1/endpointslices",
            snapshot.slices.revision.clone(),
        ),
        ("api/v1/nodes", snapshot.nodes.revision.clone()),
    ];
    let mut handles = Vec::new();
    for (path, revision) in specs {
        let client = client.clone();
        let endpoint = endpoint.to_owned();
        let tx = tx.clone();
        handles.push(tokio::spawn(async move {
            watch_resource(client, endpoint, path, revision, tx).await;
        }));
    }
    (rx, handles)
}
fn abort_watches(handles: Vec<JoinHandle<()>>) {
    for handle in handles {
        handle.abort();
    }
}
async fn wait_for_signal(rx: &mut mpsc::Receiver<api::WatchEvent>, drift: Duration) -> Wait {
    tokio::select! {
        event = rx.recv() => match event {
            Some(api::WatchEvent::Changed) => Wait::Event,
            _ => Wait::Relist,
        },
        _ = tokio::time::sleep(drift) => Wait::Drift,
    }
}
async fn apply_or_report(runtime: &mut Runtime, snapshot: &Snapshot, ready: &AtomicBool) {
    match runtime.apply_snapshot(snapshot, ready).await {
        Ok(()) => {}
        Err(error) => {
            runtime.invalidate(ready);
            eprintln!("{error}; keeping last valid Service rules");
        }
    }
}
async fn handle_event(
    runtime: &mut Runtime,
    client: &Client,
    endpoints: &Endpoints,
    ready: &AtomicBool,
) {
    match endpoints.snapshot(client).await {
        Ok(snapshot) => apply_or_report(runtime, &snapshot, ready).await,
        Err(error) => eprintln!("{error}; keeping last valid Service rules"),
    }
}
async fn monitor(
    runtime: &mut Runtime,
    client: &Client,
    endpoints: &Endpoints,
    rx: &mut mpsc::Receiver<api::WatchEvent>,
    ready: &AtomicBool,
    drift: Duration,
) {
    loop {
        match wait_for_signal(rx, drift).await {
            Wait::Drift => runtime.drift(ready).await,
            Wait::Event => handle_event(runtime, client, endpoints, ready).await,
            Wait::Relist => return,
        }
    }
}
/// Preserve last known good rules across API and process outages. Membership
/// changes require a complete snapshot; periodic kernel inspection repairs drift.
///
/// # Errors
/// Returns state setup, private write, nft bootstrap, or lock failures.
pub async fn run(
    config: Config,
    client: Client,
    endpoints: &Endpoints,
    ready: Arc<AtomicBool>,
) -> Result<()> {
    h3s_certs::private::directory(&config.state_dir)?;
    let _lock = h3s_certs::private::exclusive_process_lock(&config.state_dir.join(".lock"))?;
    let backend = nft::Backend::new(&config.nft_binary, &config.owner)?;
    let mut runtime = Runtime::new(config, backend);
    loop {
        let snapshot = match endpoints.snapshot(&client).await {
            Ok(snapshot) => snapshot,
            Err(error) => {
                eprintln!("{error}; keeping last valid Service rules");
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };
        apply_or_report(&mut runtime, &snapshot, &ready).await;
        let (mut rx, handles) = spawn_watches(&client, &endpoints.current_url(), &snapshot);
        monitor(
            &mut runtime,
            &client,
            endpoints,
            &mut rx,
            &ready,
            DRIFT_RESYNC,
        )
        .await;
        abort_watches(handles);
    }
}

#[cfg(test)]
pub(crate) mod support {
    use super::*;
    use serde_json::{json, Value};
    use std::{collections::HashMap, sync::Mutex};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[derive(Clone)]
    struct MockState {
        lists: Arc<Mutex<HashMap<String, Value>>>,
        raw: Arc<Mutex<HashMap<String, String>>>,
        list_status: Arc<Mutex<HashMap<String, u16>>>,
        watch_status: Arc<Mutex<HashMap<String, u16>>>,
        watchers: Arc<Mutex<HashMap<String, Vec<mpsc::UnboundedSender<String>>>>>,
    }

    pub(crate) struct MockApi {
        pub endpoint: reqwest::Url,
        pub client: Client,
        state: MockState,
        _pki: tempfile::TempDir,
    }

    /// # Panics
    /// Panics when a fixture or assertion fails.
    async fn read_request<S>(stream: &mut S) -> Option<(String, String, String)>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let read = stream.read(&mut chunk).await.ok()?;
            if read == 0 {
                return None;
            }
            buffer.extend(chunk.iter().take(read));
            if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(buffer.get(..position)?).into_owned();
                let mut lines = head.lines();
                let mut parts = lines.next()?.split(' ');
                let method = parts.next()?.to_owned();
                let target = parts.next()?;
                let (path, query) = target.split_once('?').unwrap_or((target, ""));
                return Some((method, path.to_owned(), query.to_owned()));
            }
        }
    }

    /// # Panics
    /// Panics when a fixture or assertion fails.
    async fn write_response<S>(stream: &mut S, status: u16, body: &str)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let reason = match status {
            200 => "OK",
            404 => "Not Found",
            410 => "Gone",
            500 => "Internal Server Error",
            _ => "Error",
        };
        let response = format!(
            "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        let _write = stream.write_all(response.as_bytes()).await;
        let _flush = stream.flush().await;
    }

    /// # Panics
    /// Panics when a fixture or assertion fails.
    async fn handle_watch<S>(stream: &mut S, state: &MockState, path: &str)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let status = state
            .watch_status
            .lock()
            .unwrap()
            .get(path)
            .copied()
            .unwrap_or(200);
        if status != 200 {
            write_response(stream, status, "{}").await;
            return;
        }
        let (tx, mut rx) = mpsc::unbounded_channel();
        state
            .watchers
            .lock()
            .unwrap()
            .entry(path.to_owned())
            .or_default()
            .push(tx);
        let headers = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ncontent-type: application/json\r\n\r\n";
        let _write = stream.write_all(headers).await;
        let _flush = stream.flush().await;
        while let Some(event) = rx.recv().await {
            let frame = format!("{:x}\r\n{event}\r\n", event.len());
            if stream.write_all(frame.as_bytes()).await.is_err() {
                break;
            }
            let _flush = stream.flush().await;
        }
        let _write = stream.write_all(b"0\r\n\r\n").await;
        let _flush = stream.flush().await;
        let _shutdown = stream.shutdown().await;
    }

    /// # Panics
    /// Panics when a fixture or assertion fails.
    async fn handle_connection(
        mut stream: tokio_rustls::server::TlsStream<TcpStream>,
        state: MockState,
    ) {
        let Some((method, path, query)) = read_request(&mut stream).await else {
            return;
        };
        if query.contains("watch=true") {
            handle_watch(&mut stream, &state, &path).await;
            return;
        }
        if method != "GET" {
            write_response(&mut stream, 404, "{}").await;
            return;
        }
        let status = state
            .list_status
            .lock()
            .unwrap()
            .get(&path)
            .copied()
            .unwrap_or(200);
        if status != 200 {
            write_response(&mut stream, status, "{}").await;
            return;
        }
        let raw = state.raw.lock().unwrap().get(&path).cloned();
        if let Some(raw) = raw {
            write_response(&mut stream, 200, &raw).await;
            return;
        }
        let body = state
            .lists
            .lock()
            .unwrap()
            .get(&path)
            .cloned()
            .map(|value| value.to_string());
        match body {
            Some(body) => write_response(&mut stream, 200, &body).await,
            None => write_response(&mut stream, 404, "{}").await,
        }
    }

    /// # Panics
    fn prepare_tls() -> (tempfile::TempDir, tokio_rustls::TlsAcceptor, Client) {
        use std::os::unix::fs::PermissionsExt;
        let pki_dir = tempfile::tempdir().unwrap();
        let pki_path = pki_dir.path().join("pki");
        std::fs::create_dir(&pki_path).unwrap();
        let mut permissions = std::fs::metadata(&pki_path).unwrap().permissions();
        permissions.set_mode(0o700);
        std::fs::set_permissions(&pki_path, permissions).unwrap();
        let pki =
            h3s_certs::ClusterPki::open_or_create(&pki_path, &["localhost".to_owned()]).unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(pki.server_config().unwrap()));
        let client = Client::builder()
            .add_root_certificate(reqwest::Certificate::from_pem(pki.ca_pem().as_bytes()).unwrap())
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        (pki_dir, acceptor, client)
    }

    impl MockApi {
        /// # Panics
        /// Panics when a fixture or assertion fails.
        pub(crate) async fn start() -> Self {
            let (pki_dir, acceptor, client) = prepare_tls();
            let state = MockState {
                lists: Arc::new(Mutex::new(HashMap::new())),
                raw: Arc::new(Mutex::new(HashMap::new())),
                list_status: Arc::new(Mutex::new(HashMap::new())),
                watch_status: Arc::new(Mutex::new(HashMap::new())),
                watchers: Arc::new(Mutex::new(HashMap::new())),
            };
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server_state = state.clone();
            tokio::spawn(async move {
                loop {
                    let Ok((tcp, _)) = listener.accept().await else {
                        break;
                    };
                    let acceptor = acceptor.clone();
                    let state = server_state.clone();
                    tokio::spawn(async move {
                        let Ok(stream) = acceptor.accept(tcp).await else {
                            return;
                        };
                        handle_connection(stream, state).await;
                    });
                }
            });
            let endpoint =
                reqwest::Url::parse(&format!("https://localhost:{}/", address.port())).unwrap();
            Self {
                endpoint,
                client,
                state,
                _pki: pki_dir,
            }
        }
        /// # Panics
        /// Panics when a fixture or assertion fails.
        pub(crate) fn set_list(&self, path: &str, value: Value) {
            self.state
                .lists
                .lock()
                .unwrap()
                .insert(path_key(path), value);
        }
        /// # Panics
        /// Panics when a fixture or assertion fails.
        pub(crate) fn set_raw(&self, path: &str, value: &str) {
            self.state
                .raw
                .lock()
                .unwrap()
                .insert(path_key(path), value.to_owned());
        }
        /// # Panics
        /// Panics when a fixture or assertion fails.
        pub(crate) fn set_list_status(&self, path: &str, status: u16) {
            self.state
                .list_status
                .lock()
                .unwrap()
                .insert(path_key(path), status);
        }
        /// # Panics
        /// Panics when a fixture or assertion fails.
        pub(crate) fn set_watch_status(&self, path: &str, status: u16) {
            self.state
                .watch_status
                .lock()
                .unwrap()
                .insert(path_key(path), status);
        }
        /// # Panics
        /// Panics when a fixture or assertion fails.
        pub(crate) async fn wait_watcher(&self, path: &str) {
            let key = path_key(path);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            loop {
                let ready = self
                    .state
                    .watchers
                    .lock()
                    .unwrap()
                    .get(&key)
                    .is_some_and(|watchers| !watchers.is_empty());
                if ready {
                    return;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "watch watcher was not registered"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        /// # Panics
        /// Panics when a fixture or assertion fails.
        pub(crate) fn push(&self, path: &str, event: &str) {
            let key = path_key(path);
            if let Some(watchers) = self.state.watchers.lock().unwrap().get(&key) {
                for watcher in watchers {
                    let _send = watcher.send(format!("{event}\n"));
                }
            }
        }
        /// # Panics
        /// Panics when a fixture or assertion fails.
        pub(crate) fn disconnect_watchers(&self, path: &str) {
            self.state.watchers.lock().unwrap().remove(&path_key(path));
        }
    }

    /// # Panics
    /// Panics when a fixture or assertion fails.
    fn path_key(path: &str) -> String {
        if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        }
    }

    /// # Panics
    /// Panics when a fixture or assertion fails.
    pub(crate) fn list(items: Vec<Value>, revision: &str) -> Value {
        let items = Value::Array(items);
        json!({"apiVersion":"v1","metadata":{"resourceVersion":revision},"items":items})
    }

    /// # Panics
    /// Panics when a fixture or assertion fails.
    pub(crate) fn nft_fixture(dir: &std::path::Path, owner: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let script = dir.join("nft");
        let body = format!(
            "#!/bin/sh\ncase \"$*\" in\n'--json list tables') printf '%s' '{{\"nftables\":[{{\"table\":{{\"family\":\"ip\",\"name\":\"{TABLE}\"}}}}]}}' ;;\n'--json --stateless list table ip {TABLE}') printf '%s' '{{\"nftables\":[{{\"table\":{{\"family\":\"ip\",\"name\":\"{TABLE}\",\"comment\":\"hedronetes.io/service-proxy/v1:{owner}\"}}}}]}}' ;;\n'--file -') cat > /dev/null ;;\n*) exit 1 ;;\nesac\n"
        );
        std::fs::write(&script, body).unwrap();
        let mut permissions = std::fs::metadata(&script).unwrap().permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&script, permissions).unwrap();
        script
    }
}

#[cfg(test)]
mod tests {
    use super::support::{list, nft_fixture, MockApi};
    use super::*;
    use serde_json::json;

    /// # Panics
    /// Panics when a fixture or assertion fails.
    fn service(name: &str, ip: &str) -> serde_json::Value {
        json!({
            "metadata":{"name":name,"namespace":"default","uid":format!("{name}-uid")},
            "spec":{"clusterIP":ip,"ports":[{"name":"http","port":80,"protocol":"TCP"}]}
        })
    }
    /// # Panics
    /// Panics when a fixture or assertion fails.
    fn snapshot_fixture() -> Snapshot {
        Snapshot {
            services: api::List {
                items: vec![service("web", "10.43.0.10")],
                revision: "1".into(),
            },
            slices: api::List {
                items: vec![],
                revision: "1".into(),
            },
            nodes: api::List {
                items: vec![
                    json!({"metadata":{"name":"server"},"spec":{"podCIDR":"10.42.0.0/24"}}),
                ],
                revision: "1".into(),
            },
        }
    }
    /// # Panics
    /// Panics when a fixture or assertion fails.
    fn runtime_fixture(dir: &std::path::Path) -> Runtime {
        let owner = "a".repeat(64);
        let binary = nft_fixture(dir, &owner);
        let backend = nft::Backend::new(&binary, &owner).unwrap();
        Runtime::new(
            Config {
                nft_binary: binary,
                state_dir: dir.join("state"),
                node_name: "server".into(),
                owner,
            },
            backend,
        )
    }

    #[tokio::test]
    /// # Panics
    /// Panics when a fixture or assertion fails.
    async fn wait_for_signal_classifies_events_relist_drift_and_close() {
        let (tx, mut rx) = mpsc::channel(4);
        assert_eq!(
            wait_for_signal(&mut rx, Duration::from_millis(1)).await,
            Wait::Drift
        );
        tx.send(api::WatchEvent::Changed).await.unwrap();
        assert_eq!(
            wait_for_signal(&mut rx, Duration::from_secs(30)).await,
            Wait::Event
        );
        tx.send(api::WatchEvent::Relist).await.unwrap();
        assert_eq!(
            wait_for_signal(&mut rx, Duration::from_secs(30)).await,
            Wait::Relist
        );
        drop(tx);
        assert_eq!(
            wait_for_signal(&mut rx, Duration::from_secs(30)).await,
            Wait::Relist
        );
    }

    #[tokio::test]
    /// # Panics
    /// Panics when a fixture or assertion fails.
    async fn persist_cached_skips_identical_content_and_writes_changes() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        h3s_certs::private::directory(&state_dir).unwrap();
        let path = state_dir.join("state.txt");
        let mut cache = None;
        persist_cached(path.clone(), b"same".to_vec(), &mut cache)
            .await
            .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"same");
        std::fs::write(&path, b"external").unwrap();
        persist_cached(path.clone(), b"same".to_vec(), &mut cache)
            .await
            .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"external");
        persist_cached(path.clone(), b"next".to_vec(), &mut cache)
            .await
            .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"next");
    }

    #[tokio::test]
    /// # Panics
    /// Panics when a fixture or assertion fails.
    async fn runtime_applies_snapshot_records_outputs_and_repairs_drift() {
        let dir = tempfile::tempdir().unwrap();
        h3s_certs::private::directory(&dir.path().join("state")).unwrap();
        let mut runtime = runtime_fixture(dir.path());
        let ready = AtomicBool::new(false);
        let snapshot = snapshot_fixture();
        let before = applies();
        runtime.apply_snapshot(&snapshot, &ready).await.unwrap();
        assert!(ready.load(Ordering::Relaxed));
        assert!(runtime.valid);
        assert!(runtime.rules.is_some());
        assert!(applies() > before);
        assert!(dir.path().join("state/attempted.nft").is_file());
        assert!(dir.path().join("state/rules.nft").is_file());
        assert!(dir.path().join("state/status.json").is_file());
        runtime.drift(&ready).await;
        assert!(ready.load(Ordering::Relaxed));
        runtime.invalidate(&ready);
        assert!(!ready.load(Ordering::Relaxed));
        assert!(!runtime.valid);
        let bad = Snapshot {
            services: api::List {
                items: vec![],
                revision: "1".into(),
            },
            slices: api::List {
                items: vec![],
                revision: "1".into(),
            },
            nodes: api::List {
                items: vec![],
                revision: "1".into(),
            },
        };
        assert!(runtime.apply_snapshot(&bad, &ready).await.is_err());
        std::fs::create_dir(dir.path().join("other")).unwrap();
        h3s_certs::private::directory(&dir.path().join("other/state")).unwrap();
        let mut empty = runtime_fixture(&dir.path().join("other"));
        empty.drift(&ready).await;
    }

    /// # Panics
    async fn wait_file(path: &std::path::Path, deadline: tokio::time::Instant) {
        while !path.is_file() {
            assert!(tokio::time::Instant::now() < deadline, "rules not written");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    /// # Panics
    async fn wait_changed(path: &std::path::Path, before: &str, deadline: tokio::time::Instant) {
        while std::fs::read_to_string(path).unwrap() == before {
            assert!(tokio::time::Instant::now() < deadline, "event not applied");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    /// # Panics
    /// Panics when a fixture or assertion fails.
    fn start_run_task(api: &MockApi, dir: &std::path::Path) -> tokio::task::JoinHandle<Result<()>> {
        let owner = "a".repeat(64);
        let binary = nft_fixture(dir, &owner);
        let endpoints = Endpoints::new(vec![api.endpoint.clone()]).unwrap();
        let ready = Arc::new(AtomicBool::new(false));
        let run_client = api.client.clone();
        let config = Config {
            nft_binary: binary,
            state_dir: dir.join("state"),
            node_name: "server".into(),
            owner,
        };
        tokio::spawn(async move { run(config, run_client, &endpoints, ready).await })
    }
    #[tokio::test]
    /// # Panics
    async fn watch_resource_reports_transport_failure() {
        let (tx, mut rx) = mpsc::channel(2);
        let endpoint = reqwest::Url::parse("https://127.0.0.1:1/").unwrap();
        let client = Client::builder().no_proxy().build().unwrap();
        watch_resource(client, endpoint, "api/v1/services", "1".into(), tx).await;
        assert_eq!(rx.recv().await, Some(api::WatchEvent::Relist));
    }
    /// # Panics
    async fn fixture_api() -> MockApi {
        let api = MockApi::start().await;
        api.set_list(
            "api/v1/services",
            list(vec![service("web", "10.43.0.10")], "1"),
        );
        api.set_list("apis/discovery.k8s.io/v1/endpointslices", list(vec![], "1"));
        api.set_list(
            "api/v1/nodes",
            list(
                vec![json!({"metadata":{"name":"server"},"spec":{"podCIDR":"10.42.0.0/24"}})],
                "1",
            ),
        );
        api
    }
    #[tokio::test]
    /// # Panics
    async fn run_reconciles_watch_events() {
        let api = fixture_api().await;
        let dir = tempfile::tempdir().unwrap();
        h3s_certs::private::directory(&dir.path().join("state")).unwrap();
        let task = start_run_task(&api, dir.path());
        api.wait_watcher("api/v1/services").await;
        let path = dir.path().join("state/rules.nft");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        wait_file(&path, deadline).await;
        let before = std::fs::read_to_string(&path).unwrap();
        api.set_list(
            "api/v1/services",
            list(
                vec![service("web", "10.43.0.10"), service("api", "10.43.0.11")],
                "2",
            ),
        );
        api.push(
            "api/v1/services",
            "{\"type\":\"ADDED\",\"object\":{\"metadata\":{\"resourceVersion\":\"2\"}}}",
        );
        wait_changed(&path, &before, deadline).await;
        api.push(
            "api/v1/services",
            "{\"type\":\"ERROR\",\"object\":{\"code\":410}}",
        );
        api.wait_watcher("api/v1/services").await;
        api.push(
            "api/v1/services",
            "{\"type\":\"MODIFIED\",\"object\":{\"metadata\":{\"resourceVersion\":\"3\"}}}",
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
        task.abort();
        drop(task.await);
    }

    #[tokio::test]
    /// # Panics
    /// Panics when a fixture or assertion fails.
    async fn monitor_drifts_then_exits_on_relist() {
        let api = MockApi::start().await;
        let endpoints = Endpoints::new(vec![api.endpoint.clone()]).unwrap();
        let dir = tempfile::tempdir().unwrap();
        h3s_certs::private::directory(&dir.path().join("state")).unwrap();
        let mut runtime = runtime_fixture(dir.path());
        runtime.rules = Some("rules".into());
        runtime.valid = true;
        let ready = AtomicBool::new(true);
        let (tx, mut rx) = mpsc::channel(4);
        let client = api.client.clone();
        let sender = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            tx.send(api::WatchEvent::Relist).await.unwrap();
        });
        monitor(
            &mut runtime,
            &client,
            &endpoints,
            &mut rx,
            &ready,
            Duration::from_millis(5),
        )
        .await;
        sender.await.unwrap();
    }
}

#[cfg(test)]
mod mutation_tests {
    use super::support::nft_fixture;
    use super::*;
    use serde_json::json;

    /// # Panics
    fn fixture_runtime(dir: &std::path::Path) -> Runtime {
        let owner = "a".repeat(64);
        let binary = nft_fixture(dir, &owner);
        let backend = nft::Backend::new(&binary, &owner).unwrap();
        Runtime::new(
            Config {
                nft_binary: binary,
                state_dir: dir.join("state"),
                node_name: "server".into(),
                owner,
            },
            backend,
        )
    }
    fn fixture_snapshot() -> Snapshot {
        Snapshot {
            services: api::List {
                items: vec![
                    json!({"metadata":{"name":"web","namespace":"default","uid":"web-uid"},"spec":{"clusterIP":"10.43.0.10","ports":[{"name":"http","port":80,"protocol":"TCP"}]}}),
                ],
                revision: "1".into(),
            },
            slices: api::List {
                items: vec![],
                revision: "1".into(),
            },
            nodes: api::List {
                items: vec![
                    json!({"metadata":{"name":"server"},"spec":{"podCIDR":"10.42.0.0/24"}}),
                ],
                revision: "1".into(),
            },
        }
    }

    #[test]
    /// # Panics
    fn status_bytes_records_snapshot_counts_resolved_services_and_warnings() {
        let snapshot = fixture_snapshot();
        let plan = plan(
            &snapshot.services.items,
            &snapshot.slices.items,
            &snapshot.nodes.items,
            "server",
        )
        .unwrap();
        let bytes = status_bytes(&snapshot, &plan).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value.pointer("/services_seen"), Some(&json!(1)));
        assert_eq!(value.pointer("/slices_seen"), Some(&json!(0)));
        assert_eq!(value.pointer("/nodes_seen"), Some(&json!(1)));
        assert_eq!(value.pointer("/service_revision"), Some(&json!("1")));
        assert_eq!(value.pointer("/resolved_ports"), Some(&json!(1)));
        assert_eq!(value.pointer("/resolved/0/name"), Some(&json!("web")));
        assert!(value.pointer("/warnings").is_some());
    }

    #[tokio::test]
    /// # Panics
    async fn drift_publishes_invalid_state_and_abort_watches_cancels_tasks() {
        let dir = tempfile::tempdir().unwrap();
        h3s_certs::private::directory(&dir.path().join("state")).unwrap();
        let mut runtime = fixture_runtime(dir.path());
        let snapshot = fixture_snapshot();
        let ready = AtomicBool::new(false);
        runtime.apply_snapshot(&snapshot, &ready).await.unwrap();
        runtime.invalidate(&ready);
        ready.store(true, Ordering::Relaxed);
        runtime.drift(&ready).await;
        assert!(!ready.load(Ordering::Relaxed));

        let handle = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        let aborter = handle.abort_handle();
        abort_watches(vec![handle]);
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert!(aborter.is_finished());
        aborter.abort();
    }
    #[tokio::test]
    /// # Panics
    async fn apply_snapshot_reports_rendered_error_without_marking_ready() {
        let dir = tempfile::tempdir().unwrap();
        h3s_certs::private::directory(&dir.path().join("state")).unwrap();
        let mut runtime = fixture_runtime(dir.path());
        let mut snapshot = fixture_snapshot();
        snapshot.nodes.items.clear();
        let ready = AtomicBool::new(false);
        assert!(runtime.apply_snapshot(&snapshot, &ready).await.is_err());
        assert!(!ready.load(Ordering::Relaxed));
        assert!(!runtime.valid);
        assert!(runtime.rules.is_none());
    }

    #[tokio::test]
    /// # Panics
    async fn apply_snapshot_reports_attempted_write_error() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        h3s_certs::private::directory(&state_dir).unwrap();
        let mut runtime = fixture_runtime(dir.path());
        let blocked = dir.path().join("blocked-state");
        std::fs::write(&blocked, b"file").unwrap();
        runtime.config.state_dir = blocked;
        let snapshot = fixture_snapshot();
        let ready = AtomicBool::new(false);
        assert!(runtime.apply_snapshot(&snapshot, &ready).await.is_err());
        assert!(!ready.load(Ordering::Relaxed));
        assert!(!runtime.valid);
        assert!(runtime.rules.is_none());
    }

    #[tokio::test]
    /// # Panics
    async fn apply_snapshot_reports_backend_reconcile_error() {
        let dir = tempfile::tempdir().unwrap();
        h3s_certs::private::directory(&dir.path().join("state")).unwrap();
        let mut runtime = fixture_runtime(dir.path());
        std::fs::write(dir.path().join("nft"), "#!/bin/sh\nexit 1\n").unwrap();
        let snapshot = fixture_snapshot();
        let ready = AtomicBool::new(false);
        assert!(runtime.apply_snapshot(&snapshot, &ready).await.is_err());
        assert!(!ready.load(Ordering::Relaxed));
        assert!(!runtime.valid);
        assert!(runtime.rules.is_none());
    }

    #[tokio::test]
    /// # Panics
    async fn apply_snapshot_reports_record_installed_error() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        h3s_certs::private::directory(&state_dir).unwrap();
        let mut runtime = fixture_runtime(dir.path());
        std::fs::create_dir(state_dir.join("status.json")).unwrap();
        let snapshot = fixture_snapshot();
        let ready = AtomicBool::new(false);
        assert!(runtime.apply_snapshot(&snapshot, &ready).await.is_err());
        assert!(!ready.load(Ordering::Relaxed));
        assert!(!runtime.valid);
        assert!(runtime.rules.is_none());
    }

    #[tokio::test]
    /// # Panics
    async fn apply_snapshot_skips_record_installed_when_reconcile_is_noop() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        h3s_certs::private::directory(&state_dir).unwrap();
        let mut runtime = fixture_runtime(dir.path());
        let snapshot = fixture_snapshot();
        let ready = AtomicBool::new(false);
        runtime.apply_snapshot(&snapshot, &ready).await.unwrap();
        let status = state_dir.join("status.json");
        std::fs::remove_file(&status).unwrap();
        std::fs::create_dir(&status).unwrap();
        // Second apply sees matching clean rules so reconcile returns Ok(false)
        // and skips record_installed (which would fail on the status directory).
        runtime.apply_snapshot(&snapshot, &ready).await.unwrap();
        assert!(ready.load(Ordering::Relaxed));
        assert!(runtime.valid);
        assert!(runtime.rules.is_some());
    }
}
