//! Event-driven `/v1-h3s/netpol` watch client and `ip h3s_netpol` reconciliation loop.
use crate::{netpol, nft, persist_cached, Config, Endpoints, Error, Result, DRIFT_RESYNC};
use reqwest::{Client, Response, Url};
use serde_json::Value;
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use tokio::sync::mpsc;

const NETPOL_PATH: &str = "v1-h3s/netpol";
const NETPOL_OWNER_PREFIX: &str = "hedronetes.io/netpol/v1";
const MAX_NETPOL_BYTES: usize = 8_388_608;
const WATCH_TIMEOUT_SECS: u64 = 60;
const WATCH_HTTP_TIMEOUT_SECS: u64 = 75;
const NOT_FOUND_BACKOFF: Duration = Duration::from_secs(60);
const RETRY_BACKOFF: Duration = Duration::from_secs(2);

static NETPOL_APPLIES: AtomicU64 = AtomicU64::new(0);

/// Number of `ip h3s_netpol` rulesets installed by this process.
pub fn netpol_applies() -> u64 {
    NETPOL_APPLIES.load(Ordering::Relaxed)
}

fn log_to(mut writer: impl std::io::Write, msg: &str) {
    if writer.write_all(format!("{msg}\n").as_bytes()).is_err() {}
}

/// # Errors
/// Returns transport, status, size-limit, JSON, or snapshot validation errors.
async fn read_bounded_body(mut response: Response, limit: usize) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len().saturating_add(chunk.len()) > limit {
            return Err(Error::Invalid("netpol API body exceeds byte limit"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// # Errors
/// Returns transport or non-2xx HTTP status errors.
async fn send_netpol_get(client: &Client, url: Url, timeout: Duration) -> Result<Response> {
    let response = client.get(url).timeout(timeout).send().await?;
    let status = response.status();
    if !status.is_success() {
        return Err(Error::Status(status.as_u16()));
    }
    Ok(response)
}

/// # Errors
/// Returns `Error::Invalid` when `endpoint` is not a valid HTTPS origin.
fn netpol_watch_url(endpoint: &Url) -> Result<Url> {
    let mut url = crate::api::origin(endpoint, NETPOL_PATH)?;
    url.query_pairs_mut()
        .append_pair("watch", "true")
        .append_pair("timeoutSeconds", &WATCH_TIMEOUT_SECS.to_string());
    Ok(url)
}

/// Fetches a single sanitized `/v1-h3s/netpol` snapshot from `endpoint`.
///
/// # Errors
/// Returns URL, transport, HTTP status, size-limit, JSON, or validation errors.
pub(crate) async fn fetch_netpol(
    client: &Client,
    endpoint: &Url,
) -> Result<netpol::NetpolSnapshot> {
    let url = crate::api::origin(endpoint, NETPOL_PATH)?;
    let response = send_netpol_get(client, url, Duration::from_secs(10)).await?;
    let body = read_bounded_body(response, MAX_NETPOL_BYTES).await?;
    let value: Value = serde_json::from_slice(&body)?;
    netpol::NetpolSnapshot::from_json(&value)
}

/// # Errors
/// Returns JSON or validation errors for a non-empty NDJSON snapshot line.
fn parse_ndjson_line(line: &[u8]) -> Result<Option<netpol::NetpolSnapshot>> {
    let trimmed = line.trim_ascii();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let value: Value = serde_json::from_slice(trimmed)?;
    Ok(Some(netpol::NetpolSnapshot::from_json(&value)?))
}

/// # Errors
/// Returns size-limit, JSON, or snapshot validation errors while draining buffered lines.
async fn drain_lines(buf: &mut Vec<u8>, tx: &mpsc::Sender<netpol::NetpolSnapshot>) -> Result<bool> {
    while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
        let line: Vec<u8> = buf.drain(..=pos).collect();
        if let Some(snap) = parse_ndjson_line(&line)? {
            if tx.send(snap).await.is_err() {
                return Ok(false);
            }
        }
    }
    if buf.len() > MAX_NETPOL_BYTES {
        return Err(Error::Invalid("netpol watch line exceeds byte limit"));
    }
    Ok(true)
}

/// # Errors
/// Returns transport, line-limit, JSON, or validation errors while streaming chunks.
async fn stream_netpol_chunks(
    mut response: Response,
    tx: &mpsc::Sender<netpol::NetpolSnapshot>,
) -> Result<()> {
    let mut buf = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        buf.extend_from_slice(&chunk);
        if !drain_lines(&mut buf, tx).await? {
            return Ok(());
        }
    }
    Ok(())
}

/// Opens a long-lived `/v1-h3s/netpol?watch=true` NDJSON stream.
///
/// # Errors
/// Returns URL, transport, HTTP status, line-limit, JSON, or validation errors.
pub(crate) async fn watch_netpol(
    client: &Client,
    endpoint: &Url,
    tx: mpsc::Sender<netpol::NetpolSnapshot>,
) -> Result<()> {
    let url = netpol_watch_url(endpoint)?;
    let timeout = Duration::from_secs(WATCH_HTTP_TIMEOUT_SECS);
    let response = send_netpol_get(client, url, timeout).await?;
    stream_netpol_chunks(response, &tx).await
}

struct NetpolRuntime {
    state_dir: PathBuf,
    owner: String,
    backend: nft::Backend,
    installed: Option<Vec<u8>>,
    rules: Option<String>,
}

impl NetpolRuntime {
    fn new(state_dir: PathBuf, owner: String, backend: nft::Backend) -> Self {
        Self {
            state_dir,
            owner,
            backend,
            installed: None,
            rules: None,
        }
    }

    /// # Errors
    /// Returns ruleset rendering, nft helper, or private state persistence errors.
    async fn apply_snapshot(&mut self, snap: &netpol::NetpolSnapshot) -> Result<bool> {
        let plan = netpol::plan_netpol(snap);
        let rules = netpol::render_netpol(&plan, &self.owner)?;
        let changed = self.backend.reconcile(&rules, false).await?;
        if changed {
            NETPOL_APPLIES.fetch_add(1, Ordering::Relaxed);
            persist_cached(
                self.state_dir.join("netpol.nft"),
                rules.as_bytes().to_vec(),
                &mut self.installed,
            )
            .await?;
        }
        self.rules = Some(rules);
        Ok(changed)
    }

    async fn drift(&mut self) {
        let Some(rules) = self.rules.clone() else {
            return;
        };
        if let Err(error) = self.backend.reconcile(&rules, true).await {
            log_to(
                std::io::stderr(),
                &format!("h3s NetworkPolicy drift check failed: {error}; retrying"),
            );
        }
    }
}

fn netpol_retry_delay(error: &Error, warned_404: &mut bool) -> Duration {
    if matches!(error, Error::Status(404)) {
        if !*warned_404 {
            log_to(
                std::io::stderr(),
                "h3s NetworkPolicy: /v1-h3s/netpol returned 404; retrying slowly",
            );
            *warned_404 = true;
        }
        return NOT_FOUND_BACKOFF;
    }
    log_to(
        std::io::stderr(),
        &format!("h3s NetworkPolicy: {error}; keeping last valid rules"),
    );
    RETRY_BACKOFF
}

async fn monitor_netpol(
    runtime: &mut NetpolRuntime,
    rx: &mut mpsc::Receiver<netpol::NetpolSnapshot>,
    drift: Duration,
) {
    loop {
        tokio::select! {
            msg = rx.recv() => {
                let Some(snap) = msg else { return };
                if let Err(error) = runtime.apply_snapshot(&snap).await {
                    log_to(std::io::stderr(), &format!("h3s NetworkPolicy apply failed: {error}; keeping last valid rules"));
                }
            }
            () = tokio::time::sleep(drift) => runtime.drift().await,
        }
    }
}

/// # Errors
/// Returns state directory, process lock, or nft backend initialization errors.
fn init_netpol_runtime(config: Config) -> Result<(NetpolRuntime, std::fs::File)> {
    h3s_certs::private::directory(&config.state_dir)?;
    let lock = h3s_certs::private::exclusive_process_lock(&config.state_dir.join(".netpol.lock"))?;
    let backend = nft::Backend::new_for_table(
        &config.nft_binary,
        netpol::NETPOL_TABLE,
        NETPOL_OWNER_PREFIX,
        &config.owner,
    )?;
    Ok((
        NetpolRuntime::new(config.state_dir, config.owner, backend),
        lock,
    ))
}

async fn run_netpol_cycle(
    runtime: &mut NetpolRuntime,
    client: &Client,
    endpoints: &Endpoints,
    warned_404: &mut bool,
) -> Duration {
    let snap = match endpoints.netpol_snapshot(client).await {
        Ok(snap) => {
            *warned_404 = false;
            snap
        }
        Err(error) => return netpol_retry_delay(&error, warned_404),
    };
    if let Err(error) = runtime.apply_snapshot(&snap).await {
        log_to(
            std::io::stderr(),
            &format!("h3s NetworkPolicy apply failed: {error}; retrying"),
        );
        return RETRY_BACKOFF;
    }
    let (tx, mut rx) = mpsc::channel(16);
    let url = endpoints.current_url();
    let client = client.clone();
    let task = tokio::spawn(async move {
        drop(watch_netpol(&client, &url, tx).await);
    });
    monitor_netpol(runtime, &mut rx, DRIFT_RESYNC).await;
    task.abort();
    Duration::from_millis(100)
}

/// Reconciles `ip h3s_netpol` from `/v1-h3s/netpol` watch events and periodic drift checks.
///
/// # Errors
/// Returns state directory, process lock, or nft backend initialization errors.
pub async fn run_netpol(config: Config, client: Client, endpoints: &Endpoints) -> Result<()> {
    let (mut runtime, _lock) = init_netpol_runtime(config)?;
    let mut warned_404 = false;
    loop {
        let delay = run_netpol_cycle(&mut runtime, &client, endpoints, &mut warned_404).await;
        tokio::time::sleep(delay).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Arc;

    fn sample_json(rv: &str, name: &str) -> Value {
        json!({
            "resourceVersion": rv,
            "nodeName": "w1",
            "localPods": [{"namespace": "app", "name": name, "ip": "10.42.0.5", "labels": {"a": "b"}, "ports": []}],
            "peerPods": [],
            "namespaces": [{"name": "app", "labels": {}}],
            "networkPolicies": [{"metadata": {"name": "deny", "namespace": "app"}, "spec": {"podSelector": {}}}]
        })
    }

    fn write_nft_script(dir: &std::path::Path, owner: &str) -> PathBuf {
        let script = dir.join("fake-nft");
        let tables = dir.join("tables.json");
        let state = dir.join("state.json");
        let writes = dir.join("writes.log");
        let full = format!("{NETPOL_OWNER_PREFIX}:{owner}");
        drop(std::fs::write(&tables, r#"{"nftables":[]}"#));
        drop(std::fs::write(&state, r#"{"nftables":[]}"#));
        let tbl = format!(
            r#"{{"nftables":[{{"table":{{"family":"ip","name":"{}","comment":"{full}"}}}}]}}"#,
            netpol::NETPOL_TABLE
        );
        let body = format!(
            "#!/bin/sh\ncase \"$*\" in\n'--json list tables') cat '{}' ;;\n'--json --stateless list table ip {}') cat '{}' ;;\n'--file -') cat >/dev/null; echo apply >> '{}'; printf '%s' '{tbl}' > '{}' ; printf '%s' '{tbl}' > '{}' ;;\n*) exit 1 ;;\nesac\n",
            tables.display(), netpol::NETPOL_TABLE, state.display(), writes.display(), tables.display(), state.display(),
        );
        drop(std::fs::write(&script, body));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::metadata(&script) {
                let mut perms = meta.permissions();
                perms.set_mode(0o755);
                drop(std::fs::set_permissions(&script, perms));
            }
        }
        script
    }

    /// # Errors
    /// Returns fixture setup or TLS configuration errors.
    fn build_mock_tls(
    ) -> std::result::Result<(tempfile::TempDir, tokio_rustls::TlsAcceptor, Client), String> {
        use std::os::unix::fs::PermissionsExt;
        let pki_dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let pki_path = pki_dir.path().join("pki");
        std::fs::create_dir(&pki_path).map_err(|e| e.to_string())?;
        let mut perms = std::fs::metadata(&pki_path)
            .map_err(|e| e.to_string())?
            .permissions();
        perms.set_mode(0o700);
        std::fs::set_permissions(&pki_path, perms).map_err(|e| e.to_string())?;
        let pki = h3s_certs::ClusterPki::open_or_create(&pki_path, &["127.0.0.1".to_owned()])
            .map_err(|e| e.to_string())?;
        let mut srv = pki.server_config().map_err(|e| e.to_string())?;
        srv.alpn_protocols = vec![b"http/1.1".to_vec()];
        let ca =
            reqwest::Certificate::from_pem(pki.ca_pem().as_bytes()).map_err(|e| e.to_string())?;
        let client = Client::builder()
            .add_root_certificate(ca)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| e.to_string())?;
        Ok((
            pki_dir,
            tokio_rustls::TlsAcceptor::from(Arc::new(srv)),
            client,
        ))
    }

    /// # Errors
    /// Returns fixture setup, bind, TLS, or URL errors.
    async fn spawn_tls_mock(
        status: &str,
        body: &str,
    ) -> std::result::Result<(tempfile::TempDir, Client, Url, tokio::task::JoinHandle<()>), String>
    {
        let (pki_dir, acceptor, client) = build_mock_tls()?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let resp = format!(
            "HTTP/1.1 {status}
content-type: application/json
content-length: {}
connection: close

{body}",
            body.len()
        );
        let handle = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = [0u8; 2048];
                    drop(tls.read(&mut buf).await);
                    drop(tls.write_all(resp.as_bytes()).await);
                    drop(tls.shutdown().await);
                }
            }
        });
        let url = Url::parse(&format!("https://{addr}/")).map_err(|e| e.to_string())?;
        Ok((pki_dir, client, url, handle))
    }

    fn test_config(dir: &std::path::Path, owner_ch: char) -> Config {
        let owner: String = std::iter::repeat_n(owner_ch, 64).collect();
        Config {
            nft_binary: write_nft_script(dir, &owner),
            state_dir: dir.join("s"),
            node_name: "w1".into(),
            owner,
        }
    }

    fn write_count(dir: &std::path::Path) -> usize {
        std::fs::read_to_string(dir.join("writes.log"))
            .unwrap_or_default()
            .lines()
            .count()
    }

    /// # Panics
    /// Panics if NDJSON parsing, buffering, or `netpol_watch_url` diverges.
    #[tokio::test]
    async fn ndjson_line_parser_drain_and_watch_url_hold() {
        assert!(
            parse_ndjson_line(b"  \r\n").ok().flatten().is_none(),
            "blank skipped"
        );
        let raw = format!("{}\n", sample_json("1", "p1"));
        let (tx, mut rx) = mpsc::channel(4);
        let mut buf = format!("\n{raw}").into_bytes();
        assert!(
            drain_lines(&mut buf, &tx).await.is_ok_and(|k| k),
            "keep open"
        );
        assert!(rx.try_recv().is_ok(), "snapshot delivered");
        let mut huge = vec![b'a'; MAX_NETPOL_BYTES + 1];
        assert!(
            drain_lines(&mut huge, &tx).await.is_err(),
            "oversized rejected"
        );
        drop(rx);
        let mut next = raw.into_bytes();
        assert!(
            drain_lines(&mut next, &tx).await.is_ok_and(|k| !k),
            "closed rx stops"
        );
        let url = Url::parse("https://127.0.0.1:6443/");
        assert!(url.is_ok(), "url ok");
        if let Ok(ok_url) = url {
            assert!(
                netpol_watch_url(&ok_url).is_ok_and(|u| u.as_str().contains("watch=true")),
                "watch url"
            );
        }
    }

    /// # Panics
    /// Panics if `log_to`, `drain_lines`, or `read_bounded_body` boundaries fail.
    #[tokio::test]
    async fn log_to_and_body_size_boundaries_hold() {
        let mut out = Vec::new();
        log_to(&mut out, "hello");
        assert_eq!(out, b"hello\n", "log_to writes line");
        let (tx, _rx) = mpsc::channel(2);
        let mut exact = vec![b'a'; MAX_NETPOL_BYTES];
        assert!(
            drain_lines(&mut exact, &tx).await.is_ok_and(|k| k),
            "exact limit ok"
        );
        let mock = spawn_tls_mock("200 OK", "abcd").await;
        assert!(mock.is_ok(), "mock ok");
        let Ok((_pki, client, url, h)) = mock else {
            return;
        };
        let r_eq = send_netpol_get(&client, url.clone(), Duration::from_secs(5)).await;
        assert!(r_eq.is_ok(), "req eq");
        if let Ok(resp) = r_eq {
            assert!(
                read_bounded_body(resp, 4).await.is_ok_and(|b| b == b"abcd"),
                "exact 4 ok"
            );
        }
        let r_lt = send_netpol_get(&client, url, Duration::from_secs(5)).await;
        assert!(r_lt.is_ok(), "req lt");
        if let Ok(resp) = r_lt {
            assert!(read_bounded_body(resp, 3).await.is_err(), "5>4? 4>3 err");
        }
        h.abort();
    }

    /// # Panics
    /// Panics if `NetpolRuntime` writes `netpol.nft` on unchanged snapshots or skips drift repair.
    #[tokio::test]
    async fn netpol_runtime_applies_persists_once_and_repairs_drift() {
        let dir_res = tempfile::tempdir();
        assert!(dir_res.is_ok(), "tempdir");
        let Ok(dir) = dir_res else { return };
        let cfg = test_config(dir.path(), 'a');
        let state_dir = cfg.state_dir.clone();
        let before = netpol_applies();
        let snap = netpol::NetpolSnapshot::from_json(&sample_json("1", "p1"));
        assert!(snap.is_ok(), "sample snapshot");
        let Ok(s1) = snap else { return };
        let init = init_netpol_runtime(cfg);
        assert!(init.is_ok(), "init runtime");
        let Ok((mut rt, _lock)) = init else { return };
        assert!(
            matches!(rt.apply_snapshot(&s1).await, Ok(true)),
            "first apply installs"
        );
        assert!(netpol_applies() > before, "counter incremented");
        assert!(state_dir.join("netpol.nft").is_file(), "netpol.nft written");
        assert!(
            matches!(rt.apply_snapshot(&s1).await, Ok(false)),
            "second apply noop"
        );
        assert_eq!(write_count(dir.path()), 1, "zero idle writes");
        rt.drift().await;
        assert_eq!(write_count(dir.path()), 1, "drift noop");
        drop(std::fs::write(
            dir.path().join("tables.json"),
            r#"{"nftables":[]}"#,
        ));
        drop(std::fs::write(
            dir.path().join("state.json"),
            r#"{"nftables":[]}"#,
        ));
        rt.drift().await;
        assert_eq!(write_count(dir.path()), 2, "drift repairs wiped table");
    }

    /// # Panics
    /// Panics if `monitor_netpol` ignores delivered snapshots.
    #[tokio::test]
    async fn monitor_netpol_applies_received_snapshot() {
        let dir_res = tempfile::tempdir();
        assert!(dir_res.is_ok(), "tempdir");
        let Ok(dir) = dir_res else { return };
        let init = init_netpol_runtime(test_config(dir.path(), 'c'));
        assert!(init.is_ok(), "init runtime");
        let Ok((mut rt, _lock)) = init else { return };
        let snap = netpol::NetpolSnapshot::from_json(&sample_json("1", "p1"));
        assert!(snap.is_ok(), "sample snapshot");
        let Ok(s1) = snap else { return };
        let (tx, mut rx) = mpsc::channel(2);
        assert!(tx.send(s1).await.is_ok(), "send snap");
        drop(tx);
        monitor_netpol(&mut rt, &mut rx, Duration::from_secs(60)).await;
        assert_eq!(write_count(dir.path()), 1, "monitor applied snapshot");
    }

    /// # Errors
    /// Returns fixture setup, bind, or URL errors.
    async fn spawn_two_chunk_tls_mock(
        line1: String,
        line2: String,
        gate: Arc<tokio::sync::Notify>,
    ) -> std::result::Result<(tempfile::TempDir, Client, Url, tokio::task::JoinHandle<()>), String>
    {
        let (pki_dir, acceptor, client) = build_mock_tls()?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let len = line1.len() + line2.len();
        let hdr = format!("HTTP/1.1 200 OK\r\ncontent-type: application/x-ndjson\r\ncontent-length: {len}\r\nconnection: close\r\n\r\n");
        let handle = tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                drop(tcp.set_nodelay(true));
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = [0u8; 2048];
                    drop(tls.read(&mut buf).await);
                    drop(tls.write_all(hdr.as_bytes()).await);
                    drop(tls.write_all(line1.as_bytes()).await);
                    drop(tls.flush().await);
                    gate.notified().await;
                    drop(tls.write_all(line2.as_bytes()).await);
                    drop(tls.shutdown().await);
                }
            }
        });
        let url = Url::parse(&format!("https://{addr}/")).map_err(|e| e.to_string())?;
        Ok((pki_dir, client, url, handle))
    }

    /// # Panics
    /// Panics if `fetch_netpol` or multi-chunk `watch_netpol` fail on a 200 OK TLS endpoint.
    #[tokio::test]
    async fn tls_fetch_and_watch_cover_200() {
        let l1 = format!("{}\n", sample_json("1", "p1"));
        let l2 = format!("{}\n", sample_json("2", "p2"));
        let mock = spawn_tls_mock("200 OK", &l1).await;
        assert!(mock.is_ok(), "mock 200: {:?}", mock.as_ref().err());
        let Ok((_pki, client, url, h)) = mock else {
            return;
        };
        assert!(fetch_netpol(&client, &url).await.is_ok(), "fetch 200");
        h.abort();
        let gate = Arc::new(tokio::sync::Notify::new());
        let stream_mock = spawn_two_chunk_tls_mock(l1, l2, Arc::clone(&gate)).await;
        assert!(stream_mock.is_ok(), "stream mock");
        let Ok((_pki2, sc, su, sh)) = stream_mock else {
            return;
        };
        let (tx, mut rx) = mpsc::channel(4);
        let wt = tokio::spawn(async move { watch_netpol(&sc, &su, tx).await });
        assert!(rx.recv().await.is_some(), "chunk 1 delivered");
        gate.notify_one();
        assert!(rx.recv().await.is_some(), "chunk 2 delivered");
        assert!(matches!(wt.await, Ok(Ok(()))), "watch finished ok");
        sh.abort();
    }

    /// # Panics
    /// Panics if `run_netpol_cycle` diverges on 200 success or nft apply errors.
    #[tokio::test]
    async fn run_netpol_cycle_covers_success_and_apply_error() {
        let body = format!("{}\n", sample_json("1", "p1"));
        let mock = spawn_tls_mock("200 OK", &body).await;
        let dir_res = tempfile::tempdir();
        assert!(mock.is_ok() && dir_res.is_ok(), "fixtures");
        let (Ok((_pki, client, url, h)), Ok(dir)) = (mock, dir_res) else {
            return;
        };
        let ep_res = Endpoints::new(vec![url]);
        let init = init_netpol_runtime(test_config(dir.path(), 'e'));
        assert!(ep_res.is_ok() && init.is_ok(), "init");
        let (Ok(ep), Ok((mut rt, _lock))) = (ep_res, init) else {
            return;
        };
        let mut warned = true;
        let d = run_netpol_cycle(&mut rt, &client, &ep, &mut warned).await;
        assert_eq!(d, Duration::from_millis(100), "200 cycle returns 100ms");
        assert!(!warned, "200 clears warned");
        assert_eq!(write_count(dir.path()), 1, "200 applied once");
        let bad_dir = tempfile::tempdir();
        assert!(bad_dir.is_ok(), "bad_dir");
        let Ok(bad_dir) = bad_dir else { return };
        let bad_init = init_netpol_runtime(test_config(bad_dir.path(), 'f'));
        assert!(bad_init.is_ok(), "bad_init");
        let Ok((mut bad_rt, _bad_lock)) = bad_init else {
            return;
        };
        drop(std::fs::write(
            bad_dir.path().join("tables.json"),
            "not-json",
        ));
        let d2 = run_netpol_cycle(&mut bad_rt, &client, &ep, &mut warned).await;
        assert_eq!(d2, RETRY_BACKOFF, "apply error returns retry backoff");
        h.abort();
    }

    /// # Panics
    /// Panics if `fetch_netpol`, `watch_netpol`, or `run_netpol_cycle` fail to handle 404.
    #[tokio::test]
    async fn tls_fetch_watch_and_cycle_cover_404() {
        let mock = spawn_tls_mock("404 Not Found", "{}").await;
        assert!(mock.is_ok(), "mock 404: {:?}", mock.as_ref().err());
        let Ok((_pki, c404, u404, h404)) = mock else {
            return;
        };
        assert!(
            matches!(fetch_netpol(&c404, &u404).await, Err(Error::Status(404))),
            "fetch 404"
        );
        let (tx, _rx) = mpsc::channel(1);
        assert!(
            matches!(
                watch_netpol(&c404, &u404, tx).await,
                Err(Error::Status(404))
            ),
            "watch 404"
        );
        let ep_res = Endpoints::new(vec![u404]);
        let dir_res = tempfile::tempdir();
        assert!(ep_res.is_ok() && dir_res.is_ok(), "fixtures");
        let (Ok(ep404), Ok(dir)) = (ep_res, dir_res) else {
            return;
        };
        let init = init_netpol_runtime(test_config(dir.path(), 'd'));
        assert!(init.is_ok(), "init runtime");
        let Ok((mut rt, _lock)) = init else { return };
        let mut warned = false;
        assert_eq!(
            run_netpol_cycle(&mut rt, &c404, &ep404, &mut warned).await,
            NOT_FOUND_BACKOFF,
            "404 slow retry"
        );
        assert!(warned, "warned once");
        h404.abort();
    }

    /// # Panics
    /// Panics if `run_netpol` exits early or `404`/`500` backoff diverges.
    #[tokio::test]
    async fn run_netpol_stays_pending_and_retry_delays_hold() {
        let mut warned = false;
        assert_eq!(
            netpol_retry_delay(&Error::Status(404), &mut warned),
            NOT_FOUND_BACKOFF,
            "404"
        );
        assert_eq!(
            netpol_retry_delay(&Error::Status(500), &mut warned),
            RETRY_BACKOFF,
            "500"
        );
        let dir_res = tempfile::tempdir();
        let mock = spawn_tls_mock("404 Not Found", "{}").await;
        assert!(
            dir_res.is_ok() && mock.is_ok(),
            "fixtures: {:?}",
            mock.as_ref().err()
        );
        let (Ok(dir), Ok((_pki, client, url, h))) = (dir_res, mock) else {
            return;
        };
        let cfg = test_config(dir.path(), 'b');
        let ep_res = Endpoints::new(vec![url]);
        assert!(ep_res.is_ok(), "endpoints");
        let Ok(ep) = ep_res else { return };
        assert!(
            tokio::time::timeout(Duration::from_millis(80), run_netpol(cfg, client, &ep))
                .await
                .is_err(),
            "stays pending"
        );
        h.abort();
    }

    /// # Panics
    /// Panics if `drift` or `monitor_netpol` fail to handle empty rules, apply errors, or ticks.
    #[tokio::test]
    async fn drift_and_monitor_cover_empty_error_and_timer() {
        let dir_res = tempfile::tempdir();
        assert!(dir_res.is_ok(), "tempdir");
        let Ok(dir) = dir_res else { return };
        let init = init_netpol_runtime(test_config(dir.path(), '9'));
        assert!(init.is_ok(), "init runtime");
        let Ok((mut rt, _lock)) = init else { return };
        rt.drift().await;
        assert_eq!(write_count(dir.path()), 0, "empty drift noop");
        let snap = netpol::NetpolSnapshot::from_json(&sample_json("1", "p1"));
        assert!(snap.is_ok(), "sample snapshot");
        let Ok(s1) = snap else { return };
        assert!(matches!(rt.apply_snapshot(&s1).await, Ok(true)), "applied");
        drop(std::fs::write(dir.path().join("tables.json"), "bad-json"));
        rt.drift().await;
        let (tx, mut rx) = mpsc::channel(2);
        assert!(tx.send(s1).await.is_ok(), "send snap");
        let timed = tokio::time::timeout(
            Duration::from_millis(35),
            monitor_netpol(&mut rt, &mut rx, Duration::from_millis(10)),
        )
        .await;
        assert!(timed.is_err(), "monitor stayed open across drift tick");
        drop(tx);
    }
}
