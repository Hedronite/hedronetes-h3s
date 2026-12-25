#![expect(
    clippy::expect_used,
    reason = "kubelet state is validated by the pod/volume lifecycle before this module unwraps it"
)]
use crate::{invalid, pod, Result};
use h3s_cri::{v1::ExecSyncRequest, Cri};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
trait ValueAt {
    fn at(&self, key: &str) -> &Value;
}
impl ValueAt for Value {
    fn at(&self, key: &str) -> &Value {
        self.get(key).unwrap_or(&Value::Null)
    }
}

/// Per-container probe readiness state. Clones share entries and one HTTP client,
/// so no asynchronous lock is held across CRI or network waits.
#[derive(Clone)]
pub struct State {
    entries: Arc<Mutex<HashMap<String, Entry>>>,
    client: reqwest::Client,
}
struct Entry {
    checked: Instant,
    success: u32,
    failure: u32,
    ready: bool,
}
impl Default for State {
    fn default() -> Self {
        Self {
            entries: Arc::new(Mutex::new(HashMap::new())),
            client: probe_client(),
        }
    }
}
/// # Panics
fn probe_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(60))
        .build()
        .expect("probe HTTP client")
}
fn threshold(p: &Value, key: &str, default: u64) -> u32 {
    u32::try_from(p.at(key).as_u64().unwrap_or(default))
        .unwrap_or(u32::MAX)
        .max(1)
}
impl State {
    /// Evaluate a readiness probe, honoring delays, periods and thresholds.
    ///
    /// # Errors
    /// Returns invalid probe configuration or CRI execution failures.
    pub async fn ready(
        &self,
        cri: &Cri,
        id: &str,
        c: &Value,
        ip: &str,
        started: i64,
    ) -> Result<bool> {
        let p = c.at("readinessProbe");
        if p.is_null() {
            return Ok(true);
        }
        let age = (time::OffsetDateTime::now_utc().unix_timestamp_nanos() - i128::from(started))
            / 1_000_000_000;
        if age < i128::from(p.at("initialDelaySeconds").as_u64().unwrap_or(0)) {
            return Ok(false);
        }
        let period = Duration::from_secs(p.at("periodSeconds").as_u64().unwrap_or(10).max(1));
        if let Some(ready) = self.cached(id, period) {
            return Ok(ready);
        }
        let timeout =
            Duration::from_secs(p.at("timeoutSeconds").as_u64().unwrap_or(1).clamp(1, 60));
        let passed = tokio::time::timeout(timeout, check(cri, &self.client, id, c, ip))
            .await
            .is_ok_and(|r| r.unwrap_or(false));
        Ok(self.record(p, id, passed))
    }
    /// # Panics
    fn cached(&self, id: &str, period: Duration) -> Option<bool> {
        let entries = self.entries.lock().expect("probe state");
        entries
            .get(id)
            .filter(|entry| crate::fresh(entry.checked, period))
            .map(|entry| entry.ready)
    }
    /// # Panics
    fn record(&self, p: &Value, id: &str, passed: bool) -> bool {
        let ok = threshold(p, "successThreshold", 1);
        let failed = threshold(p, "failureThreshold", 3);
        let mut entries = self.entries.lock().expect("probe state");
        let entry = entries.entry(id.into()).or_insert(Entry {
            checked: Instant::now(),
            success: 0,
            failure: 0,
            ready: false,
        });
        entry.checked = Instant::now();
        if passed {
            entry.success = entry.success.saturating_add(1);
            entry.failure = 0;
            if entry.success >= ok {
                entry.ready = true;
            }
        } else {
            entry.failure = entry.failure.saturating_add(1);
            entry.success = 0;
            if entry.failure >= failed {
                entry.ready = false;
            }
        }
        entry.ready
    }
    /// # Panics
    pub fn retain(&self, ids: &HashSet<String>) {
        self.entries
            .lock()
            .expect("probe state")
            .retain(|id, _| ids.contains(id));
    }
}
fn named_port(c: &Value, name: &str) -> Option<u16> {
    let port = c
        .at("ports")
        .as_array()?
        .iter()
        .find(|p| p.at("name") == name)?["containerPort"]
        .as_u64()?;
    u16::try_from(port).ok().filter(|p| *p != 0)
}
/// # Errors
fn port(v: &Value, c: &Value) -> Result<u16> {
    if let Some(number) = v.as_u64() {
        return u16::try_from(number)
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| invalid("invalid probe port"));
    }
    v.as_str()
        .and_then(|name| named_port(c, name))
        .ok_or_else(|| invalid("invalid probe port"))
}
/// # Errors
fn probe_ip(ip: &str) -> Result<IpAddr> {
    let address: IpAddr = ip
        .parse()
        .map_err(|_| invalid("missing Pod IP for readiness probe"))?;
    if address.is_loopback() || address.is_unspecified() || address.is_multicast() {
        return Err(invalid("invalid Pod IP for readiness probe"));
    }
    Ok(address)
}
/// # Errors
async fn exec_check(cri: &Cri, id: &str, p: &Value) -> Result<bool> {
    let r = cri
        .runtime()
        .exec_sync(ExecSyncRequest {
            container_id: id.into(),
            cmd: pod::strings(p.at("exec").at("command"))?,
            timeout: p.at("timeoutSeconds").as_i64().unwrap_or(1).clamp(1, 60),
        })
        .await
        .map_err(h3s_cri::Error::from)?
        .into_inner();
    Ok(r.exit_code == 0)
}
async fn tcp_check(address: IpAddr, port: u16) -> bool {
    tokio::net::TcpStream::connect((address, port))
        .await
        .is_ok()
}
/// # Errors
fn http_url(address: IpAddr, port: u16, p: &Value) -> Result<reqwest::Url> {
    let endpoint = SocketAddr::new(address, port);
    let mut url = reqwest::Url::parse(&format!("http://{endpoint}/"))
        .map_err(|error| crate::Error::Io(std::io::Error::other(error)))?;
    let path = p.at("httpGet").at("path").as_str().unwrap_or("/");
    if let Some((path, query)) = path.split_once('?') {
        url.set_path(path);
        url.set_query(Some(query));
    } else {
        url.set_path(path);
    }
    Ok(url)
}
async fn http_check(client: &reqwest::Client, url: &reqwest::Url) -> bool {
    client
        .get(url.clone())
        .header("user-agent", "h3s-probe")
        .send()
        .await
        .is_ok_and(|r| r.status().as_u16() >= 200 && r.status().as_u16() < 400)
}
/// # Errors
async fn check_network(
    client: &reqwest::Client,
    p: &Value,
    address: IpAddr,
    c: &Value,
) -> Result<bool> {
    if !p.at("tcpSocket").is_null() {
        return Ok(tcp_check(address, port(p.at("tcpSocket").at("port"), c)?).await);
    }
    let url = http_url(address, port(p.at("httpGet").at("port"), c)?, p)?;
    Ok(http_check(client, &url).await)
}
/// # Errors
async fn check(cri: &Cri, client: &reqwest::Client, id: &str, c: &Value, ip: &str) -> Result<bool> {
    let p = c.at("readinessProbe");
    if !p.at("exec").is_null() {
        return exec_check(cri, id, p).await;
    }
    check_network(client, p, probe_ip(ip)?, c).await
}
#[cfg(test)]
mod tests {
    use super::*;
    use h3s_cri::v1;
    use serde_json::json;
    use std::sync::atomic::{AtomicI32, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct ProbeCri {
        code: AtomicI32,
    }
    #[tonic::async_trait]
    impl v1::runtime_service_server::RuntimeService for ProbeCri {
        async fn version(
            &self,
            _request: tonic::Request<v1::VersionRequest>,
        ) -> std::result::Result<tonic::Response<v1::VersionResponse>, tonic::Status> {
            Ok(tonic::Response::new(v1::VersionResponse {
                version: "0.1.0".into(),
                runtime_name: "probe-cri".into(),
                runtime_version: "1.0.0".into(),
                runtime_api_version: "v1".into(),
            }))
        }
        async fn exec_sync(
            &self,
            _request: tonic::Request<v1::ExecSyncRequest>,
        ) -> std::result::Result<tonic::Response<v1::ExecSyncResponse>, tonic::Status> {
            Ok(tonic::Response::new(v1::ExecSyncResponse {
                stdout: Vec::new(),
                stderr: Vec::new(),
                exit_code: self.code.load(Ordering::SeqCst),
            }))
        }
    }
    /// # Panics
    async fn probe_cri() -> (tempfile::TempDir, Cri, Arc<ProbeCri>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let socket = dir.path().join("cri.sock");
        let listener = tokio::net::UnixListener::bind(&socket).expect("socket");
        let server = Arc::new(ProbeCri {
            code: AtomicI32::new(0),
        });
        let service = Arc::clone(&server);
        tokio::spawn(async move {
            drop(
                tonic::transport::Server::builder()
                    .add_service(v1::runtime_service_server::RuntimeServiceServer::from_arc(
                        service,
                    ))
                    .serve_with_incoming(tokio_stream::wrappers::UnixListenerStream::new(listener))
                    .await,
            );
        });
        let cri = Cri::connect(&format!("unix://{}", socket.display()))
            .await
            .expect("connect");
        (dir, cri, server)
    }
    /// # Panics
    fn started() -> i64 {
        i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos() - 5_000_000_000)
            .expect("timestamp fits i64")
    }

    #[tokio::test]
    /// # Panics
    async fn readiness_handles_delay_period_thresholds_and_retention() {
        let (_dir, cri, server) = probe_cri().await;
        let state = State::default();
        let no_probe = json!({"name":"web"});
        assert!(state
            .ready(&cri, "id", &no_probe, "10.0.0.2", started())
            .await
            .unwrap());
        let delayed =
            json!({"name":"web","readinessProbe":{"httpGet":{"port":80},"initialDelaySeconds":60}});
        assert!(!state
            .ready(&cri, "id", &delayed, "10.0.0.2", started())
            .await
            .unwrap());
        let exec = json!({"name":"web","readinessProbe":{"exec":{"command":["true"]},"periodSeconds":60,"successThreshold":2,"failureThreshold":2}});
        assert!(!state
            .ready(&cri, "c1", &exec, "10.0.0.2", started())
            .await
            .unwrap());
        {
            let mut entries = state.entries.lock().expect("state");
            entries.insert(
                "c1".into(),
                Entry {
                    checked: Instant::now() - Duration::from_secs(120),
                    success: 1,
                    failure: 0,
                    ready: false,
                },
            );
        }
        assert!(state
            .ready(&cri, "c1", &exec, "10.0.0.2", started())
            .await
            .unwrap());
        {
            let mut entries = state.entries.lock().expect("state");
            entries.get_mut("c1").expect("entry").checked =
                Instant::now() - Duration::from_secs(120);
        }
        server.code.store(1, Ordering::SeqCst);
        assert!(state
            .ready(&cri, "c1", &exec, "10.0.0.2", started())
            .await
            .unwrap());
        {
            let mut entries = state.entries.lock().expect("state");
            entries.get_mut("c1").expect("entry").checked =
                Instant::now() - Duration::from_secs(120);
        }
        assert!(!state
            .ready(&cri, "c1", &exec, "10.0.0.2", started())
            .await
            .unwrap());
        let keep: HashSet<String> = ["c1".into()].into_iter().collect();
        state.retain(&keep);
        assert!(state.entries.lock().expect("state").contains_key("c1"));
        state.retain(&HashSet::new());
        assert!(state.entries.lock().expect("state").is_empty());
    }

    #[test]
    /// # Panics
    fn port_resolution_supports_numbers_and_names_and_rejects_bad_values() {
        let c = json!({"ports":[{"name":"http","containerPort":8080}]});
        assert_eq!(port(&json!(8080), &c).unwrap(), 8080);
        assert_eq!(port(&json!("http"), &c).unwrap(), 8080);
        for bad in [json!(0), json!(70000), json!("missing"), json!({})] {
            assert!(port(&bad, &c).is_err());
        }
        let bad_named = json!({"ports":[{"name":"http","containerPort":0}]});
        assert!(port(&json!("http"), &bad_named).is_err());
    }

    #[tokio::test]
    /// # Panics
    async fn network_probes_cover_tcp_http_and_invalid_pod_ips() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                if address.port() == 1 {
                    break;
                }
                let mut req = [0u8; 512];
                let _read = stream.read(&mut req).await;
                let _write = stream
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                    .await;
            }
        });
        let client = probe_client();
        let tcp = json!({"readinessProbe":{"tcpSocket":{"port":address.port()}}});
        assert!(check_network(
            &client,
            tcp.at("readinessProbe"),
            IpAddr::from([127, 0, 0, 1]),
            &json!({})
        )
        .await
        .unwrap());
        let http =
            json!({"readinessProbe":{"httpGet":{"port":address.port(),"path":"/ready?x=1"}}});
        assert!(check_network(
            &client,
            http.at("readinessProbe"),
            IpAddr::from([127, 0, 0, 1]),
            &json!({})
        )
        .await
        .unwrap());
        let bad_path = json!({"readinessProbe":{"httpGet":{"port":"missing"},"tcpSocket":null}});
        assert!(check_network(
            &client,
            bad_path.at("readinessProbe"),
            IpAddr::from([127, 0, 0, 1]),
            &json!({})
        )
        .await
        .is_err());
        assert!(probe_ip("127.0.0.1").is_err());
        assert!(probe_ip("10.0.0.2").is_ok());
        let closer = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed = closer.local_addr().unwrap();
        drop(closer);
        let closed_probe = json!({"tcpSocket":{"port":closed.port()}});
        assert!(!check_network(
            &client,
            &closed_probe,
            IpAddr::from([127, 0, 0, 1]),
            &json!({})
        )
        .await
        .unwrap());
    }

    #[tokio::test]
    /// # Panics
    async fn check_dispatches_exec_and_rejects_bad_ip() {
        let (_dir, cri, _server) = probe_cri().await;
        let client = probe_client();
        let pod = json!({"readinessProbe":{"exec":{"command":["true"]},"timeoutSeconds":2}});
        assert!(check(&cri, &client, "cid", &pod, "10.0.0.2").await.unwrap());
        let tcp = json!({"readinessProbe":{"tcpSocket":{"port":80}}});
        assert!(check(&cri, &client, "cid", &tcp, "127.0.0.1")
            .await
            .is_err());
    }
    #[test]
    /// # Panics
    fn cached_reuses_young_entries_and_rejects_expired_entries() {
        let state = State::default();
        state.entries.lock().expect("state").insert(
            "id".into(),
            Entry {
                checked: Instant::now(),
                success: 0,
                failure: 0,
                ready: false,
            },
        );
        assert_eq!(state.cached("id", Duration::from_secs(10)), Some(false));
        state
            .entries
            .lock()
            .expect("state")
            .get_mut("id")
            .unwrap()
            .checked = Instant::now() - Duration::from_secs(10);
        assert_eq!(state.cached("id", Duration::from_secs(10)), None);
    }

    #[tokio::test]
    /// # Panics
    async fn readiness_delay_boundaries_and_exec_checks() {
        let (_dir, cri, _server) = probe_cri().await;
        let state = State::default();
        let started_ago = |nanos: i64| -> i64 {
            i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos())
                .expect("timestamp fits i64")
                - nanos
        };
        let delayed =
            json!({"readinessProbe":{"exec":{"command":["true"]},"initialDelaySeconds":60}});
        assert!(!state
            .ready(
                &cri,
                "delayed",
                &delayed,
                "10.0.0.2",
                started_ago(5_500_000_000)
            )
            .await
            .unwrap());
        let at_delay =
            json!({"readinessProbe":{"exec":{"command":["true"]},"initialDelaySeconds":1}});
        assert!(state
            .ready(
                &cri,
                "boundary",
                &at_delay,
                "10.0.0.2",
                started_ago(1_000_000_000)
            )
            .await
            .unwrap());
    }

    #[tokio::test]
    /// # Panics
    async fn http_check_requires_2xx_or_3xx_without_redirect_following() {
        for (status, expected) in [
            (199, false),
            (200, true),
            (399, true),
            (400, false),
            (500, false),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let mut req = [0u8; 512];
                    let _read = stream.read(&mut req).await;
                    let response = format!("HTTP/1.1 {status} X\r\ncontent-length: 0\r\n\r\n");
                    let _write = stream.write_all(response.as_bytes()).await;
                }
            });
            let url = reqwest::Url::parse(&format!("http://{address}/")).unwrap();
            assert_eq!(
                http_check(&probe_client(), &url).await,
                expected,
                "status {status}"
            );
            server.await.unwrap();
        }
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut req = [0u8; 512];
                let _read = stream.read(&mut req).await;
                let response = format!("HTTP/1.1 302 Found\r\nlocation: http://127.0.0.1:{closed}/\r\ncontent-length: 0\r\n\r\n");
                let _write = stream.write_all(response.as_bytes()).await;
            }
        });
        let url = reqwest::Url::parse(&format!("http://{address}/")).unwrap();
        assert!(http_check(&probe_client(), &url).await);
        server.await.unwrap();
    }
}
