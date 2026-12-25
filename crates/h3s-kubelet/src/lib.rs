#![expect(
    clippy::expect_used,
    reason = "kubelet state is validated by the pod/volume lifecycle before this module unwraps it"
)]
//! Native enrollment, Node/Lease lifecycle and assigned-Pod CRI reconciliation.
mod capacity;
mod dns;
#[cfg(test)]
mod fake_api;
mod fsm;
pub use dns::ClusterDns;
pub use node::parse_node_labels;
pub use servers::normalize_servers;
mod inputs;
mod kubeconfig;
mod node;
mod pod;
mod probe;
mod runtime;
pub mod runtime_class;
mod servers;
mod service;
mod volumes;
mod watch;
use h3s_api::endpoint::EndpointSelector;
use h3s_api::{JoinRequest, JoinResponse};
use h3s_auth::bootstrap::{random_secret, valid_password, valid_token};
use h3s_certs::{private, Identity};
use reqwest::{Client, Method, Url};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use servers::{failover_request, retryable_method, Endpoints};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    io::Read,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");
/// Whether a cached snapshot timestamp is still within its TTL.
pub(crate) fn fresh(at: Instant, ttl: Duration) -> bool {
    at.elapsed().as_secs() < ttl.as_secs()
}
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Proxy(#[from] h3s_proxy::Error),
    #[error("agent runtime: {0}")]
    Runtime(#[from] h3s_cri::Error),
    #[error("agent configuration: {0}")]
    Configuration(&'static str),
    /// Kubeconfig parsing or credential validation failure.
    #[error("agent kubeconfig: {0}")]
    Kubeconfig(String),
    /// RuntimeClass resolution or CRI handler validation failed.
    #[error("agent runtime handler: {0}")]
    RuntimeHandler(String),
    #[error("agent credential operation failed: {0}")]
    Credentials(#[from] h3s_certs::Error),
    #[error("agent I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("agent HTTPS request failed")]
    Transport(#[from] reqwest::Error),
    #[error("agent API returned status {0}")]
    Status(u16),
}
type Result<T> = std::result::Result<T, Error>;
/// How the agent obtains its API identity.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum JoinMode {
    /// Native h3s enrollment, serving certificate and supervisor tunnel.
    #[default]
    H3s,
    /// Stock Kubernetes / GKE kubeconfig; no h3s-only endpoints are dialed.
    Kubeconfig,
}
#[derive(Clone)]
pub struct Config {
    /// Ordered HTTPS server origins; the first is the initial bootstrap endpoint.
    pub servers: Vec<String>,
    pub ca_file: PathBuf,
    pub node_name: String,
    pub node_ip: IpAddr,
    pub data_dir: PathBuf,
    pub token: Option<String>,
    pub kubelet_port: u16,
    pub runtime_endpoint: Option<String>,
    /// CRI runtime handler used when a Pod does not select a RuntimeClass.
    pub default_runtime_handler: String,
    pub service_proxy_nft: Option<PathBuf>,
    pub cluster_dns: Option<ClusterDns>,
    /// Native h3s join or stock Kubernetes kubeconfig join.
    pub join_mode: JoinMode,
    /// Private kubeconfig path when `join_mode` is `JoinMode::Kubeconfig`.
    pub kubeconfig: Option<PathBuf>,
    /// Validated kubelet-allowed labels applied to this node's Node object.
    pub node_labels: BTreeMap<String, String>,
    /// Explicit TokenRequest audience; omitted to use the API server default.
    pub token_audience: Option<String>,
}
/// Private on-disk state: no Debug, never included in Node status or log output.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    version: u32,
    #[serde(rename = "server")]
    _server: String,
    node_name: String,
    ca_pem: String,
    private_key_pem: String,
    csr_pem: String,
    password: String,
    certificate_pem: Option<String>,
}
pub(crate) struct CachedInput {
    pub(crate) value: BTreeMap<String, Vec<u8>>,
    pub(crate) at: Instant,
}
pub(crate) struct CachedToken {
    pub(crate) value: String,
    pub(crate) at: Instant,
}
pub struct Agent {
    _lock: fs::File,
    client: Client,
    endpoints: Vec<Url>,
    selector: Mutex<EndpointSelector>,
    name: String,
    ip: IpAddr,
    tunnel_tls: Arc<rustls::ClientConfig>,
    tunnel_urls: Vec<String>,
    ca_pem: String,
    agent_dir: PathBuf,
    kubelet_port: std::sync::atomic::AtomicU16,
    runtime: Option<Arc<runtime::Runtime>>,
    ready: Arc<std::sync::atomic::AtomicBool>,
    service_proxy_nft: Option<PathBuf>,
    proxy_ready: Arc<std::sync::atomic::AtomicBool>,
    join_mode: JoinMode,
    node_labels: BTreeMap<String, String>,
    token_audience: Option<String>,
    capacity_cache: capacity::Cache,
    pub(crate) input_cache: Mutex<HashMap<String, CachedInput>>,
    pub(crate) token_cache: Mutex<HashMap<String, CachedToken>>,
}
fn invalid(message: &'static str) -> Error {
    Error::Configuration(message)
}
impl From<h3s_api::pod_profile::Unsupported> for Error {
    fn from(e: h3s_api::pod_profile::Unsupported) -> Self {
        Error::Configuration(e.0)
    }
}
fn endpoint(server: &str) -> Result<Url> {
    let url = Url::parse(server).map_err(|_| invalid("invalid server URL"))?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err(invalid(
            "server must be an HTTPS origin without userinfo, path, query or fragment",
        ));
    }
    Ok(url)
}
fn builder() -> reqwest::ClientBuilder {
    Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .tls_sslkeylogfile(false)
}
async fn body(mut response: reqwest::Response) -> Result<(u16, Value)> {
    let code = response.status().as_u16();
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if data.len() + chunk.len() > 2 * 1024 * 1024 {
            return Err(invalid("API response exceeds limit"));
        }
        data.extend_from_slice(&chunk);
    }
    let value = serde_json::from_slice(&data).map_err(|_| invalid("API did not return JSON"))?;
    Ok((code, value))
}
/// Send one HTTP request to a chosen endpoint and decode its JSON body.
///
/// # Errors
/// Returns invalid path, transport or response decoding errors.
async fn send_request(
    client: Client,
    endpoint: Url,
    method: Method,
    path: String,
    value: Option<Value>,
) -> Result<(u16, Value)> {
    let Ok(url) = endpoint.join(&path) else {
        return Err(invalid("invalid API path"));
    };
    let mut request = client.request(method, url);
    if let Some(value) = value {
        request = request.json(&value);
    }
    match request.send().await {
        Ok(response) => body(response).await,
        Err(error) => Err(Error::Transport(error)),
    }
}

/// Validate an optional native Service proxy executable path.
///
/// # Errors
/// Returns a configuration or I/O error when the executable is not an absolute regular file.
fn validate_service_proxy(config: &Config) -> Result<()> {
    if let Some(nft) = &config.service_proxy_nft {
        if !nft.is_absolute() || !nft.metadata()?.is_file() {
            return Err(invalid("service proxy requires an absolute nft executable"));
        }
    }
    Ok(())
}

/// Validate the node name and reachable non-loopback node IP.
///
/// # Errors
/// Returns a configuration error for an invalid node name or unusable node IP.
fn validate_node_identity(config: &Config) -> Result<()> {
    if !h3s_api::valid_node_name(&config.node_name) {
        return Err(invalid("invalid node name"));
    }
    if config.node_ip.is_unspecified()
        || config.node_ip.is_multicast()
        || config.node_ip.is_loopback()
    {
        return Err(invalid(
            "node IP must identify its reachable node interface",
        ));
    }
    Ok(())
}

/// Validate an optional explicit TokenRequest audience.
///
/// # Errors
/// Returns a configuration error for empty, oversized or control-character audiences.
fn validate_token_audience(config: &Config) -> Result<()> {
    if let Some(audience) = &config.token_audience {
        if audience.is_empty()
            || audience.len() > 256
            || audience.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(invalid(
                "token audience must be a non-empty printable string up to 256 bytes",
            ));
        }
    }
    Ok(())
}

/// Create the private agent directory and acquire its lifetime process lock.
///
/// # Errors
/// Returns credential or I/O errors for unsafe directories or lock contention.
fn open_agent_dir(data_dir: &Path) -> Result<(PathBuf, fs::File)> {
    let dir = data_dir.join("agent");
    private::directory(&dir)?;
    let lock = private::exclusive_process_lock(&dir.join(".agent.lock"))?;
    Ok((dir, lock))
}

/// Build the optional CRI runtime rooted under the agent directory.
///
/// # Errors
/// Returns a configuration error for an invalid runtime endpoint or handler.
fn runtime_for(config: &Config, dir: &Path) -> Result<Option<Arc<runtime::Runtime>>> {
    config
        .runtime_endpoint
        .as_ref()
        .map(|endpoint| {
            runtime::Runtime::new(
                endpoint.clone(),
                dir.join("pods"),
                config.cluster_dns.clone(),
                config.default_runtime_handler.clone(),
            )
            .map(Arc::new)
        })
        .transpose()
}

/// Connect through a validated private kubeconfig without h3s enrollment.
///
/// # Errors
/// Returns kubeconfig, credential, directory lock, TLS client or runtime errors.
async fn connect_kubeconfig(config: Config) -> Result<Agent> {
    let path = config
        .kubeconfig
        .as_deref()
        .ok_or_else(|| invalid("kubeconfig mode requires --kubeconfig"))?;
    let loaded = kubeconfig::load(path, &config.node_name)?;
    let (dir, lock) = open_agent_dir(&config.data_dir)?;
    let client = builder()
        .tls_backend_preconfigured(loaded.tls.clone())
        .build()?;
    let runtime = runtime_for(&config, &dir)?;
    Ok(Agent {
        _lock: lock,
        client,
        endpoints: vec![loaded.server],
        selector: Mutex::new(EndpointSelector::new(1)),
        name: config.node_name,
        ip: config.node_ip,
        tunnel_tls: Arc::new(loaded.tls),
        tunnel_urls: Vec::new(),
        ca_pem: loaded.ca_pem,
        agent_dir: dir,
        kubelet_port: std::sync::atomic::AtomicU16::new(config.kubelet_port),
        runtime,
        ready: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        service_proxy_nft: config.service_proxy_nft,
        proxy_ready: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        join_mode: JoinMode::Kubeconfig,
        node_labels: config.node_labels,
        token_audience: config.token_audience,
        capacity_cache: capacity::Cache::default(),
        input_cache: Mutex::new(HashMap::new()),
        token_cache: Mutex::new(HashMap::new()),
    })
}
impl Agent {
    /// Validate configuration and connect in the selected join mode.
    ///
    /// # Errors
    /// Returns configuration, kubeconfig/credential, I/O, TLS or transport errors.
    ///
    /// # Panics
    /// Panics only if a just-enrolled certificate is absent from the persisted state.
    pub async fn connect(config: Config) -> Result<Self> {
        validate_service_proxy(&config)?;
        validate_node_identity(&config)?;
        validate_token_audience(&config)?;
        node::validate_labels(&config.node_labels)?;
        if config.join_mode == JoinMode::Kubeconfig {
            return connect_kubeconfig(config).await;
        }
        let endpoints = Endpoints::parse(&config.servers)?;
        let endpoint = endpoints.primary();
        let ca_file = fs::File::open(&config.ca_file)?;
        if !ca_file.metadata()?.is_file() {
            return Err(invalid("CA must be a regular file"));
        }
        let mut ca = String::new();
        ca_file.take(1024 * 1024 + 1).read_to_string(&mut ca)?;
        if ca.len() > 1024 * 1024 {
            return Err(invalid("CA file exceeds limit"));
        }
        let ca_cert = reqwest::Certificate::from_pem(ca.as_bytes())?;
        let (dir, lock) = open_agent_dir(&config.data_dir)?;
        let path = dir.join("identity.json");
        let mut enrollment: Enrollment = if path.try_exists()? {
            serde_json::from_slice(&private::read(&path, 1024 * 1024)?)
                .map_err(|_| invalid("corrupt agent identity file"))?
        } else {
            let (private_key_pem, csr_pem) = h3s_certs::node_key_and_csr()?;
            let value = Enrollment {
                version: 1,
                _server: endpoint.to_string(),
                node_name: config.node_name.clone(),
                ca_pem: ca.clone(),
                private_key_pem,
                csr_pem,
                password: random_secret()
                    .map_err(|_| invalid("secure random source unavailable"))?,
                certificate_pem: None,
            };
            private::write(
                &path,
                &serde_json::to_vec(&value).expect("enrollment serialization"),
                false,
            )?;
            value
        };
        if enrollment.version != 1
            || enrollment.node_name != config.node_name
            || enrollment.ca_pem != ca
            || !valid_password(&enrollment.password)
        {
            return Err(invalid(
                "agent identity belongs to a different CA or node, or has an unsupported format",
            ));
        }
        let selector = Mutex::new(EndpointSelector::new(endpoints.urls().len()));
        if enrollment.certificate_pem.is_none() {
            let token = config
                .token
                .as_deref()
                .filter(|v| valid_token(v))
                .ok_or_else(|| invalid("initial enrollment requires a valid join token"))?;
            let anonymous = builder().tls_certs_only([ca_cert]).build()?;
            let token = token.to_owned();
            let node_name = config.node_name.clone();
            let password = enrollment.password.clone();
            let csr_pem = enrollment.csr_pem.clone();
            let joined = failover_request(&selector, true, |index| {
                let anonymous = anonymous.clone();
                let endpoint = endpoints.urls().get(index).cloned();
                let token = token.clone();
                let request = JoinRequest {
                    node_name: node_name.clone(),
                    password: password.clone(),
                    csr_pem: csr_pem.clone(),
                };
                async move {
                    let Some(endpoint) = endpoint else {
                        return Err(invalid("missing server endpoint"));
                    };
                    let Ok(url) = endpoint.join("v1-h3s/join") else {
                        return Err(invalid("invalid join path"));
                    };
                    match anonymous
                        .post(url)
                        .bearer_auth(token)
                        .json(&request)
                        .send()
                        .await
                    {
                        Ok(response) => body(response).await,
                        Err(error) => Err(Error::Transport(error)),
                    }
                }
            })
            .await?;
            let (code, value) = joined;
            if !matches!(code, 200 | 201) {
                return Err(Error::Status(code));
            }
            let response: JoinResponse = serde_json::from_value(value)
                .map_err(|_| invalid("invalid enrollment response"))?;
            let identity = Identity::from_pem(
                response.certificate_pem.clone(),
                enrollment.private_key_pem.clone(),
            )?;
            h3s_certs::node_client_config(&ca, &identity, &config.node_name)?;
            enrollment.certificate_pem = Some(response.certificate_pem);
            private::write(
                &path,
                &serde_json::to_vec(&enrollment).expect("enrollment serialization"),
                true,
            )?;
        }
        let identity = Identity::from_pem(
            enrollment.certificate_pem.expect("enrolled certificate"),
            enrollment.private_key_pem,
        )?;
        let tls = h3s_certs::node_client_config(&ca, &identity, &config.node_name)?;
        let client = builder().tls_backend_preconfigured(tls.clone()).build()?;
        let tunnel_urls = endpoints.tunnel_urls()?;
        Ok(Self {
            runtime: runtime_for(&config, &dir)?,
            ready: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            service_proxy_nft: config.service_proxy_nft,
            proxy_ready: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            _lock: lock,
            client,
            endpoints: endpoints.urls().to_vec(),
            selector,
            name: config.node_name,
            ip: config.node_ip,
            tunnel_tls: Arc::new(tls),
            tunnel_urls,
            ca_pem: ca,
            agent_dir: dir,
            kubelet_port: std::sync::atomic::AtomicU16::new(config.kubelet_port),
            join_mode: JoinMode::H3s,
            node_labels: config.node_labels,
            token_audience: config.token_audience,
            capacity_cache: capacity::Cache::default(),
            input_cache: Mutex::new(HashMap::new()),
            token_cache: Mutex::new(HashMap::new()),
        })
    }

    pub(crate) fn cached_input(
        &self,
        key: &str,
        ttl: Duration,
    ) -> Option<BTreeMap<String, Vec<u8>>> {
        let cache = self.input_cache.lock().ok()?;
        cache
            .get(key)
            .filter(|entry| fresh(entry.at, ttl))
            .map(|entry| entry.value.clone())
    }
    pub(crate) fn store_input(&self, key: String, value: BTreeMap<String, Vec<u8>>) {
        if let Ok(mut cache) = self.input_cache.lock() {
            cache.insert(
                key,
                CachedInput {
                    value,
                    at: Instant::now(),
                },
            );
        }
    }
    pub(crate) fn cached_token(&self, key: &str, ttl: Duration) -> Option<String> {
        let cache = self.token_cache.lock().ok()?;
        cache
            .get(key)
            .filter(|entry| fresh(entry.at, ttl))
            .map(|entry| entry.value.clone())
    }
    pub(crate) fn store_token(&self, key: String, value: String) {
        if let Ok(mut cache) = self.token_cache.lock() {
            cache.insert(
                key,
                CachedToken {
                    value,
                    at: Instant::now(),
                },
            );
        }
    }
    /// Request a bound ServiceAccount token for a Pod assigned to this node.
    ///
    /// # Errors
    /// Returns validation, transport, status or response decoding errors.
    pub async fn request_bound_token(
        &self,
        namespace: &str,
        account: &str,
        pod_name: &str,
        uid: &str,
    ) -> Result<String> {
        inputs::token(self, namespace, account, pod_name, uid).await
    }
    /// Send a request through the sticky endpoint failover selector.
    ///
    /// # Errors
    /// Returns invalid path, transport or response decoding errors.
    async fn request_with(
        &self,
        method: Method,
        path: &str,
        value: Option<Value>,
        retry: bool,
    ) -> Result<(u16, Value)> {
        failover_request(&self.selector, retry, |index| {
            let client = self.client.clone();
            let endpoint = self.endpoints.get(index).cloned();
            let method = method.clone();
            let path = path.to_owned();
            let value = value.clone();
            async move {
                let Some(endpoint) = endpoint else {
                    return Err(invalid("missing server endpoint"));
                };
                send_request(client, endpoint, method, path, value).await
            }
        })
        .await
    }
    async fn request(
        &self,
        method: Method,
        path: &str,
        value: Option<Value>,
    ) -> Result<(u16, Value)> {
        let retry = retryable_method(&method);
        self.request_with(method, path, value, retry).await
    }
    /// Register and report observed CRI health; heartbeats are independent of Pod pulls.
    pub async fn reconcile(&self) -> Result<()> {
        let runtime_ready = match &self.runtime {
            Some(runtime) => runtime.healthy().await,
            None => false,
        };
        let proxy_ready = self.service_proxy_nft.is_none()
            || self.proxy_ready.load(std::sync::atomic::Ordering::Relaxed);
        let ready = runtime_ready && proxy_ready;
        self.ready
            .store(ready, std::sync::atomic::Ordering::Relaxed);
        let ready_text = if ready { "True" } else { "False" };
        let reason = if ready {
            "KubeletReady"
        } else if runtime_ready && !proxy_ready {
            "ServiceProxyNotReady"
        } else {
            "RuntimeNotReady"
        };
        let path = format!("api/v1/nodes/{}", self.name);
        let (code, mut node) = self.request(Method::GET, &path, None).await?;
        if code == 404 {
            let created = self
                .request(
                    Method::POST,
                    "api/v1/nodes",
                    Some(node::creation_body(&self.name, &self.node_labels)),
                )
                .await?;
            if created.0 != 201 {
                return Err(Error::Status(created.0));
            }
            node = created.1;
        } else if code != 200 {
            return Err(Error::Status(code));
        }
        let time = now();
        let transition = node["status"]["conditions"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|v| v["type"] == "Ready" && v["status"] == ready_text && v["reason"] == reason)
            .and_then(|v| v["lastTransitionTime"].as_str())
            .unwrap_or(&time)
            .to_owned();
        // Flannel owns NetworkUnavailable. Preserve conditions reported by
        // other components while replacing only this agent's Ready condition.
        let other_conditions: Vec<_> = node["status"]["conditions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|condition| condition["type"] != "Ready")
            .cloned()
            .collect();
        node["status"] = json!({"addresses":[{"type":"InternalIP","address":self.ip.to_string()},{"type":"Hostname","address":self.name}],
            "conditions":[{"type":"Ready","status":ready_text,"reason":reason,"message":if ready{"native CRI runtime and configured networking are ready"}else if runtime_ready && !proxy_ready{"native Service proxy has not installed valid rules"}else{"CRI runtime is absent or not ready"},
                "lastHeartbeatTime":time,"lastTransitionTime":transition}],
            "nodeInfo": node::node_info()});
        node["status"]["conditions"]
            .as_array_mut()
            .expect("condition array")
            .extend(other_conditions);
        if let Some((capacity, allocatable)) = self.capacity_cache.observe().await {
            node["status"]["capacity"] = capacity;
            node["status"]["allocatable"] = allocatable;
        }
        let port = self.kubelet_port.load(std::sync::atomic::Ordering::Relaxed);
        if port != 0 {
            node["status"]["daemonEndpoints"] = json!({"kubeletEndpoint":{"Port":port}});
        }
        let (code, updated) = self
            .request(Method::PUT, &format!("{path}/status"), Some(node))
            .await?;
        if code != 200 {
            return Err(Error::Status(code));
        }
        let lease_path = format!(
            "apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/{}",
            self.name
        );
        let (code, mut lease) = self.request(Method::GET, &lease_path, None).await?;
        let create = code == 404;
        if !create && code != 200 {
            return Err(Error::Status(code));
        }
        if create {
            lease = json!({"apiVersion":"coordination.k8s.io/v1","kind":"Lease","metadata":{"name":self.name,"namespace":"kube-node-lease",
            }});
        }
        // The Node may have been deleted and recreated while its old Lease survived.
        lease["metadata"]["ownerReferences"] = json!([{
            "apiVersion":"v1","kind":"Node","name":self.name,"uid":updated["metadata"]["uid"]
        }]);
        lease["spec"] =
            json!({"holderIdentity":self.name,"leaseDurationSeconds":40,"renewTime":now()});
        let target = if create {
            "apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases"
        } else {
            &lease_path
        };
        let (code, _) = self
            .request(
                if create { Method::POST } else { Method::PUT },
                target,
                Some(lease),
            )
            .await?;
        if code != if create { 201 } else { 200 } {
            return Err(Error::Status(code));
        }
        Ok(())
    }
    /// Register and run the selected join mode's steady loops.
    ///
    /// # Errors
    /// Returns registration, serving-certificate, listener or proxy failures.
    pub async fn run(&self) -> Result<()> {
        // Node CIDR allocation and network status updates can win a revision
        // race during initial registration. Retry the entire read/modify/write
        // operation with fresh state, just as the steady heartbeat loop does.
        // Bound startup and preserve immediate failure for invalid credentials
        // or configuration, rather than taking down an embedded control plane
        // for an ordinary optimistic-concurrency conflict.
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                match self.reconcile().await {
                    Ok(()) => return Ok(()),
                    Err(error @ (Error::Status(409 | 429 | 500..=599) | Error::Transport(_))) => {
                        eprintln!("h3s initial node registration: {error}; retrying");
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                    Err(error) => return Err(error),
                }
            }
        })
        .await
        .map_err(|_| Error::Configuration("initial node registration timed out"))??;
        if self.join_mode == JoinMode::Kubeconfig {
            return self.run_kubeconfig().await;
        }
        let tls = service::configuration(self).await?;
        let listener = tokio::net::TcpListener::bind((
            std::net::Ipv4Addr::LOCALHOST,
            self.kubelet_port.load(std::sync::atomic::Ordering::Relaxed),
        ))
        .await?;
        let target = listener.local_addr()?;
        self.kubelet_port
            .store(target.port(), std::sync::atomic::Ordering::Relaxed);
        eprintln!(
            "h3s kubelet listening on https://{target}; readiness follows configured CRI health"
        );
        let serving = service::serve(
            listener,
            tls,
            self.name.clone(),
            self.ready.clone(),
            self.runtime.clone(),
        );
        let heartbeats = self.heartbeat_loop();
        let workloads = self.workload_loop();
        let proxy = self.proxy_loop();
        let tunnel = async {
            h3s_supervisor::run_workers(&self.tunnel_urls, Arc::clone(&self.tunnel_tls), target)
                .await;
        };
        // Network stalls on heartbeats must not stop polling the tunnel, and
        // a tunnel outage must not stop direct authenticated Node/Lease updates.
        tokio::select! {
            _=tokio::signal::ctrl_c()=>Ok(()),
            result=serving=>result,
            _=heartbeats=>Ok(()),
            _=tunnel=>Ok(()),
            _=workloads=>Ok(()),
            result=proxy=>result,
        }
    }
    /// Stock Kubernetes / GKE mode: no serving cert, loopback kubelet or tunnel.
    ///
    /// # Errors
    /// Returns only a proxy failure; heartbeats and workloads retry in place.
    async fn run_kubeconfig(&self) -> Result<()> {
        let heartbeats = self.heartbeat_loop();
        let workloads = self.workload_loop();
        let proxy = self.proxy_loop();
        tokio::select! {
            _=tokio::signal::ctrl_c()=>Ok(()),
            _=heartbeats=>Ok(()),
            _=workloads=>Ok(()),
            result=proxy=>result,
        }
    }
    async fn heartbeat_loop(&self) {
        let mut interval = tokio::time::interval(Duration::from_secs(10));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if let Err(error) = self.reconcile().await {
                eprintln!("h3s agent {}: {error}; retrying", self.name);
            }
        }
    }
    async fn workload_loop(&self) {
        let Some(runtime) = &self.runtime else {
            return std::future::pending::<()>().await;
        };
        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let mut queue = watch::WorkQueue::default();
        let mut tick = tokio::time::interval(Duration::from_secs(30));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tick.tick().await;
        let mut task: Option<tokio::task::JoinHandle<()>> = None;
        loop {
            let Some(revision) = self.full_sweep(runtime).await else {
                continue;
            };
            self.ensure_watch(&revision, &tx, &mut task);
            self.watch_session(runtime, &mut rx, &mut queue, &mut task, &mut tick)
                .await;
        }
    }
    async fn full_sweep(&self, runtime: &runtime::Runtime) -> Option<String> {
        match runtime.sweep(self).await {
            Ok(()) => Some(runtime.pod_revision()),
            Err(error) => {
                eprintln!("h3s Pod reconciliation: {error}; retrying");
                tokio::time::sleep(Duration::from_millis(200)).await;
                None
            }
        }
    }
    fn active_endpoint(&self) -> Option<Url> {
        let index = self
            .selector
            .lock()
            .map(|selector| selector.active())
            .unwrap_or(0);
        self.endpoints
            .get(index)
            .or_else(|| self.endpoints.first())
            .cloned()
    }
    fn ensure_watch(
        &self,
        revision: &str,
        tx: &tokio::sync::mpsc::Sender<watch::Message>,
        task: &mut Option<tokio::task::JoinHandle<()>>,
    ) {
        if task.is_some() {
            return;
        }
        if let Some(endpoint) = self.active_endpoint() {
            let client = self.client.clone();
            let node = self.name.clone();
            let sender = tx.clone();
            let revision = revision.to_owned();
            *task = Some(tokio::spawn(async move {
                watch::watch_pods(&client, &endpoint, &node, &revision, &sender).await;
            }));
        }
    }
    async fn watch_session(
        &self,
        runtime: &runtime::Runtime,
        rx: &mut tokio::sync::mpsc::Receiver<watch::Message>,
        queue: &mut watch::WorkQueue,
        task: &mut Option<tokio::task::JoinHandle<()>>,
        tick: &mut tokio::time::Interval,
    ) {
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    abort_watch(task);
                    return;
                }
                message = rx.recv() => {
                    let Some(first) = message else {
                        abort_watch(task);
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        return;
                    };
                    let relist = handle_watch_message(first, queue) || drain_watch(rx, queue);
                    if relist {
                        queue.clear();
                        abort_watch(task);
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        return;
                    }
                    apply_watch_queue(runtime, self, queue).await;
                }
            }
        }
    }
    /// Run the optional native Service proxy until it fails or the agent stops.
    ///
    /// # Errors
    /// Returns proxy endpoint validation or nft rule-programming failures.
    async fn proxy_loop(&self) -> Result<()> {
        let Some(nft_binary) = &self.service_proxy_nft else {
            return std::future::pending::<Result<()>>().await;
        };
        use sha2::{Digest, Sha256};
        let owner = format!(
            "{:x}",
            Sha256::digest(format!("{}\n{}", self.ca_pem, self.name).as_bytes())
        );
        let endpoints = h3s_proxy::Endpoints::new(self.endpoints.clone())?;
        h3s_proxy::run(
            h3s_proxy::Config {
                nft_binary: nft_binary.clone(),
                state_dir: self.agent_dir.join("service-proxy"),
                node_name: self.name.clone(),
                owner,
            },
            self.client.clone(),
            &endpoints,
            self.proxy_ready.clone(),
        )
        .await?;
        Ok(())
    }
}
fn handle_watch_message(message: watch::Message, queue: &mut watch::WorkQueue) -> bool {
    match message {
        watch::Message::Changed { uid, pod } => queue.enqueue(&uid, Some(pod)),
        watch::Message::Deleted { uid } => queue.enqueue(&uid, None),
        watch::Message::Bookmark(_) => {}
        watch::Message::Relist => return true,
    }
    false
}
fn abort_watch(task: &mut Option<tokio::task::JoinHandle<()>>) {
    if let Some(handle) = task.take() {
        handle.abort();
    }
}
fn drain_watch(
    rx: &mut tokio::sync::mpsc::Receiver<watch::Message>,
    queue: &mut watch::WorkQueue,
) -> bool {
    let mut relist = false;
    while let Ok(extra) = rx.try_recv() {
        relist |= handle_watch_message(extra, queue);
    }
    relist
}
async fn apply_watch_queue(
    runtime: &runtime::Runtime,
    agent: &Agent,
    queue: &mut watch::WorkQueue,
) {
    for (uid, pod) in queue.drain() {
        if let Err(error) = runtime.reconcile_watched(agent, &uid, pod.as_ref()).await {
            eprintln!("h3s Pod {uid}: {error}; retrying");
        }
    }
}
fn now() -> String {
    let now = time::OffsetDateTime::now_utc();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:06}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        now.microsecond()
    )
}

#[cfg(test)]
pub(crate) fn test_agent(
    dir: &std::path::Path,
    endpoint: Option<&str>,
    client: Client,
) -> Option<Agent> {
    let lock = fs::File::create(dir.join("agent.lock")).ok()?;
    let endpoints: Vec<Url> = endpoint
        .map(Url::parse)
        .transpose()
        .ok()?
        .into_iter()
        .collect();
    let selector = Mutex::new(EndpointSelector::new(endpoints.len()));
    let tls = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    Some(Agent {
        _lock: lock,
        client,
        endpoints,
        selector,
        name: "worker".into(),
        ip: "192.0.2.2".parse().ok()?,
        tunnel_tls: Arc::new(tls),
        tunnel_urls: Vec::new(),
        ca_pem: String::new(),
        agent_dir: dir.to_owned(),
        kubelet_port: std::sync::atomic::AtomicU16::new(0),
        runtime: None,
        ready: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        service_proxy_nft: None,
        proxy_ready: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        join_mode: JoinMode::H3s,
        node_labels: BTreeMap::new(),
        token_audience: None,
        capacity_cache: capacity::Cache::default(),
        input_cache: Mutex::new(HashMap::new()),
        token_cache: Mutex::new(HashMap::new()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client() -> Option<Client> {
        Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .ok()
    }

    /// # Panics
    /// Panics when run or requests succeed without configured endpoints.
    #[tokio::test]
    async fn run_and_requests_fail_without_configured_endpoints() {
        let dir = tempfile::tempdir();
        assert!(dir.is_ok(), "tempdir: {:?}", dir.as_ref().err());
        let Ok(dir) = dir else {
            return;
        };
        let Some(client) = client() else {
            return;
        };
        let Some(agent) = test_agent(dir.path(), None, client) else {
            return;
        };
        let request = agent
            .request(Method::GET, "api/v1/nodes/worker", None)
            .await;
        assert!(request.is_err(), "request without endpoints fails");
        let run = agent.run().await;
        assert!(run.is_err(), "run without endpoints fails");
    }

    /// # Panics
    /// Panics when send_request reports success on a transport failure.
    #[tokio::test]
    async fn send_request_reports_transport_failure() {
        let Some(client) = client() else {
            return;
        };
        let endpoint = Url::parse("https://127.0.0.1:1/");
        assert!(endpoint.is_ok(), "endpoint fixture");
        let Ok(endpoint) = endpoint else {
            return;
        };
        let result = send_request(
            client,
            endpoint,
            Method::GET,
            "api/v1/nodes/worker".into(),
            None,
        )
        .await;
        assert!(result.is_err(), "transport failure returned");
    }
    use crate::fake_api::{pending_timeout, FakeApi};
    use base64::{engine::general_purpose::STANDARD, Engine};

    /// Build a valid baseline agent config for unit tests.
    ///
    /// # Panics
    /// Panics when the fixed test node IP fails to parse.
    fn base_config(dir: &std::path::Path) -> Config {
        Config {
            servers: vec!["https://a.example:6443".into()],
            ca_file: dir.join("ca.pem"),
            node_name: "worker".into(),
            node_ip: "192.0.2.2".parse().expect("node ip"),
            data_dir: dir.join("state"),
            token: None,
            kubelet_port: 0,
            runtime_endpoint: None,
            default_runtime_handler: "youki".into(),
            service_proxy_nft: None,
            cluster_dns: None,
            join_mode: JoinMode::H3s,
            kubeconfig: None,
            node_labels: BTreeMap::new(),
            token_audience: None,
        }
    }

    /// Write a private kubeconfig for the fake API's worker identity.
    ///
    /// # Panics
    /// Panics when key/certificate generation or the private write fails.
    fn write_kubeconfig(server: &FakeApi, dir: &std::path::Path) -> std::path::PathBuf {
        let (key_pem, csr_pem) = h3s_certs::node_key_and_csr().expect("node key");
        let cert_pem = server.pki.sign_node_csr("worker", &csr_pem).expect("cert");
        let yaml = format!(
            "apiVersion: v1\nkind: Config\ncurrent-context: ctx\ncontexts:\n- name: ctx\n  context:\n    cluster: stock\n    user: node\nclusters:\n- name: stock\n  cluster:\n    server: {}\n    certificate-authority-data: {}\nusers:\n- name: node\n  user:\n    client-certificate-data: {}\n    client-key-data: {}\n",
            server.endpoint,
            STANDARD.encode(server.pki.ca_pem().as_bytes()),
            STANDARD.encode(cert_pem.as_bytes()),
            STANDARD.encode(key_pem.as_bytes()),
        );
        let path = dir.join("kubeconfig");
        std::fs::write(&path, yaml).expect("write kubeconfig");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("kubeconfig mode");
        }
        path
    }

    /// Build a kubeconfig join config with one allowed node label.
    ///
    /// # Panics
    /// Panics when the fixed label fixture fails validation.
    fn kubeconfig_agent_config(
        dir: &std::path::Path,
        kubeconfig: &std::path::Path,
        audience: Option<&str>,
    ) -> Config {
        let mut config = base_config(dir);
        config.join_mode = JoinMode::Kubeconfig;
        config.kubeconfig = Some(kubeconfig.to_path_buf());
        config.node_labels =
            node::parse_node_labels(&["example.com/team=blue".into()]).expect("labels");
        config.token_audience = audience.map(str::to_owned);
        config
    }

    /// # Panics
    /// Panics when service-proxy or node identity validation accepts bad values.
    #[test]
    fn service_proxy_and_node_identity_validation_reject_bad_values() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = base_config(dir.path());
        assert!(validate_service_proxy(&config).is_ok());
        config.service_proxy_nft = Some(PathBuf::from("Cargo.toml"));
        assert!(validate_service_proxy(&config).is_err(), "relative nft");
        config.service_proxy_nft = Some(dir.path().to_path_buf());
        assert!(validate_service_proxy(&config).is_err(), "directory nft");
        let nft = dir.path().join("nft");
        std::fs::write(&nft, b"").expect("nft file");
        config.service_proxy_nft = Some(nft);
        assert!(validate_service_proxy(&config).is_ok(), "absolute file");
        let mut config = base_config(dir.path());
        assert!(validate_node_identity(&config).is_ok());
        config.node_name = "BAD NAME".into();
        assert!(validate_node_identity(&config).is_err(), "bad node name");
        for ip in ["0.0.0.0", "224.0.0.1", "127.0.0.1"] {
            let mut config = base_config(dir.path());
            config.node_ip = ip.parse().expect("ip");
            assert!(validate_node_identity(&config).is_err(), "bad node IP {ip}");
        }
    }

    /// # Panics
    /// Panics when token audience bounds accept invalid or reject valid values.
    #[test]
    fn token_audience_validation_enforces_bounds() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = base_config(dir.path());
        assert!(validate_token_audience(&config).is_ok(), "absent audience");
        config.token_audience = Some("a".repeat(256));
        assert!(validate_token_audience(&config).is_ok(), "256 bytes");
        for audience in ["".to_owned(), "a".repeat(257), "bad\u{1}".to_owned()] {
            config.token_audience = Some(audience.clone());
            assert!(
                validate_token_audience(&config).is_err(),
                "bad audience {audience:?}"
            );
        }
    }

    /// # Panics
    /// Panics when runtime creation or proxy loop edge behavior differs.
    #[tokio::test]
    async fn runtime_and_proxy_loop_edges_behave() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = base_config(dir.path());
        assert!(runtime_for(&config, dir.path())
            .expect("runtime none")
            .is_none());
        config.runtime_endpoint = Some("unix:///tmp/h3s-runtime-test.sock".into());
        assert!(runtime_for(&config, dir.path())
            .expect("runtime some")
            .is_some());
        let client = client().expect("client");
        let agent = test_agent(dir.path(), None, client.clone()).expect("agent");
        assert!(
            pending_timeout(agent.proxy_loop()).await,
            "proxy None pending"
        );
        let mut proxy_agent = test_agent(dir.path(), None, client).expect("agent");
        proxy_agent.service_proxy_nft = Some(PathBuf::from("/bin/true"));
        assert!(
            proxy_agent.proxy_loop().await.is_err(),
            "empty endpoints fail"
        );
    }

    /// # Panics
    /// Panics when workload or heartbeat retry loops return early.
    #[tokio::test]
    async fn workload_and_heartbeat_loops_retry() {
        let dir = tempfile::tempdir().expect("tempdir");
        let client = client().expect("client");
        let agent = test_agent(dir.path(), None, client.clone()).expect("agent");
        assert!(
            pending_timeout(agent.workload_loop()).await,
            "workload None pending"
        );
        let mut runtime_agent = test_agent(dir.path(), None, client.clone()).expect("agent");
        let runtime = runtime::Runtime::new(
            "unix:///tmp/h3s-missing-runtime.sock".into(),
            dir.path().join("pods"),
            None,
            "youki".into(),
        )
        .expect("runtime");
        runtime_agent.runtime = Some(Arc::new(runtime));
        assert!(
            pending_timeout(runtime_agent.workload_loop()).await,
            "workload retries"
        );
        let heartbeat_agent = test_agent(dir.path(), None, client).expect("agent");
        assert!(
            pending_timeout(heartbeat_agent.heartbeat_loop()).await,
            "heartbeat retries"
        );
    }

    /// # Panics
    /// Panics when kubeconfig connect or reconcile ignores the join mode.
    #[tokio::test]
    async fn kubeconfig_connect_requires_a_path_and_reconcile_needs_endpoints() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = base_config(dir.path());
        config.join_mode = JoinMode::Kubeconfig;
        let error = Agent::connect(config)
            .await
            .err()
            .expect("missing kubeconfig")
            .to_string();
        assert!(error.contains("kubeconfig"), "{error}");
        let client = client().expect("client");
        let agent = test_agent(dir.path(), None, client).expect("agent");
        assert!(
            agent.reconcile().await.is_err(),
            "reconcile without endpoints fails"
        );
    }

    /// # Panics
    /// Panics when kubeconfig mode registers Node/Lease or mints a token wrongly.
    #[tokio::test]
    async fn kubeconfig_agent_registers_node_lease_and_token() {
        let dir = tempfile::tempdir().expect("tempdir");
        let server = FakeApi::start(dir.path()).await;
        let kubeconfig = write_kubeconfig(&server, dir.path());
        let agent = Agent::connect(kubeconfig_agent_config(dir.path(), &kubeconfig, None))
            .await
            .expect("connect");
        agent.reconcile().await.expect("register");
        agent.reconcile().await.expect("renew lease");
        let token = agent
            .request_bound_token("default", "default", "pod-a", "uid-1")
            .await
            .expect("token");
        assert_eq!(token, "fake-token-0123456789abcdef");
        let created = server
            .last_body("POST", "/api/v1/nodes")
            .expect("node create body");
        assert_eq!(
            created
                .pointer("/metadata/labels/example.com~1team")
                .and_then(Value::as_str),
            Some("blue")
        );
        let status = server
            .last_body("PUT", "/api/v1/nodes/worker/status")
            .expect("status body");
        assert!(status.pointer("/status/nodeInfo/operatingSystem").is_some());
        assert_eq!(
            server.count(
                "PUT",
                "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/worker"
            ),
            1
        );
        let request = server
            .last_body(
                "POST",
                "/api/v1/namespaces/default/serviceaccounts/default/token",
            )
            .expect("token request");
        assert!(request.pointer("/spec/audiences").is_none());
    }

    /// # Panics
    /// Panics when an error TokenRequest status is accepted as success.
    #[tokio::test]
    async fn kubeconfig_agent_rejects_error_token_status() {
        let dir = tempfile::tempdir().expect("tempdir");
        let server = FakeApi::start(dir.path()).await;
        server.state.lock().expect("state").token_error = true;
        let kubeconfig = write_kubeconfig(&server, dir.path());
        let agent = Agent::connect(kubeconfig_agent_config(dir.path(), &kubeconfig, None))
            .await
            .expect("connect");
        assert!(
            agent
                .request_bound_token("default", "default", "pod-a", "uid-1")
                .await
                .is_err(),
            "error status rejected"
        );
    }

    /// # Panics
    /// Panics when kubeconfig run dials h3s routes or stops heartbeating.
    #[tokio::test]
    async fn kubeconfig_run_heartbeats_without_dialing_h3s_routes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let server = FakeApi::start(dir.path()).await;
        let kubeconfig = write_kubeconfig(&server, dir.path());
        let agent = Agent::connect(kubeconfig_agent_config(dir.path(), &kubeconfig, None))
            .await
            .expect("connect");
        let task = tokio::spawn(async move {
            drop(agent.run().await);
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if server.state.lock().expect("state").node_gets >= 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("heartbeat reconcile ran");
        assert!(!task.is_finished(), "kubeconfig run stays alive");
        task.abort();
        let state = server.state.lock().expect("state");
        assert_eq!(state.h3s_hits, 0, "no h3s route dialed");
    }
    /// # Panics
    /// Panics when timestamps are not RFC3339 UTC with microsecond precision.
    #[test]
    fn now_formats_rfc3339_microseconds_for_kubernetes_lease_microtime() {
        let stamp = now();
        assert_eq!(stamp.len(), 27, "UTC microsecond timestamp: {stamp}");
        assert!(stamp.ends_with('Z'), "UTC suffix: {stamp}");
        assert_eq!(
            stamp.as_bytes().get(19),
            Some(&b'.'),
            "fractional point: {stamp}"
        );
        let mut samples = std::collections::BTreeSet::new();
        for _ in 0..5 {
            samples.insert(now());
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(
            samples.len() > 1,
            "clock advances across samples: {samples:?}"
        );
    }
    #[tokio::test]
    /// # Panics
    async fn watch_helpers_enqueue_drain_and_relist() {
        let mut queue = watch::WorkQueue::default();
        let pod = json!({"metadata":{"uid":"pod-1"}});
        assert!(!handle_watch_message(
            watch::Message::Changed {
                uid: "pod-1".into(),
                pod
            },
            &mut queue
        ));
        assert!(!handle_watch_message(
            watch::Message::Deleted {
                uid: "pod-2".into()
            },
            &mut queue
        ));
        assert!(!handle_watch_message(
            watch::Message::Bookmark("7".into()),
            &mut queue
        ));
        assert!(handle_watch_message(watch::Message::Relist, &mut queue));
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        tx.send(watch::Message::Deleted {
            uid: "pod-3".into(),
        })
        .await
        .expect("send delete");
        assert!(!drain_watch(&mut rx, &mut queue));
        tx.send(watch::Message::Relist).await.expect("send relist");
        assert!(drain_watch(&mut rx, &mut queue));
        assert_eq!(queue.drain().len(), 3);
    }

    #[tokio::test]
    /// # Panics
    async fn ensure_watch_requires_endpoint_and_aborts_started_task() {
        let dir = tempfile::tempdir().expect("tempdir");
        let client = client().expect("client");
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let mut task = None;
        let agent = test_agent(dir.path(), None, client.clone()).expect("agent");
        agent.ensure_watch("7", &tx, &mut task);
        assert!(task.is_none(), "missing endpoint skips watch task");
        let agent = test_agent(dir.path(), Some("https://127.0.0.1:1/"), client).expect("agent");
        agent.ensure_watch("7", &tx, &mut task);
        assert!(task.is_some(), "endpoint spawns watch task");
        agent.ensure_watch("7", &tx, &mut task);
        abort_watch(&mut task);
        assert!(task.is_none());
    }

    #[tokio::test]
    /// # Panics
    async fn apply_watch_queue_reports_runtime_errors() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("pods");
        let runtime = runtime::Runtime::new(
            "unix:///tmp/h3s-missing-g3-queue.sock".into(),
            root,
            None,
            "youki".into(),
        )
        .expect("runtime");
        let client = client().expect("client");
        let agent = test_agent(dir.path(), None, client).expect("agent");
        let mut queue = watch::WorkQueue::default();
        queue.enqueue("pod-1", None);
        apply_watch_queue(&runtime, &agent, &mut queue).await;
        assert!(queue.drain().is_empty());
    }

    #[test]
    /// # Panics
    fn fresh_ttl_enforces_boundary_and_expiry() {
        let ttl = Duration::from_secs(60);
        assert!(fresh(Instant::now(), ttl));
        assert!(fresh(Instant::now() - Duration::from_secs(59), ttl));
        assert!(!fresh(Instant::now() - Duration::from_secs(60), ttl));
        assert!(!fresh(Instant::now() - Duration::from_secs(61), ttl));
    }

    #[test]
    /// # Panics
    fn input_and_token_caches_round_trip_and_expire() {
        let dir = tempfile::tempdir().expect("tempdir");
        let client = client().expect("client");
        let agent = test_agent(dir.path(), None, client).expect("agent");
        let value = BTreeMap::from([("key".into(), b"value".to_vec())]);
        assert!(agent
            .cached_input("input", Duration::from_secs(300))
            .is_none());
        agent.store_input("input".into(), value.clone());
        assert_eq!(
            agent.cached_input("input", Duration::from_secs(300)),
            Some(value)
        );
        assert!(agent
            .cached_token("token", Duration::from_secs(300))
            .is_none());
        agent.store_token("token".into(), "issued".into());
        assert_eq!(
            agent
                .cached_token("token", Duration::from_secs(300))
                .as_deref(),
            Some("issued")
        );
    }

    #[tokio::test]
    /// # Panics
    async fn watch_session_processes_queue_and_honors_relist() {
        let dir = tempfile::tempdir().expect("tempdir");
        let runtime = runtime::Runtime::new(
            "unix:///tmp/h3s-missing-g3-watch.sock".into(),
            dir.path().join("pods"),
            None,
            "youki".into(),
        )
        .expect("runtime");
        let client = client().expect("client");
        let agent = test_agent(dir.path(), None, client).expect("agent");
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let mut queue = watch::WorkQueue::default();
        let mut task = None;
        let mut tick = tokio::time::interval(Duration::from_secs(30));
        tick.tick().await;
        tx.send(watch::Message::Deleted {
            uid: "pod-1".into(),
        })
        .await
        .expect("send delete");
        let pending = tokio::time::timeout(
            Duration::from_millis(50),
            agent.watch_session(&runtime, &mut rx, &mut queue, &mut task, &mut tick),
        )
        .await;
        assert!(pending.is_err(), "watch session stays live after an event");
        tx.send(watch::Message::Relist).await.expect("send relist");
        let started = Instant::now();
        let done = tokio::time::timeout(
            Duration::from_secs(1),
            agent.watch_session(&runtime, &mut rx, &mut queue, &mut task, &mut tick),
        )
        .await;
        assert!(done.is_ok(), "relist ends the watch session");
        assert!(
            started.elapsed() >= Duration::from_millis(90),
            "relist backs off before returning"
        );
    }

    /// # Panics
    /// Panics if active_endpoint ignores sticky failover or out-of-range fallback.
    #[test]
    fn active_endpoint_follows_selector_and_falls_back() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut agent = test_agent(dir.path(), None, client().expect("client")).expect("agent");
        assert!(agent.active_endpoint().is_none(), "empty endpoints -> None");
        let url0 = Url::parse("https://127.0.0.1:1/").expect("url0");
        let url1 = Url::parse("https://127.0.0.1:2/").expect("url1");
        agent.endpoints = vec![url0.clone(), url1.clone()];
        agent.selector = Mutex::new(EndpointSelector::new(2));
        assert_eq!(agent.active_endpoint(), Some(url0.clone()), "primary");
        agent.selector.lock().expect("selector").failure(0);
        assert_eq!(agent.active_endpoint(), Some(url1), "sticky backup");
        agent.selector = Mutex::new(EndpointSelector::new(4));
        agent.selector.lock().expect("selector").success(3);
        assert_eq!(agent.active_endpoint(), Some(url0), "fallback to first");
    }

    /// # Panics
    /// Panics if ensure_watch dials the dead primary instead of the sticky backup.
    #[tokio::test]
    async fn ensure_watch_dials_sticky_failover_backup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let http_client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("http client");
        let mut agent = test_agent(dir.path(), None, http_client).expect("agent");
        let primary = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind primary");
        let backup = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind backup");
        let p_url =
            Url::parse(&format!("http://{}/", primary.local_addr().expect("p"))).expect("u0");
        let b_url =
            Url::parse(&format!("http://{}/", backup.local_addr().expect("b"))).expect("u1");
        agent.endpoints = vec![p_url, b_url];
        agent.selector = Mutex::new(EndpointSelector::new(2));
        agent.selector.lock().expect("selector").failure(0);
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let mut task = None;
        agent.ensure_watch("7", &tx, &mut task);
        let accepted = tokio::time::timeout(Duration::from_secs(2), backup.accept())
            .await
            .expect("backup accept timeout")
            .expect("backup accept");
        drop(accepted);
        let hit = tokio::time::timeout(Duration::from_millis(50), primary.accept()).await;
        assert!(hit.is_err(), "dead primary must not be dialed");
        abort_watch(&mut task);
    }
}
