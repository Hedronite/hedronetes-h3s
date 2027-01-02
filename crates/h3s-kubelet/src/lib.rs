#![expect(
    clippy::expect_used,
    reason = "kubelet state is validated by the pod/volume lifecycle before this module unwraps it"
)]
//! Native enrollment, Node/Lease lifecycle and assigned-Pod CRI reconciliation.
mod capacity;
mod dns;
mod downward;
mod emptydir;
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
/// Hard cap on cached ConfigMap/Secret/claim inputs across assigned Pods.
pub(crate) const MAX_INPUT_CACHE_ENTRIES: usize = 512;
/// Hard cap on cached bound ServiceAccount tokens across assigned Pods.
pub(crate) const MAX_TOKEN_CACHE_ENTRIES: usize = 512;
/// TTL for cached referenced data, projected files, and bound claim paths.
pub(crate) const INPUT_CACHE_TTL: Duration = Duration::from_secs(300);
/// TTL for cached bound ServiceAccount tokens.
pub(crate) const TOKEN_CACHE_TTL: Duration = Duration::from_secs(2400);
pub(crate) struct CachedInput {
    pub(crate) value: BTreeMap<String, Vec<u8>>,
    pub(crate) at: Instant,
    pub(crate) pod_uid: String,
}
pub(crate) struct CachedToken {
    pub(crate) value: String,
    pub(crate) at: Instant,
    pub(crate) pod_uid: String,
}
trait CachedEntry {
    fn cached_at(&self) -> Instant;
}
impl CachedEntry for CachedInput {
    fn cached_at(&self) -> Instant {
        self.at
    }
}
impl CachedEntry for CachedToken {
    fn cached_at(&self) -> Instant {
        self.at
    }
}
fn prune_expired_entries<T: CachedEntry>(cache: &mut HashMap<String, T>, ttl: Duration) {
    cache.retain(|_, entry| fresh(entry.cached_at(), ttl));
}
fn oldest_cache_key<T: CachedEntry>(cache: &HashMap<String, T>) -> String {
    cache
        .iter()
        .min_by_key(|(_, entry)| entry.cached_at())
        .map(|(key, _)| key.clone())
        .unwrap_or_default()
}
fn enforce_cache_capacity<T: CachedEntry>(cache: &mut HashMap<String, T>, max: usize) {
    while cache.len() > max {
        let key = oldest_cache_key(cache);
        cache.remove(&key);
    }
}
pub struct Agent {
    _lock: fs::File,
    client: Client,
    endpoints: Vec<Url>,
    selector: Mutex<EndpointSelector>,
    name: String,
    ip: IpAddr,
    tunnel_tls: Arc<rustls::ClientConfig>,
    client_cert_resolver: Option<h3s_certs::ReloadableClientCert>,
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
/// # Errors
fn validate_connect_config(config: &Config) -> Result<()> {
    validate_service_proxy(config)?;
    validate_node_identity(config)?;
    validate_token_audience(config)?;
    node::validate_labels(&config.node_labels)?;
    Ok(())
}
/// # Errors
fn open_regular_ca_file(ca_file_path: &Path) -> Result<fs::File> {
    let ca_file = fs::File::open(ca_file_path)?;
    if !ca_file.metadata()?.is_file() {
        return Err(invalid("CA must be a regular file"));
    }
    Ok(ca_file)
}
const MAX_CA_BYTES: usize = 1_048_576; // 1 MiB
const MAX_CA_BYTES_U64: u64 = 1_048_576;
const MAX_CA_READ: u64 = 1_048_577;
/// # Errors
fn read_ca_pem(ca_file_path: &Path) -> Result<String> {
    let ca_file = open_regular_ca_file(ca_file_path)?;
    let mut ca = String::new();
    ca_file.take(MAX_CA_READ).read_to_string(&mut ca)?;
    if ca.len() > MAX_CA_BYTES {
        return Err(invalid("CA file exceeds limit"));
    }
    Ok(ca)
}
/// # Panics
/// Panics only if enrollment serialization fails.
/// # Errors
fn create_enrollment(endpoint: &Url, node_name: &str, ca: &str, path: &Path) -> Result<Enrollment> {
    let (private_key_pem, csr_pem) = h3s_certs::node_key_and_csr()?;
    let password = random_secret().map_err(|error| Error::Io(std::io::Error::other(error)))?;
    let value = Enrollment {
        version: 1,
        _server: endpoint.to_string(),
        node_name: node_name.to_owned(),
        ca_pem: ca.to_owned(),
        private_key_pem,
        csr_pem,
        password,
        certificate_pem: None,
    };
    private::write(
        path,
        &serde_json::to_vec(&value).expect("enrollment serialization"),
        false,
    )?;
    Ok(value)
}
/// # Errors
fn load_or_create_enrollment(
    path: &Path,
    endpoint: &Url,
    node_name: &str,
    ca: &str,
) -> Result<Enrollment> {
    if !path.try_exists()? {
        return create_enrollment(endpoint, node_name, ca, path);
    }
    let bytes = private::read(path, MAX_CA_BYTES_U64)?;
    serde_json::from_slice(&bytes)
        .map_err(|error| Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, error)))
}
/// # Errors
/// # Errors
fn load_existing_enrollment(path: &Path) -> Result<Enrollment> {
    let bytes = private::read(path, MAX_CA_BYTES_U64)?;
    serde_json::from_slice(&bytes)
        .map_err(|error| Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, error)))
}
/// # Errors
fn enrollment_expiring(enrollment: &Enrollment, window: time::Duration) -> Result<bool> {
    let Some(cert_pem) = enrollment.certificate_pem.as_deref() else {
        return Ok(false);
    };
    let current = Identity::from_pem(cert_pem.to_owned(), enrollment.private_key_pem.clone())?;
    Ok(current.not_after()? <= time::OffsetDateTime::now_utc() + window)
}
/// # Errors
fn persist_renewed_enrollment(
    path: &Path,
    enrollment: &mut Enrollment,
    cert_pem: &str,
) -> Result<()> {
    enrollment.certificate_pem = Some(cert_pem.to_owned());
    let bytes = serde_json::to_vec(enrollment)
        .map_err(|error| Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, error)))?;
    Ok(private::write(path, &bytes, true)?)
}
/// # Errors
fn validate_enrollment(enrollment: &Enrollment, node_name: &str, ca: &str) -> Result<()> {
    let ok = enrollment.version == 1
        && enrollment.node_name == node_name
        && enrollment.ca_pem == ca
        && valid_password(&enrollment.password);
    if !ok {
        return Err(invalid(
            "agent identity belongs to a different CA or node, or has an unsupported format",
        ));
    }
    Ok(())
}
/// # Errors
async fn send_join_request(
    anonymous: Client,
    endpoint: Option<&Url>,
    token: &str,
    request: JoinRequest,
) -> Result<(u16, Value)> {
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
/// # Errors
fn decode_join_cert(code: u16, value: Value) -> Result<String> {
    if !matches!(code, 200 | 201) {
        return Err(Error::Status(code));
    }
    let response: JoinResponse = serde_json::from_value(value)
        .map_err(|error| Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, error)))?;
    Ok(response.certificate_pem)
}
/// # Panics
/// Panics only if enrollment serialization fails.
/// # Errors
fn save_joined_cert(
    code: u16,
    value: Value,
    ca: &str,
    node_name: &str,
    path: &Path,
    enrollment: &mut Enrollment,
) -> Result<()> {
    let cert_pem = decode_join_cert(code, value)?;
    let identity = Identity::from_pem(cert_pem.clone(), enrollment.private_key_pem.clone())?;
    h3s_certs::node_client_config(ca, &identity, node_name)?;
    enrollment.certificate_pem = Some(cert_pem);
    private::write(
        path,
        &serde_json::to_vec(enrollment).expect("enrollment serialization"),
        true,
    )?;
    Ok(())
}
struct EnrollState {
    endpoints: Endpoints,
    selector: Mutex<EndpointSelector>,
    ca: String,
    dir: PathBuf,
    lock: fs::File,
    enrollment: Enrollment,
}
/// # Errors
fn require_join_token(config: &Config) -> Result<String> {
    config
        .token
        .as_deref()
        .filter(|v| valid_token(v))
        .map(str::to_owned)
        .ok_or_else(|| invalid("initial enrollment requires a valid join token"))
}
/// # Errors
async fn enroll_with_server(
    config: &Config,
    ca_certs: Vec<reqwest::Certificate>,
    path: &Path,
    state: &mut EnrollState,
) -> Result<()> {
    let token = require_join_token(config)?;
    let anonymous = builder().tls_certs_only(ca_certs).build()?;
    let (code, value) = failover_request(&state.selector, true, |index| {
        let endpoint = state.endpoints.urls().get(index);
        let request = JoinRequest {
            node_name: config.node_name.clone(),
            password: state.enrollment.password.clone(),
            csr_pem: state.enrollment.csr_pem.clone(),
        };
        send_join_request(anonymous.clone(), endpoint, &token, request)
    })
    .await?;
    save_joined_cert(
        code,
        value,
        &state.ca,
        &config.node_name,
        path,
        &mut state.enrollment,
    )
}
/// # Errors
fn build_agent_tls(
    ca: &str,
    cert_pem: String,
    key_pem: String,
    node_name: &str,
) -> Result<(
    rustls::ClientConfig,
    Client,
    h3s_certs::ReloadableClientCert,
)> {
    let identity = Identity::from_pem(cert_pem, key_pem)?;
    let (tls, resolver) = h3s_certs::node_client_config_with_resolver(ca, &identity, node_name)?;
    let client = builder().tls_backend_preconfigured(tls.clone()).build()?;
    Ok((tls, client, resolver))
}
/// # Panics
/// Panics only if called before enrollment persisted a certificate.
/// # Errors
fn build_h3s_agent(config: Config, state: EnrollState) -> Result<Agent> {
    let cert_pem = state
        .enrollment
        .certificate_pem
        .expect("enrolled certificate");
    let (tls, client, resolver) = build_agent_tls(
        &state.ca,
        cert_pem,
        state.enrollment.private_key_pem,
        &config.node_name,
    )?;
    let tunnel_urls = state.endpoints.tunnel_urls()?;
    Ok(Agent {
        runtime: runtime_for(&config, &state.dir)?,
        ready: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        service_proxy_nft: config.service_proxy_nft,
        proxy_ready: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        _lock: state.lock,
        client,
        endpoints: state.endpoints.urls().to_vec(),
        selector: state.selector,
        name: config.node_name,
        ip: config.node_ip,
        tunnel_tls: Arc::new(tls),
        client_cert_resolver: Some(resolver),
        tunnel_urls,
        ca_pem: state.ca,
        agent_dir: state.dir,
        kubelet_port: std::sync::atomic::AtomicU16::new(config.kubelet_port),
        join_mode: JoinMode::H3s,
        node_labels: config.node_labels,
        token_audience: config.token_audience,
        capacity_cache: capacity::Cache::default(),
        input_cache: Mutex::new(HashMap::new()),
        token_cache: Mutex::new(HashMap::new()),
    })
}
/// # Errors
fn load_ca_and_cert(ca_file: &Path) -> Result<(String, Vec<reqwest::Certificate>)> {
    let ca = read_ca_pem(ca_file)?;
    let _certificates = h3s_certs::parse_ca_bundle_pem(ca.as_bytes())?;
    let ca_certs = reqwest::Certificate::from_pem_bundle(ca.as_bytes())?;
    if ca_certs.is_empty() {
        return Err(invalid("CA bundle contains no certificates"));
    }
    Ok((ca, ca_certs))
}
/// # Errors
fn prepare_identity(dir: &Path, endpoint: &Url, node_name: &str, ca: &str) -> Result<Enrollment> {
    let path = dir.join("identity.json");
    let enrollment = load_or_create_enrollment(&path, endpoint, node_name, ca)?;
    validate_enrollment(&enrollment, node_name, ca)?;
    Ok(enrollment)
}
/// # Errors
fn open_enroll_state(config: &Config) -> Result<(EnrollState, Vec<reqwest::Certificate>)> {
    let endpoints = Endpoints::parse(&config.servers)?;
    let (ca, ca_cert) = load_ca_and_cert(&config.ca_file)?;
    let (dir, lock) = open_agent_dir(&config.data_dir)?;
    let enrollment = prepare_identity(&dir, endpoints.primary(), &config.node_name, &ca)?;
    let selector = Mutex::new(EndpointSelector::new(endpoints.urls().len()));
    Ok((
        EnrollState {
            endpoints,
            selector,
            ca,
            dir,
            lock,
            enrollment,
        },
        ca_cert,
    ))
}
/// # Errors
async fn ensure_enrolled(
    config: &Config,
    ca_certs: Vec<reqwest::Certificate>,
    state: &mut EnrollState,
) -> Result<()> {
    if state.enrollment.certificate_pem.is_some() {
        return Ok(());
    }
    let path = state.dir.join("identity.json");
    enroll_with_server(config, ca_certs, &path, state).await
}
/// # Errors
async fn connect_h3s(config: Config) -> Result<Agent> {
    let (mut state, ca_cert) = open_enroll_state(&config)?;
    ensure_enrolled(&config, ca_cert, &mut state).await?;
    build_h3s_agent(config, state)
}
struct Readiness {
    status: &'static str,
    reason: &'static str,
    message: &'static str,
}
fn classify_readiness(ready: bool, proxy_unready: bool) -> Readiness {
    if ready {
        Readiness {
            status: "True",
            reason: "KubeletReady",
            message: "native CRI runtime and configured networking are ready",
        }
    } else if proxy_unready {
        Readiness {
            status: "False",
            reason: "ServiceProxyNotReady",
            message: "native Service proxy has not installed valid rules",
        }
    } else {
        Readiness {
            status: "False",
            reason: "RuntimeNotReady",
            message: "CRI runtime is absent or not ready",
        }
    }
}
fn find_ready_transition(node: &Value, readiness: &Readiness, time: &str) -> String {
    node.pointer("/status/conditions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|v| {
            v.get("type").and_then(Value::as_str) == Some("Ready")
                && v.get("status").and_then(Value::as_str) == Some(readiness.status)
                && v.get("reason").and_then(Value::as_str) == Some(readiness.reason)
        })
        .and_then(|v| v.get("lastTransitionTime").and_then(Value::as_str))
        .unwrap_or(time)
        .to_owned()
}
fn other_node_conditions(node: &Value) -> Vec<Value> {
    // Flannel owns NetworkUnavailable. Preserve conditions reported by
    // other components while replacing only this agent's Ready condition.
    node.pointer("/status/conditions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|condition| condition.get("type").and_then(Value::as_str) != Some("Ready"))
        .cloned()
        .collect()
}
fn build_node_status(
    node: &Value,
    name: &str,
    ip: IpAddr,
    readiness: &Readiness,
    capacity: Option<(Value, Value)>,
    port: u16,
) -> Value {
    let time = now();
    let transition = find_ready_transition(node, readiness, &time);
    let mut conditions = vec![json!({
        "type": "Ready",
        "status": readiness.status,
        "reason": readiness.reason,
        "message": readiness.message,
        "lastHeartbeatTime": time,
        "lastTransitionTime": transition,
    })];
    conditions.extend(other_node_conditions(node));
    let mut status = json!({
        "addresses": [{"type": "InternalIP", "address": ip.to_string()}, {"type": "Hostname", "address": name}],
        "conditions": conditions,
        "nodeInfo": node::node_info(),
    });
    apply_capacity_and_port(&mut status, capacity, port);
    status
}
fn apply_capacity_and_port(status: &mut Value, capacity: Option<(Value, Value)>, port: u16) {
    if let Some(map) = status.as_object_mut() {
        if let Some((cap, alloc)) = capacity {
            map.insert("capacity".into(), cap);
            map.insert("allocatable".into(), alloc);
        }
        if port != 0 {
            map.insert(
                "daemonEndpoints".into(),
                json!({"kubeletEndpoint": {"Port": port}}),
            );
        }
    }
}
fn apply_lease_fields(lease: &mut Value, name: &str, node_uid: &Value) {
    // The Node may have been deleted and recreated while its old Lease survived.
    if let Some(meta) = lease.get_mut("metadata").and_then(Value::as_object_mut) {
        meta.insert(
            "ownerReferences".into(),
            json!([{"apiVersion": "v1", "kind": "Node", "name": name, "uid": node_uid}]),
        );
    }
    if let Some(obj) = lease.as_object_mut() {
        obj.insert(
            "spec".into(),
            json!({"holderIdentity": name, "leaseDurationSeconds": 40, "renewTime": now()}),
        );
    }
}
fn lease_write_params(create: bool, lease_path: &str) -> (Method, &str, u16) {
    if create {
        (
            Method::POST,
            "apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases",
            201,
        )
    } else {
        (Method::PUT, lease_path, 200)
    }
}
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
        client_cert_resolver: None,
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
        validate_connect_config(&config)?;
        if config.join_mode == JoinMode::Kubeconfig {
            return connect_kubeconfig(config).await;
        }
        connect_h3s(config).await
    }

    pub(crate) fn cached_input(
        &self,
        key: &str,
        ttl: Duration,
    ) -> Option<BTreeMap<String, Vec<u8>>> {
        let mut cache = self.input_cache.lock().ok()?;
        let entry = cache.get(key)?;
        if fresh(entry.at, ttl) {
            return Some(entry.value.clone());
        }
        cache.remove(key);
        None
    }
    pub(crate) fn store_input(&self, pod_uid: &str, key: String, value: BTreeMap<String, Vec<u8>>) {
        if let Ok(mut cache) = self.input_cache.lock() {
            prune_expired_entries(&mut cache, INPUT_CACHE_TTL);
            cache.insert(
                key,
                CachedInput {
                    value,
                    at: Instant::now(),
                    pod_uid: pod_uid.to_owned(),
                },
            );
            enforce_cache_capacity(&mut cache, MAX_INPUT_CACHE_ENTRIES);
        }
    }
    pub(crate) fn cached_token(&self, key: &str, ttl: Duration) -> Option<String> {
        let mut cache = self.token_cache.lock().ok()?;
        let entry = cache.get(key)?;
        if fresh(entry.at, ttl) {
            return Some(entry.value.clone());
        }
        cache.remove(key);
        None
    }
    pub(crate) fn store_token(&self, pod_uid: &str, key: String, value: String) {
        if let Ok(mut cache) = self.token_cache.lock() {
            prune_expired_entries(&mut cache, TOKEN_CACHE_TTL);
            cache.insert(
                key,
                CachedToken {
                    value,
                    at: Instant::now(),
                    pod_uid: pod_uid.to_owned(),
                },
            );
            enforce_cache_capacity(&mut cache, MAX_TOKEN_CACHE_ENTRIES);
        }
    }
    pub(crate) fn evict_pod_caches(&self, pod_uid: &str) {
        if let Ok(mut cache) = self.input_cache.lock() {
            cache.retain(|_, entry| entry.pod_uid != pod_uid);
        }
        if let Ok(mut cache) = self.token_cache.lock() {
            cache.retain(|_, entry| entry.pod_uid != pod_uid);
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
    async fn runtime_healthy(&self) -> bool {
        match &self.runtime {
            Some(runtime) => runtime.healthy().await,
            None => false,
        }
    }
    async fn observe_readiness(&self) -> Readiness {
        let runtime_ready = self.runtime_healthy().await;
        let proxy_ready = self.service_proxy_nft.is_none()
            || self.proxy_ready.load(std::sync::atomic::Ordering::Relaxed);
        let ready = runtime_ready && proxy_ready;
        self.ready
            .store(ready, std::sync::atomic::Ordering::Relaxed);
        classify_readiness(ready, runtime_ready && !proxy_ready)
    }
    /// # Errors
    async fn create_node(&self) -> Result<Value> {
        let (created_code, created) = self
            .request(
                Method::POST,
                "api/v1/nodes",
                Some(node::creation_body(&self.name, &self.node_labels)),
            )
            .await?;
        if created_code != 201 {
            return Err(Error::Status(created_code));
        }
        Ok(created)
    }
    /// # Errors
    async fn get_or_create_node(&self, path: &str) -> Result<Value> {
        let (code, node) = self.request(Method::GET, path, None).await?;
        match code {
            200 => Ok(node),
            404 => self.create_node().await,
            other => Err(Error::Status(other)),
        }
    }
    /// # Errors
    async fn update_node_status(
        &self,
        path: &str,
        mut node: Value,
        readiness: &Readiness,
    ) -> Result<Value> {
        let capacity = self.capacity_cache.observe().await;
        let port = self.kubelet_port.load(std::sync::atomic::Ordering::Relaxed);
        let status = build_node_status(&node, &self.name, self.ip, readiness, capacity, port);
        if let Some(map) = node.as_object_mut() {
            map.insert("status".into(), status);
        }
        let (code, updated) = self
            .request(Method::PUT, &format!("{path}/status"), Some(node))
            .await?;
        if code != 200 {
            return Err(Error::Status(code));
        }
        Ok(updated)
    }
    /// # Errors
    async fn fetch_or_init_lease(&self, lease_path: &str) -> Result<(bool, Value)> {
        let (code, lease) = self.request(Method::GET, lease_path, None).await?;
        if code == 200 {
            return Ok((false, lease));
        }
        if code != 404 {
            return Err(Error::Status(code));
        }
        Ok((
            true,
            json!({
                "apiVersion": "coordination.k8s.io/v1",
                "kind": "Lease",
                "metadata": {"name": self.name, "namespace": "kube-node-lease"}
            }),
        ))
    }
    /// # Errors
    async fn renew_lease(&self, node_uid: &Value) -> Result<()> {
        let lease_path = format!(
            "apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/{}",
            self.name
        );
        let (create, mut lease) = self.fetch_or_init_lease(&lease_path).await?;
        apply_lease_fields(&mut lease, &self.name, node_uid);
        let (method, target, expected) = lease_write_params(create, &lease_path);
        let (code, _) = self.request(method, target, Some(lease)).await?;
        if code != expected {
            return Err(Error::Status(code));
        }
        Ok(())
    }
    /// Register and report observed CRI health; heartbeats are independent of Pod pulls.
    ///
    /// # Errors
    /// Returns API status or transport failures.
    pub async fn reconcile(&self) -> Result<()> {
        let readiness = self.observe_readiness().await;
        let path = format!("api/v1/nodes/{}", self.name);
        let node = self.get_or_create_node(&path).await?;
        let updated = self.update_node_status(&path, node, &readiness).await?;
        self.renew_lease(updated.pointer("/metadata/uid").unwrap_or(&Value::Null))
            .await
    }
    /// Register and run the selected join mode's steady loops.
    ///
    /// # Errors
    /// Returns registration, serving-certificate, listener or proxy failures.
    /// # Errors
    async fn reconcile_once_or_retry(&self) -> Result<bool> {
        match self.reconcile().await {
            Ok(()) => Ok(true),
            Err(error @ (Error::Status(409 | 429 | 500..=599) | Error::Transport(_))) => {
                eprintln!("h3s initial node registration: {error}; retrying");
                tokio::time::sleep(Duration::from_millis(200)).await;
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }
    /// # Errors
    async fn wait_initial_reconcile(&self) -> Result<()> {
        // Node CIDR allocation and network status updates can win a revision
        // race during initial registration. Retry the entire read/modify/write
        // operation with fresh state, just as the steady heartbeat loop does.
        tokio::time::timeout(Duration::from_secs(30), async {
            while !self.reconcile_once_or_retry().await? {}
            Ok(())
        })
        .await
        .map_err(|error| Error::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, error)))?
    }
    /// # Errors
    async fn bind_kubelet_listener(
        &self,
    ) -> Result<(tokio::net::TcpListener, std::net::SocketAddr)> {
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
        Ok((listener, target))
    }
    /// Run one client and serving cert renewal pass in `JoinMode::H3s`.
    async fn renew_certs_once(
        &self,
        serving_resolver: &h3s_certs::ReloadableServerCert,
        window: time::Duration,
    ) {
        use std::io::Write;
        if let Err(error) = self.renew_client_cert_if_expiring(window).await {
            drop(writeln!(
                std::io::stderr(),
                "h3s agent {}: client cert renewal: {error}; retrying",
                self.name
            ));
        }
        if let Err(error) = self
            .renew_serving_cert_if_expiring(serving_resolver, window)
            .await
        {
            drop(writeln!(
                std::io::stderr(),
                "h3s agent {}: serving cert renewal: {error}; retrying",
                self.name
            ));
        }
    }
    async fn cert_renewal_loop(&self, serving_resolver: h3s_certs::ReloadableServerCert) {
        let mut interval = tokio::time::interval(Duration::from_secs(3600));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;
        loop {
            interval.tick().await;
            self.renew_certs_once(&serving_resolver, h3s_certs::SERVING_RENEWAL_WINDOW)
                .await;
        }
    }
    /// # Errors
    async fn serve_h3s(
        &self,
        listener: tokio::net::TcpListener,
        tls: rustls::ServerConfig,
        serving_resolver: h3s_certs::ReloadableServerCert,
        target: std::net::SocketAddr,
    ) -> Result<()> {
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
        let renewal = self.cert_renewal_loop(serving_resolver);
        let tunnel = async {
            h3s_supervisor::run_workers(&self.tunnel_urls, Arc::clone(&self.tunnel_tls), target)
                .await;
        };
        // Network stalls on heartbeats must not stop polling the tunnel, and
        // a tunnel outage must not stop direct authenticated Node/Lease updates.
        tokio::select! {
            _ = tokio::signal::ctrl_c() => Ok(()),
            result = serving => result,
            _ = heartbeats => Ok(()),
            _ = renewal => Ok(()),
            _ = tunnel => Ok(()),
            _ = workloads => Ok(()),
            result = proxy => result,
        }
    }
    /// Renew the native node client certificate via `/v1-h3s/renew` when expiring
    /// within `window`, updating both API and supervisor tunnel TLS resolvers.
    ///
    /// Always returns `Ok(false)` in `JoinMode::Kubeconfig`.
    ///
    /// # Errors
    /// Returns identity I/O, renewal transport/status, validation, or update failures.
    pub async fn renew_client_cert_if_expiring(&self, window: time::Duration) -> Result<bool> {
        if self.join_mode != JoinMode::H3s {
            return Ok(false);
        }
        let Some(resolver) = self.client_cert_resolver.as_ref() else {
            return Ok(false);
        };
        self.rotate_client_identity(resolver, window).await
    }
    /// # Errors
    async fn rotate_client_identity(
        &self,
        resolver: &h3s_certs::ReloadableClientCert,
        window: time::Duration,
    ) -> Result<bool> {
        let path = self.agent_dir.join("identity.json");
        let mut enrollment = load_existing_enrollment(&path)?;
        if !enrollment_expiring(&enrollment, window)? {
            return Ok(false);
        }
        let rotated = self.fetch_renewed_client_cert(&enrollment).await?;
        self.install_renewed_identity(&path, &mut enrollment, &rotated, resolver)
    }
    /// # Errors
    fn install_renewed_identity(
        &self,
        path: &Path,
        enrollment: &mut Enrollment,
        rotated: &Identity,
        resolver: &h3s_certs::ReloadableClientCert,
    ) -> Result<bool> {
        h3s_certs::validate_node_client_identity(&self.ca_pem, rotated, &self.name)?;
        persist_renewed_enrollment(path, enrollment, rotated.certificate_pem())?;
        resolver.update(rotated)?;
        Ok(true)
    }
    /// # Errors
    async fn fetch_renewed_client_cert(&self, enrollment: &Enrollment) -> Result<Identity> {
        let payload = serde_json::json!({"csr_pem": enrollment.csr_pem});
        let (code, value) = self
            .request_with(Method::POST, "v1-h3s/renew", Some(payload), true)
            .await?;
        let cert_pem = decode_join_cert(code, value)?;
        Ok(Identity::from_pem(
            cert_pem,
            enrollment.private_key_pem.clone(),
        )?)
    }
    /// Renew the kubelet serving certificate when expiring within `window` and swap it live.
    ///
    /// Always returns `Ok(false)` in `JoinMode::Kubeconfig`.
    ///
    /// # Errors
    /// Returns serving identity I/O, issuance, validation, or resolver update failures.
    pub async fn renew_serving_cert_if_expiring(
        &self,
        resolver: &h3s_certs::ReloadableServerCert,
        window: time::Duration,
    ) -> Result<bool> {
        service::renew_serving_cert_if_expiring(self, resolver, window).await
    }
    /// Register and run the selected join mode's steady loops.
    ///
    /// # Errors
    /// Returns registration, serving-certificate, listener or proxy failures.
    pub async fn run(&self) -> Result<()> {
        self.wait_initial_reconcile().await?;
        if self.join_mode == JoinMode::Kubeconfig {
            return self.run_kubeconfig().await;
        }
        let (tls, serving_resolver) = service::configuration_with_resolver(self).await?;
        let (listener, target) = self.bind_kubelet_listener().await?;
        self.serve_h3s(listener, tls, serving_resolver, target)
            .await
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
    fn netpol_enabled(&self) -> bool {
        self.join_mode != JoinMode::Kubeconfig
    }
    fn proxy_config(&self, nft_binary: &Path, owner: String) -> h3s_proxy::Config {
        h3s_proxy::Config {
            nft_binary: nft_binary.to_path_buf(),
            state_dir: self.agent_dir.join("service-proxy"),
            node_name: self.name.clone(),
            owner,
        }
    }
    /// # Errors
    /// Returns proxy or netpol loop execution errors.
    async fn run_proxy_tasks(
        &self,
        nft_binary: &Path,
        owner: &str,
        endpoints: &h3s_proxy::Endpoints,
    ) -> Result<()> {
        let proxy_cfg = self.proxy_config(nft_binary, owner.to_owned());
        let proxy = h3s_proxy::run(
            proxy_cfg,
            self.client.clone(),
            endpoints,
            self.proxy_ready.clone(),
        );
        if !self.netpol_enabled() {
            return Ok(proxy.await?);
        }
        let netpol_cfg = self.proxy_config(nft_binary, owner.to_owned());
        tokio::try_join!(
            proxy,
            h3s_proxy::run_netpol(netpol_cfg, self.client.clone(), endpoints)
        )?;
        Ok(())
    }
    /// Run the optional native Service proxy (and `NetworkPolicy` loop in native join mode).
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
        self.run_proxy_tasks(nft_binary, &owner, &endpoints).await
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
        client_cert_resolver: None,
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
        assert!(proxy_agent.netpol_enabled(), "native join enables netpol");
        proxy_agent.join_mode = JoinMode::Kubeconfig;
        assert!(!proxy_agent.netpol_enabled(), "kubeconfig disables netpol");
        let cfg = proxy_agent.proxy_config(Path::new("/bin/true"), "a".repeat(64));
        assert_eq!(cfg.node_name, proxy_agent.name, "proxy_config node_name");
    }

    /// # Panics
    /// Panics if `run_proxy_tasks` starts netpol in kubeconfig mode or skips it in native mode.
    fn write_noop_nft(dir: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let nft = dir.join("fake-nft");
        std::fs::write(
            &nft,
            "#!/bin/sh
printf '{\"nftables\":[]}'
",
        )
        .expect("write nft");
        let mut perms = std::fs::metadata(&nft).expect("meta").permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&nft, perms).expect("chmod");
        nft
    }

    /// # Panics
    /// Panics if `run_proxy_tasks` starts netpol in kubeconfig mode or skips it in native mode.
    #[tokio::test]
    async fn run_proxy_tasks_gates_netpol_by_join_mode() {
        let client = client().expect("client");
        let url = Url::parse("https://127.0.0.1:1/").expect("url");
        let endpoints = h3s_proxy::Endpoints::new(vec![url]).expect("endpoints");
        let owner = "a".repeat(64);
        let dir = tempfile::tempdir().expect("tempdir");
        let nft = write_noop_nft(dir.path());
        let mut kc = test_agent(dir.path(), None, client.clone()).expect("agent");
        kc.agent_dir = dir.path().join("kc-agent");
        kc.join_mode = JoinMode::Kubeconfig;
        h3s_certs::private::directory(&kc.agent_dir).expect("kc dir");
        drop(
            tokio::time::timeout(
                Duration::from_millis(80),
                kc.run_proxy_tasks(&nft, &owner, &endpoints),
            )
            .await,
        );
        assert!(
            !kc.agent_dir.join("service-proxy/.netpol.lock").exists(),
            "kubeconfig skips netpol"
        );
        let mut native = test_agent(dir.path(), None, client).expect("agent");
        native.agent_dir = dir.path().join("native-agent");
        h3s_certs::private::directory(&native.agent_dir).expect("native dir");
        let res = tokio::time::timeout(
            Duration::from_millis(80),
            native.run_proxy_tasks(&nft, &owner, &endpoints),
        )
        .await;
        assert!(
            native.agent_dir.join("service-proxy/.netpol.lock").exists(),
            "native starts netpol; res={res:?}"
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
        agent.store_input("uid-a", "input".into(), value.clone());
        assert_eq!(
            agent.cached_input("input", Duration::from_secs(300)),
            Some(value)
        );
        assert!(agent
            .cached_token("token", Duration::from_secs(300))
            .is_none());
        agent.store_token("uid-a", "token".into(), "issued".into());
        assert_eq!(
            agent
                .cached_token("token", Duration::from_secs(300))
                .as_deref(),
            Some("issued")
        );
    }

    #[test]
    /// # Panics
    fn cache_ttl_expiry_removes_expired_entries_on_access() {
        let dir = tempfile::tempdir().expect("tempdir");
        let client = client().expect("client");
        let agent = test_agent(dir.path(), None, client).expect("agent");
        let value = BTreeMap::from([("key".into(), b"value".to_vec())]);
        agent.store_input("uid-a", "old-input".into(), value);
        agent.store_token("uid-a", "old-token".into(), "issued".into());
        let expired = Instant::now() - TOKEN_CACHE_TTL - Duration::from_secs(1);
        {
            let mut inputs = agent.input_cache.lock().expect("inputs");
            inputs.get_mut("old-input").expect("entry").at = expired;
        }
        {
            let mut tokens = agent.token_cache.lock().expect("tokens");
            tokens.get_mut("old-token").expect("entry").at = expired;
        }
        assert!(agent.cached_input("old-input", INPUT_CACHE_TTL).is_none());
        assert!(agent.cached_token("old-token", TOKEN_CACHE_TTL).is_none());
        assert_eq!(agent.input_cache.lock().expect("inputs").len(), 0);
        assert_eq!(agent.token_cache.lock().expect("tokens").len(), 0);
    }

    #[test]
    /// # Panics
    fn cache_insertion_sweeps_expired_entries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let client = client().expect("client");
        let agent = test_agent(dir.path(), None, client).expect("agent");
        let value = BTreeMap::from([("key".into(), b"value".to_vec())]);
        agent.store_input("uid-a", "old-input".into(), value.clone());
        agent.store_token("uid-a", "old-token".into(), "old".into());
        let expired = Instant::now() - TOKEN_CACHE_TTL - Duration::from_secs(1);
        {
            let mut inputs = agent.input_cache.lock().expect("inputs");
            inputs.get_mut("old-input").expect("entry").at = expired;
        }
        {
            let mut tokens = agent.token_cache.lock().expect("tokens");
            tokens.get_mut("old-token").expect("entry").at = expired;
        }
        agent.store_input("uid-b", "new-input".into(), value);
        agent.store_token("uid-b", "new-token".into(), "new".into());
        let inputs = agent.input_cache.lock().expect("inputs");
        assert_eq!(inputs.len(), 1);
        assert!(inputs.contains_key("new-input"));
        let tokens = agent.token_cache.lock().expect("tokens");
        assert_eq!(tokens.len(), 1);
        assert!(tokens.contains_key("new-token"));
    }

    #[test]
    /// # Panics
    fn evict_pod_caches_removes_all_entries_for_one_pod_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let client = client().expect("client");
        let agent = test_agent(dir.path(), None, client).expect("agent");
        let value = BTreeMap::from([("key".into(), b"value".to_vec())]);
        agent.store_input("pod", "in-1".into(), value.clone());
        agent.store_input("pod", "in-2".into(), value.clone());
        agent.store_input("pod-2", "in-3".into(), value);
        agent.store_token("pod", "tok-1".into(), "one".into());
        agent.store_token("pod", "tok-2".into(), "two".into());
        agent.store_token("pod-2", "tok-3".into(), "three".into());
        agent.evict_pod_caches("pod");
        let inputs = agent.input_cache.lock().expect("inputs");
        assert_eq!(inputs.len(), 1);
        assert!(inputs.contains_key("in-3"));
        let tokens = agent.token_cache.lock().expect("tokens");
        assert_eq!(tokens.len(), 1);
        assert!(tokens.contains_key("tok-3"));
    }

    #[test]
    /// # Panics
    fn cache_capacity_bounds_burst_and_evicts_oldest_entry() {
        let dir = tempfile::tempdir().expect("tempdir");
        let client = client().expect("client");
        let agent = test_agent(dir.path(), None, client).expect("agent");
        for index in 0..(MAX_INPUT_CACHE_ENTRIES + 200) {
            agent.store_input("uid", format!("in-{index}"), BTreeMap::new());
        }
        for index in 0..(MAX_TOKEN_CACHE_ENTRIES + 200) {
            agent.store_token("uid", format!("tok-{index}"), format!("v-{index}"));
        }
        let mut inputs = agent.input_cache.lock().expect("inputs");
        assert!(inputs.len() <= MAX_INPUT_CACHE_ENTRIES);
        assert_eq!(inputs.len(), MAX_INPUT_CACHE_ENTRIES);
        let oldest = format!("in-{}", MAX_INPUT_CACHE_ENTRIES + 199);
        inputs.get_mut(&oldest).expect("entry").at = Instant::now() - Duration::from_secs(30);
        drop(inputs);
        agent.store_input("uid", "newest".into(), BTreeMap::new());
        let inputs = agent.input_cache.lock().expect("inputs");
        assert_eq!(inputs.len(), MAX_INPUT_CACHE_ENTRIES);
        assert!(!inputs.contains_key(&oldest));
        assert!(inputs.contains_key("newest"));
        let tokens = agent.token_cache.lock().expect("tokens");
        assert_eq!(tokens.len(), MAX_TOKEN_CACHE_ENTRIES);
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
    /// # Panics
    fn test_pki_and_ca(dir: &Path) -> (h3s_certs::ClusterPki, PathBuf) {
        let pki_dir = dir.join("pki");
        private::directory(&pki_dir).expect("pki dir");
        let pki =
            h3s_certs::ClusterPki::open_or_create(&pki_dir, &["localhost".into()]).expect("pki");
        let ca_path = dir.join("ca.pem");
        fs::write(&ca_path, pki.ca_pem()).expect("write ca");
        (pki, ca_path)
    }

    fn h3s_test_config(data_dir: PathBuf, ca_file: PathBuf) -> Config {
        Config {
            servers: vec!["https://127.0.0.1:6443".into()],
            ca_file,
            data_dir,
            token: None,
            node_name: "w1".into(),
            node_ip: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            kubelet_port: 0,
            runtime_endpoint: None,
            default_runtime_handler: "runc".into(),
            service_proxy_nft: None,
            cluster_dns: None,
            join_mode: JoinMode::H3s,
            kubeconfig: None,
            node_labels: BTreeMap::new(),
            token_audience: None,
        }
    }

    /// # Panics
    #[test]
    fn ca_enrollment_and_readiness_helpers_cover_errors() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(read_ca_pem(&dir.path().join("missing")).is_err());
        assert!(read_ca_pem(dir.path()).is_err());
        let (pki, ca_path) = test_pki_and_ca(dir.path());
        assert_eq!(read_ca_pem(&ca_path).expect("read ca"), pki.ca_pem());
        let id_path = dir.path().join("pki/identity.json");
        let url = Url::parse("https://127.0.0.1:6443").expect("url");
        let en = load_or_create_enrollment(&id_path, &url, "w1", pki.ca_pem()).expect("create");
        let again = load_or_create_enrollment(&id_path, &url, "w1", pki.ca_pem()).expect("load");
        assert_eq!(en.node_name, again.node_name);
        validate_enrollment(&again, "w1", pki.ca_pem()).expect("valid");
        assert!(validate_enrollment(&again, "other", pki.ca_pem()).is_err());
        assert!(validate_enrollment(&again, "w1", "wrong-ca").is_err());
        fs::write(&id_path, b"not-json").expect("corrupt");
        assert!(load_or_create_enrollment(&id_path, &url, "w1", pki.ca_pem()).is_err());
        assert_eq!(
            classify_readiness(false, true).reason,
            "ServiceProxyNotReady"
        );
        assert_eq!(classify_readiness(true, false).reason, "KubeletReady");
        assert_eq!(classify_readiness(false, false).reason, "RuntimeNotReady");
    }

    /// # Panics
    #[test]
    fn save_joined_cert_and_agent_builder_work() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (pki, ca_path) = test_pki_and_ca(dir.path());
        let cfg = h3s_test_config(dir.path().join("data"), ca_path);
        let (mut state, _ca_cert) = open_enroll_state(&cfg).expect("open");
        let cert = pki
            .sign_node_csr("w1", &state.enrollment.csr_pem)
            .expect("sign");
        let id_path = state.dir.join("identity.json");
        assert!(save_joined_cert(
            500,
            json!({}),
            &state.ca,
            "w1",
            &id_path,
            &mut state.enrollment
        )
        .is_err());
        assert!(save_joined_cert(
            200,
            json!({}),
            &state.ca,
            "w1",
            &id_path,
            &mut state.enrollment
        )
        .is_err());
        save_joined_cert(
            200,
            json!({"certificate_pem": cert}),
            &state.ca,
            "w1",
            &id_path,
            &mut state.enrollment,
        )
        .expect("save");
        let agent = build_h3s_agent(cfg, state).expect("build");
        assert_eq!(agent.join_mode, JoinMode::H3s);
        let mut status = json!({});
        apply_capacity_and_port(
            &mut status,
            Some((json!({"cpu": "1"}), json!({"cpu": "1"}))),
            10250,
        );
        assert_eq!(
            status.pointer("/daemonEndpoints/kubeletEndpoint/Port"),
            Some(&json!(10250))
        );
        assert_eq!(status.pointer("/capacity/cpu"), Some(&json!("1")));
    }

    /// # Panics
    #[tokio::test]
    async fn connect_h3s_enroll_and_listener_helpers_behave() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (pki, ca_path) = test_pki_and_ca(dir.path());
        let mut cfg = h3s_test_config(dir.path().join("data"), ca_path);
        assert!(require_join_token(&cfg).is_err());
        let (mut state, ca_cert) = open_enroll_state(&cfg).expect("open");
        assert!(ensure_enrolled(&cfg, ca_cert, &mut state).await.is_err());
        cfg.token = Some("a".repeat(48));
        assert_eq!(require_join_token(&cfg).expect("tok").len(), 48);
        let anon = builder().build().expect("client");
        let req = JoinRequest {
            node_name: "w1".into(),
            password: "p".into(),
            csr_pem: "c".into(),
        };
        assert!(send_join_request(anon, None, "t", req).await.is_err());
        let cert = pki
            .sign_node_csr("w1", &state.enrollment.csr_pem)
            .expect("sign");
        let id_path = state.dir.join("identity.json");
        save_joined_cert(
            200,
            json!({"certificate_pem": cert}),
            &state.ca,
            "w1",
            &id_path,
            &mut state.enrollment,
        )
        .expect("save");
        drop(state.lock);
        let agent = connect_h3s(cfg).await.expect("cached connect");
        assert_eq!(agent.name, "w1");
        let (_listener, target) = agent.bind_kubelet_listener().await.expect("bind");
        assert_ne!(target.port(), 0);
        assert_eq!(
            agent
                .kubelet_port
                .load(std::sync::atomic::Ordering::Relaxed),
            target.port()
        );
    }

    async fn mock_reconcile_reply(stream: &mut tokio::net::TcpStream) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).await.unwrap_or(0);
        let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
        let mut parts = req.split_whitespace();
        let method = parts.next().unwrap_or("");
        let path = parts.next().unwrap_or("");
        let (code, body) = match (method, path) {
            ("GET", p) if p.contains("/nodes/") => (404, r#"{}"#),
            ("POST", p) if p.ends_with("/nodes") => (201, r#"{"metadata":{"uid":"n1"}}"#),
            ("PUT", p) if p.ends_with("/status") => (200, r#"{"metadata":{"uid":"n1"}}"#),
            ("GET", p) if p.contains("/leases/") => (404, r#"{}"#),
            ("POST", p) if p.ends_with("/leases") => (201, r#"{}"#),
            _ => (404, r#"{}"#),
        };
        let resp = format!(
            "HTTP/1.1 {code} OK
content-type: application/json
content-length: {}
connection: close

{body}",
            body.len()
        );
        drop(stream.write_all(resp.as_bytes()).await);
    }

    /// # Panics
    #[tokio::test]
    async fn reconcile_and_wait_initial_reconcile_create_node_and_lease() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                mock_reconcile_reply(&mut s).await;
            }
        });
        let dir = tempfile::tempdir().expect("tempdir");
        let client = reqwest::Client::builder().build().expect("client");
        let url = format!("http://{addr}");
        let agent = test_agent(dir.path(), Some(&url), client).expect("agent");
        agent.wait_initial_reconcile().await.expect("reconcile");
        assert!(agent.create_node().await.is_ok());
        assert!(agent.renew_lease(&json!("n1")).await.is_ok());
        srv.abort();
    }
    /// # Panics
    #[tokio::test]
    async fn enroll_with_server_reports_transport_error_on_closed_port() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (_pki, ca_path) = test_pki_and_ca(dir.path());
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = closed.local_addr().expect("addr").port();
        drop(closed);
        let mut cfg = h3s_test_config(dir.path().join("data"), ca_path);
        cfg.servers = vec![format!("https://127.0.0.1:{port}")];
        cfg.token = Some("b".repeat(48));
        let (mut state, ca_cert) = open_enroll_state(&cfg).expect("open");
        let id_path = state.dir.join("identity.json");
        assert!(enroll_with_server(&cfg, ca_cert, &id_path, &mut state)
            .await
            .is_err());
    }
    /// # Panics
    #[test]
    fn connect_config_ca_limit_and_status_helpers_hold() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (_pki, ca_path) = test_pki_and_ca(dir.path());
        let mut bad_cfg = h3s_test_config(dir.path().join("data"), ca_path);
        bad_cfg.node_name.clear();
        assert!(validate_connect_config(&bad_cfg).is_err());
        let exact = dir.path().join("exact.pem");
        fs::write(&exact, vec![b'a'; MAX_CA_BYTES]).expect("write exact");
        assert_eq!(read_ca_pem(&exact).expect("exact ok").len(), MAX_CA_BYTES);
        let over = dir.path().join("over.pem");
        fs::write(&over, vec![b'a'; MAX_CA_BYTES + 1]).expect("write over");
        assert!(read_ca_pem(&over).is_err());
        let mut lease = json!({"metadata": {"name": "w1"}});
        apply_lease_fields(&mut lease, "w1", &json!("uid-1"));
        assert_eq!(
            lease.pointer("/metadata/ownerReferences/0/uid"),
            Some(&json!("uid-1"))
        );
        assert_eq!(lease.pointer("/spec/holderIdentity"), Some(&json!("w1")));
    }

    /// # Panics
    #[test]
    fn ready_transition_and_other_conditions_preserve_expected_fields() {
        let r = classify_readiness(true, false);
        let matching = json!({"status": {"conditions": [
            {"type": "Ready", "status": "True", "reason": "KubeletReady", "lastTransitionTime": "t0"},
            {"type": "NetworkUnavailable", "status": "False"}
        ]}});
        assert_eq!(find_ready_transition(&matching, &r, "now"), "t0");
        let wrong_type = json!({"status": {"conditions": [
            {"type": "Other", "status": "True", "reason": "KubeletReady", "lastTransitionTime": "t0"}
        ]}});
        assert_eq!(find_ready_transition(&wrong_type, &r, "now"), "now");
        let wrong_status = json!({"status": {"conditions": [
            {"type": "Ready", "status": "False", "reason": "KubeletReady", "lastTransitionTime": "t0"}
        ]}});
        assert_eq!(find_ready_transition(&wrong_status, &r, "now"), "now");
        let wrong_reason = json!({"status": {"conditions": [
            {"type": "Ready", "status": "True", "reason": "Other", "lastTransitionTime": "t0"}
        ]}});
        assert_eq!(find_ready_transition(&wrong_reason, &r, "now"), "now");
        let others = other_node_conditions(&matching);
        assert_eq!(others.len(), 1);
        assert_eq!(
            others.first().and_then(|v| v.get("type")),
            Some(&json!("NetworkUnavailable"))
        );
    }

    struct ReadyCri;
    #[tonic::async_trait]
    impl h3s_cri::v1::runtime_service_server::RuntimeService for ReadyCri {
        async fn version(
            &self,
            _: tonic::Request<h3s_cri::v1::VersionRequest>,
        ) -> std::result::Result<tonic::Response<h3s_cri::v1::VersionResponse>, tonic::Status>
        {
            Ok(tonic::Response::new(h3s_cri::v1::VersionResponse {
                runtime_api_version: "v1".into(),
                ..Default::default()
            }))
        }
        async fn run_pod_sandbox(
            &self,
            _: tonic::Request<h3s_cri::v1::RunPodSandboxRequest>,
        ) -> std::result::Result<tonic::Response<h3s_cri::v1::RunPodSandboxResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented(""))
        }
        async fn stop_pod_sandbox(
            &self,
            _: tonic::Request<h3s_cri::v1::StopPodSandboxRequest>,
        ) -> std::result::Result<tonic::Response<h3s_cri::v1::StopPodSandboxResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented(""))
        }
        async fn remove_pod_sandbox(
            &self,
            _: tonic::Request<h3s_cri::v1::RemovePodSandboxRequest>,
        ) -> std::result::Result<
            tonic::Response<h3s_cri::v1::RemovePodSandboxResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented(""))
        }
        async fn pod_sandbox_status(
            &self,
            _: tonic::Request<h3s_cri::v1::PodSandboxStatusRequest>,
        ) -> std::result::Result<
            tonic::Response<h3s_cri::v1::PodSandboxStatusResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented(""))
        }
        async fn list_pod_sandbox(
            &self,
            _: tonic::Request<h3s_cri::v1::ListPodSandboxRequest>,
        ) -> std::result::Result<tonic::Response<h3s_cri::v1::ListPodSandboxResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented(""))
        }
        async fn create_container(
            &self,
            _: tonic::Request<h3s_cri::v1::CreateContainerRequest>,
        ) -> std::result::Result<tonic::Response<h3s_cri::v1::CreateContainerResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented(""))
        }
        async fn start_container(
            &self,
            _: tonic::Request<h3s_cri::v1::StartContainerRequest>,
        ) -> std::result::Result<tonic::Response<h3s_cri::v1::StartContainerResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented(""))
        }
        async fn stop_container(
            &self,
            _: tonic::Request<h3s_cri::v1::StopContainerRequest>,
        ) -> std::result::Result<tonic::Response<h3s_cri::v1::StopContainerResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented(""))
        }
        async fn remove_container(
            &self,
            _: tonic::Request<h3s_cri::v1::RemoveContainerRequest>,
        ) -> std::result::Result<tonic::Response<h3s_cri::v1::RemoveContainerResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented(""))
        }
        async fn list_containers(
            &self,
            _: tonic::Request<h3s_cri::v1::ListContainersRequest>,
        ) -> std::result::Result<tonic::Response<h3s_cri::v1::ListContainersResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented(""))
        }
        async fn container_status(
            &self,
            _: tonic::Request<h3s_cri::v1::ContainerStatusRequest>,
        ) -> std::result::Result<tonic::Response<h3s_cri::v1::ContainerStatusResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented(""))
        }
        async fn update_container_resources(
            &self,
            _: tonic::Request<h3s_cri::v1::UpdateContainerResourcesRequest>,
        ) -> std::result::Result<
            tonic::Response<h3s_cri::v1::UpdateContainerResourcesResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented(""))
        }
        async fn reopen_container_log(
            &self,
            _: tonic::Request<h3s_cri::v1::ReopenContainerLogRequest>,
        ) -> std::result::Result<
            tonic::Response<h3s_cri::v1::ReopenContainerLogResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented(""))
        }
        async fn exec_sync(
            &self,
            _: tonic::Request<h3s_cri::v1::ExecSyncRequest>,
        ) -> std::result::Result<tonic::Response<h3s_cri::v1::ExecSyncResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented(""))
        }
        async fn exec(
            &self,
            _: tonic::Request<h3s_cri::v1::ExecRequest>,
        ) -> std::result::Result<tonic::Response<h3s_cri::v1::ExecResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented(""))
        }
        async fn attach(
            &self,
            _: tonic::Request<h3s_cri::v1::AttachRequest>,
        ) -> std::result::Result<tonic::Response<h3s_cri::v1::AttachResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented(""))
        }
        async fn port_forward(
            &self,
            _: tonic::Request<h3s_cri::v1::PortForwardRequest>,
        ) -> std::result::Result<tonic::Response<h3s_cri::v1::PortForwardResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented(""))
        }
        async fn container_stats(
            &self,
            _: tonic::Request<h3s_cri::v1::ContainerStatsRequest>,
        ) -> std::result::Result<tonic::Response<h3s_cri::v1::ContainerStatsResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented(""))
        }
        async fn list_container_stats(
            &self,
            _: tonic::Request<h3s_cri::v1::ListContainerStatsRequest>,
        ) -> std::result::Result<
            tonic::Response<h3s_cri::v1::ListContainerStatsResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented(""))
        }
        async fn pod_sandbox_stats(
            &self,
            _: tonic::Request<h3s_cri::v1::PodSandboxStatsRequest>,
        ) -> std::result::Result<tonic::Response<h3s_cri::v1::PodSandboxStatsResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented(""))
        }
        async fn list_pod_sandbox_stats(
            &self,
            _: tonic::Request<h3s_cri::v1::ListPodSandboxStatsRequest>,
        ) -> std::result::Result<
            tonic::Response<h3s_cri::v1::ListPodSandboxStatsResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented(""))
        }
        async fn update_runtime_config(
            &self,
            _: tonic::Request<h3s_cri::v1::UpdateRuntimeConfigRequest>,
        ) -> std::result::Result<
            tonic::Response<h3s_cri::v1::UpdateRuntimeConfigResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented(""))
        }
        async fn status(
            &self,
            _: tonic::Request<h3s_cri::v1::StatusRequest>,
        ) -> std::result::Result<tonic::Response<h3s_cri::v1::StatusResponse>, tonic::Status>
        {
            Ok(tonic::Response::new(h3s_cri::v1::StatusResponse {
                status: Some(h3s_cri::v1::RuntimeStatus {
                    conditions: vec![
                        h3s_cri::v1::RuntimeCondition {
                            r#type: "RuntimeReady".into(),
                            status: true,
                            ..Default::default()
                        },
                        h3s_cri::v1::RuntimeCondition {
                            r#type: "NetworkReady".into(),
                            status: true,
                            ..Default::default()
                        },
                    ],
                }),
                ..Default::default()
            }))
        }
        async fn checkpoint_container(
            &self,
            _: tonic::Request<h3s_cri::v1::CheckpointContainerRequest>,
        ) -> std::result::Result<
            tonic::Response<h3s_cri::v1::CheckpointContainerResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented(""))
        }
        async fn list_metric_descriptors(
            &self,
            _: tonic::Request<h3s_cri::v1::ListMetricDescriptorsRequest>,
        ) -> std::result::Result<
            tonic::Response<h3s_cri::v1::ListMetricDescriptorsResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented(""))
        }
        async fn list_pod_sandbox_metrics(
            &self,
            _: tonic::Request<h3s_cri::v1::ListPodSandboxMetricsRequest>,
        ) -> std::result::Result<
            tonic::Response<h3s_cri::v1::ListPodSandboxMetricsResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented(""))
        }
        async fn runtime_config(
            &self,
            _: tonic::Request<h3s_cri::v1::RuntimeConfigRequest>,
        ) -> std::result::Result<tonic::Response<h3s_cri::v1::RuntimeConfigResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented(""))
        }
    }

    /// # Panics
    #[tokio::test]
    async fn observe_readiness_and_serve_h3s_cover_all_branches() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("cri.sock");
        let uds = tokio::net::UnixListener::bind(&sock).expect("uds");
        let stream = tokio_stream::wrappers::UnixListenerStream::new(uds);
        let srv = tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(
                    h3s_cri::v1::runtime_service_server::RuntimeServiceServer::new(ReadyCri),
                )
                .serve_with_incoming(stream),
        );
        let (pki, _ca) = test_pki_and_ca(dir.path());
        let mut agent = test_agent(dir.path(), None, client().expect("client")).expect("agent");
        agent.service_proxy_nft = Some(PathBuf::from("/nonexistent"));
        agent.tunnel_urls = vec!["https://127.0.0.1:9".into()];
        assert!(!agent.runtime_healthy().await);
        assert_eq!(agent.observe_readiness().await.reason, "RuntimeNotReady");
        let (listener, target) = agent.bind_kubelet_listener().await.expect("bind");
        let tls = pki.server_config().expect("tls");
        let resolver =
            h3s_certs::ReloadableServerCert::from_identity(pki.server()).expect("resolver");
        assert!(agent
            .serve_h3s(listener, tls, resolver, target)
            .await
            .is_err());
        let ep = format!("unix://{}", sock.display());
        agent.runtime = Some(Arc::new(
            runtime::Runtime::new(ep, dir.path().join("pki"), None, "runc".into()).expect("rt"),
        ));
        assert!(agent.runtime_healthy().await);
        assert_eq!(
            agent.observe_readiness().await.reason,
            "ServiceProxyNotReady"
        );
        agent.service_proxy_nft = None;
        assert_eq!(agent.observe_readiness().await.reason, "KubeletReady");
        srv.abort();
    }
    /// # Panics
    /// Panics when kubeconfig mode attempts native certificate renewal.
    #[tokio::test]
    async fn renew_client_cert_is_noop_in_kubeconfig_mode() {
        let dir = tempfile::tempdir().expect("tempdir");
        let client = Client::builder().build().expect("client");
        let mut agent = test_agent(dir.path(), None, client).expect("agent");
        agent.join_mode = JoinMode::Kubeconfig;
        let rotated = agent
            .renew_client_cert_if_expiring(time::Duration::days(400))
            .await
            .expect("kubeconfig noop");
        assert!(!rotated, "kubeconfig mode never calls /v1-h3s/renew");
    }
    /// # Panics
    /// Panics when renew_certs_once fails to rotate an expiring client identity.
    #[tokio::test]
    async fn renew_certs_once_rotates_client_identity() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (agent, _resolver, s1, s2, task) = renew_fixture(dir.path()).await;
        let pki = h3s_certs::ClusterPki::open_or_create(
            &dir.path().join("pki"),
            &["localhost".to_owned(), "127.0.0.1".to_owned()],
        )
        .expect("pki");
        let srv_resolver =
            h3s_certs::ReloadableServerCert::from_identity(pki.server()).expect("srv resolver");
        agent
            .renew_certs_once(&srv_resolver, time::Duration::days(400))
            .await;
        let raw = std::fs::read(agent.agent_dir.join("identity.json")).expect("read id");
        let after: Enrollment = serde_json::from_slice(&raw).expect("parse id");
        let cert = after.certificate_pem.expect("cert pem");
        let serial = Identity::from_pem(cert, after.private_key_pem)
            .expect("id")
            .serial_number()
            .expect("serial");
        assert_ne!(serial, s1, "client serial must rotate");
        assert_eq!(serial, s2, "client serial matches renewed cert");
        assert!(
            tokio::time::timeout(
                Duration::from_millis(50),
                agent.cert_renewal_loop(srv_resolver),
            )
            .await
            .is_err(),
            "cert_renewal_loop must stay pending waiting for its hourly tick"
        );
        task.abort();
    }

    /// # Panics
    fn write_test_enrollment(
        dir: &Path,
        endpoint: String,
        ca: &str,
        key: String,
        csr: String,
        cert: String,
    ) {
        let e = Enrollment {
            version: 1,
            _server: endpoint,
            node_name: "worker".to_owned(),
            ca_pem: ca.to_owned(),
            private_key_pem: key,
            csr_pem: csr,
            password: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
            certificate_pem: Some(cert),
        };
        private::write(
            &dir.join("identity.json"),
            &serde_json::to_vec(&e).expect("json"),
            false,
        )
        .expect("write");
    }
    /// # Panics
    async fn renew_fixture(
        dir: &Path,
    ) -> (
        Agent,
        h3s_certs::ReloadableClientCert,
        Vec<u8>,
        Vec<u8>,
        tokio::task::JoinHandle<()>,
    ) {
        let pki = h3s_certs::ClusterPki::open_or_create(
            &dir.join("pki"),
            &["localhost".to_owned(), "127.0.0.1".to_owned()],
        )
        .expect("pki");
        let agent_dir = dir.join("agent");
        private::directory(&agent_dir).expect("agent dir");
        let (key, csr) = h3s_certs::node_key_and_csr().expect("csr");
        let c1 = pki.sign_node_csr("worker", &csr).expect("c1");
        let c2 = pki.sign_node_csr("worker", &csr).expect("c2");
        let s1 = Identity::from_pem(c1.clone(), key.clone())
            .expect("i1")
            .serial_number()
            .expect("s1");
        let s2 = Identity::from_pem(c2.clone(), key.clone())
            .expect("i2")
            .serial_number()
            .expect("s2");
        let (endpoint, task) = spawn_tls_json_reply(
            &pki,
            200,
            serde_json::json!({"certificate_pem": c2}).to_string(),
        )
        .await;
        let (tls, client, resolver) =
            build_agent_tls(pki.ca_pem(), c1.clone(), key.clone(), "worker").expect("tls");
        let mut agent = test_agent(&agent_dir, Some(&endpoint), client).expect("agent");
        agent.ca_pem = pki.ca_pem().to_owned();
        agent.tunnel_tls = Arc::new(tls);
        agent.client_cert_resolver = Some(resolver.clone());
        write_test_enrollment(&agent_dir, endpoint, pki.ca_pem(), key, csr, c1);
        (agent, resolver, s1, s2, task)
    }

    /// # Panics
    /// Panics when native client renewal fails to persist or swap resolver state.
    #[tokio::test]
    async fn renew_client_cert_rotates_identity_and_resolver() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (agent, resolver, first_serial, expected_serial, task) =
            renew_fixture(dir.path()).await;
        assert!(
            !agent
                .renew_client_cert_if_expiring(time::Duration::days(1))
                .await
                .expect("fresh"),
            "fresh cert is skipped"
        );
        assert!(
            agent
                .renew_client_cert_if_expiring(time::Duration::days(400))
                .await
                .expect("rotate"),
            "expiring cert rotates"
        );
        let stored: Enrollment = serde_json::from_slice(
            &private::read(&agent.agent_dir.join("identity.json"), MAX_CA_BYTES_U64).expect("read"),
        )
        .expect("decode");
        let stored_id = Identity::from_pem(
            stored.certificate_pem.expect("stored cert"),
            stored.private_key_pem,
        )
        .expect("stored id");
        assert_eq!(stored_id.serial_number().expect("s"), expected_serial);
        assert_ne!(stored_id.serial_number().expect("s2"), first_serial);
        assert_eq!(
            resolver.current().cert.first().expect("leaf").as_ref(),
            stored_id.certificate_der().expect("der").as_ref(),
            "live resolver updated"
        );
        task.abort();
    }

    /// # Panics
    /// Panics when the dual CA fixture or bundle cannot be created.
    fn dual_ca_fixture(
        dir: &Path,
    ) -> (
        h3s_certs::ClusterPki,
        h3s_certs::ClusterPki,
        std::path::PathBuf,
    ) {
        let first = h3s_certs::ClusterPki::open_or_create(
            &dir.join("ca1"),
            &["localhost".into(), "127.0.0.1".into()],
        )
        .expect("first ca");
        let second = h3s_certs::ClusterPki::open_or_create(
            &dir.join("ca2"),
            &["localhost".into(), "127.0.0.1".into()],
        )
        .expect("second ca");
        let bundle = format!("{}{}", first.ca_pem(), second.ca_pem());
        let path = dir.join("ca.pem");
        std::fs::write(&path, &bundle).expect("write ca bundle");
        (first, second, path)
    }

    /// # Panics
    /// Panics when a multi-PEM CA bundle does not trust both server CAs.
    #[tokio::test]
    async fn multi_pem_ca_bundle_builds_reqwest_client_trusting_both_cas() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (first, second, path) = dual_ca_fixture(dir.path());
        let (ca, certs) = load_ca_and_cert(&path).expect("load ca bundle");
        assert_eq!(ca, format!("{}{}", first.ca_pem(), second.ca_pem()));
        assert_eq!(certs.len(), 2);
        let client = builder().tls_certs_only(certs).build().expect("client");
        let (url1, task1) = spawn_tls_json_reply(&first, 200, "{}".into()).await;
        let (url2, task2) = spawn_tls_json_reply(&second, 200, "{}".into()).await;
        assert_eq!(
            client
                .get(url1)
                .send()
                .await
                .expect("ca1 request")
                .status()
                .as_u16(),
            200
        );
        assert_eq!(
            client
                .get(url2)
                .send()
                .await
                .expect("ca2 request")
                .status()
                .as_u16(),
            200
        );
        task1.abort();
        task2.abort();
        let bad = dir.path().join("bad-ca.pem");
        std::fs::write(&bad, "not a certificate").expect("write bad ca");
        assert!(load_ca_and_cert(&bad).is_err());
    }

    /// # Panics
    async fn spawn_tls_json_reply(
        pki: &h3s_certs::ClusterPki,
        code: u16,
        body: String,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(pki.server_config().expect("tls")));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            if let Ok((tcp, _)) = listener.accept().await {
                if let Ok(mut sock) = acceptor.accept(tcp).await {
                    let mut buf = [0u8; 2048];
                    drop(sock.read(&mut buf).await);
                    let resp = format!(
                        "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    drop(sock.write_all(resp.as_bytes()).await);
                    drop(sock.shutdown().await);
                }
            }
        });
        (format!("https://{addr}"), task)
    }
}
