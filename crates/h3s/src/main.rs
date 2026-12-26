//! Hedronetes (`h3s`) multicall binary.
//!
//! Persistent control plane and native server/worker agent composition.

use clap::{Args, Parser, Subcommand, ValueEnum};
use rustls::pki_types::pem::PemObject;
use std::sync::atomic::{AtomicU64, Ordering};

mod agent_servers;
mod leader;
mod runtime_inspect;

const LONG_VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    "\nKubernetes 1.34\nyouki 0.7.0-h3s.1\ncontainerd 2.3.5"
);
const DEFAULT_CONFIG: &str = "/etc/hedronetes/config.yaml";
const ADMIN_PORT_OFFSET: u16 = 1;
/// Revisions of MVCC history kept behind the head; see `Storage::maintain`.
const GC_WINDOW: h3s_storage::ResourceVersion = 1024;
const GC_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);
static SUPERVISOR_RESTARTS: AtomicU64 = AtomicU64::new(0);

/// Hedronetes (h3s) — Kubernetes-compatible cluster distribution in one binary.
#[derive(Debug, Parser)]
#[command(
    name = "h3s",
    version,
    long_version = LONG_VERSION,
    about = "Hedronetes (h3s): Kubernetes-compatible cluster distribution in one Rust binary",
    long_about = "k3s, written in Rust, without embedding a Go control plane.\n\n\
         The server includes a native local agent unless --disable-agent is set. \
         An explicit local CRI endpoint enables Pod reconciliation on servers and workers.",
    multicall = true,
    subcommand_required = true,
    arg_required_else_help = true,
    subcommand_value_name = "COMMAND",
    subcommand_help_heading = "Commands",
    propagate_version = true
)]
enum Multicall {
    /// Hedronetes (h3s): Kubernetes-compatible cluster distribution in one Rust binary
    H3s(H3sCli),
    /// Start the control plane + datastore + supervisor (embedded agent unless disabled).
    Server(ServerArgs),
    /// Enroll a worker, reconcile assigned Pods through configured CRI, and maintain Node/Lease status.
    Agent(AgentArgs),
    /// Inspect the configured local CRI v1 runtime without changing workloads.
    RuntimeInfo(RuntimeArgs),
}

#[derive(Debug, Parser)]
#[command(
    name = "h3s",
    version,
    long_version = LONG_VERSION,
    about = "Hedronetes (h3s): Kubernetes-compatible cluster distribution in one Rust binary",
    arg_required_else_help = true,
    subcommand_value_name = "COMMAND",
    subcommand_help_heading = "Commands",
    propagate_version = true
)]
struct H3sCli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start the control plane + datastore + supervisor (embedded agent unless disabled).
    Server(ServerArgs),
    /// Enroll a worker, reconcile assigned Pods through configured CRI, and maintain Node/Lease status.
    Agent(AgentArgs),
    /// Inspect the configured local CRI v1 runtime without changing workloads.
    RuntimeInfo(RuntimeArgs),
    /// Rotate the server join token offline.
    Token(TokenArgs),
    /// Copy the durable registry and server identity offline.
    Backup(BackupArgs),
    /// Restore a durable registry and server identity offline.
    Restore(RestoreArgs),
}
#[derive(Debug, Args)]
struct TokenArgs {
    #[command(subcommand)]
    command: TokenCommand,
}
#[derive(Debug, Subcommand)]
enum TokenCommand {
    /// Replace server/node-token with one new token.
    Rotate(DurabilityArgs),
}
#[derive(Debug, Args)]
struct DurabilityArgs {
    #[arg(long)]
    data_dir: std::path::PathBuf,
}
#[derive(Debug, Args)]
struct BackupArgs {
    #[arg(long)]
    data_dir: std::path::PathBuf,
    #[arg(long)]
    output: std::path::PathBuf,
}
#[derive(Debug, Args)]
struct RestoreArgs {
    #[arg(long)]
    data_dir: std::path::PathBuf,
    #[arg(long)]
    from: std::path::PathBuf,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum LogFormat {
    Text,
    Json,
}

fn parse_store(value: &str) -> Result<String, String> {
    match value {
        "sqlite" | "memory" | "postgres" => Ok(value.to_owned()),
        other => Err(format!(
            "--store={other} is not implemented; supported backends are sqlite (default), memory and postgres"
        )),
    }
}

/// Server configuration; runtime data is isolated from companion stores.
#[derive(Debug, Args)]
struct ServerArgs {
    /// Read flat or server-scoped YAML before applying command-line overrides.
    #[arg(long, value_name = "FILE")]
    _config: Option<std::path::PathBuf>,
    /// Registry backend for this single-server process.
    #[arg(long, default_value = h3s_storage::SqliteStore::DEFAULT_BACKEND, value_parser = parse_store)]
    store: String,
    /// Seal Secret payloads at rest through Geode custody.
    #[arg(long)]
    secrets_encryption: bool,
    /// Required PostgreSQL registry URL when --store=postgres.
    #[arg(long)]
    datastore_endpoint: Option<String>,
    /// CA certificate file for PostgreSQL TLS verification modes.
    #[arg(long)]
    datastore_ca_file: Option<std::path::PathBuf>,
    /// Human-readable text or one-JSON-object-per-line logs.
    #[arg(long, value_enum, default_value = "text")]
    log_format: LogFormat,
    #[arg(long, default_value = "/var/lib/hedronetes")]
    data_dir: std::path::PathBuf,
    #[arg(long, default_value = "0.0.0.0")]
    bind_address: std::net::IpAddr,
    #[arg(long, default_value_t = 6443)]
    https_listen_port: u16,
    /// Plain HTTP supervisor endpoint; zero asks the kernel for a free port.
    #[arg(long)]
    observability_port: Option<u16>,
    /// Extra serving certificate names; repeat or separate with commas.
    #[arg(long, value_delimiter = ',')]
    tls_san: Vec<String>,
    /// Shared cluster PKI directory; defaults to <data-dir>/server/tls.
    #[arg(long)]
    pki_dir: Option<std::path::PathBuf>,
    #[arg(long, default_value = "/etc/hedronetes/h3s.yaml")]
    write_kubeconfig: std::path::PathBuf,
    /// Private IPv4 Pod network, disjoint from the Service range.
    #[arg(long, default_value = "10.42.0.0/16")]
    cluster_cidr: String,
    /// Each node receives one immutable subnet of the Pod network.
    #[arg(long, default_value_t = 24)]
    node_cidr_mask_size: u8,
    /// Maximum supervisor node connections (1..=192).
    #[arg(long, default_value_t = 64, value_parser = clap::value_parser!(u16).range(1..=192))]
    max_nodes: u16,
    /// Run the control plane without registering or running a local agent.
    #[arg(long)]
    disable_agent: bool,
    /// Turn off shipped add-ons: --disable=traefik,servicelb. Both are on
    /// unless named here.
    #[arg(long, value_delimiter = ',')]
    disable: Vec<String>,
    /// HTTP port the Traefik gateway serves Ingress traffic on; zero asks
    /// the kernel for a free port, preventing concurrent servers colliding.
    #[arg(long, default_value_t = 0)]
    traefik_http_port: u16,
    /// Local node name; defaults to the lowercase system hostname.
    #[arg(long)]
    node_name: Option<String>,
    /// Reachable local node IP; defaults to a concrete bind IP or route-selected IPv4.
    #[arg(long)]
    node_ip: Option<std::net::IpAddr>,
    /// Private loopback kubelet listener; never binds a reachable interface.
    #[arg(long,default_value_t=10250,value_parser=clap::value_parser!(u16).range(1..))]
    kubelet_port: u16,
    /// Use an operator-configured local CRI v1 runtime for assigned Pods.
    #[arg(long)]
    container_runtime_endpoint: Option<String>,
    /// CRI runtime handler used when a Pod does not select a RuntimeClass.
    #[arg(long, default_value = h3s_kubelet::runtime_class::DEFAULT_RUNTIME_HANDLER, value_parser = runtime_inspect::parse_handler)]
    default_runtime_handler: String,
    /// Enable the native Service proxy with this absolute nft helper path.
    #[arg(long)]
    service_proxy_nft: Option<std::path::PathBuf>,
    /// IPv4 DNS Service address used by ClusterFirst Pods on this node.
    #[arg(long)]
    cluster_dns: Option<std::net::Ipv4Addr>,
    /// DNS suffix shared by the cluster's DNS server and all nodes.
    #[arg(long, default_value = "cluster.local")]
    cluster_domain: String,
    /// Shared enrollment token; prefer --token-file over a command-line value.
    #[arg(
        long,
        env = "H3S_TOKEN",
        hide_env_values = true,
        conflicts_with = "token_file"
    )]
    token: Option<h3s_auth::bootstrap::Token>,
    #[arg(long)]
    token_file: Option<std::path::PathBuf>,
}

impl ServerArgs {
    fn pki_directory(&self, server_dir: &std::path::Path) -> std::path::PathBuf {
        self.pki_dir
            .clone()
            .unwrap_or_else(|| server_dir.join("tls"))
    }

    fn agent_config(
        &self,
        endpoint: String,
        ca_file: std::path::PathBuf,
        node: (String, std::net::IpAddr),
        token: String,
        cluster_dns: Option<h3s_kubelet::ClusterDns>,
    ) -> h3s_kubelet::Config {
        let (node_name, node_ip) = node;
        h3s_kubelet::Config {
            servers: vec![endpoint],
            ca_file,
            node_name,
            node_ip,
            data_dir: self.data_dir.clone(),
            token: Some(token),
            kubelet_port: self.kubelet_port,
            runtime_endpoint: self.container_runtime_endpoint.clone(),
            default_runtime_handler: self.default_runtime_handler.clone(),
            service_proxy_nft: self.service_proxy_nft.clone(),
            cluster_dns,
            join_mode: h3s_kubelet::JoinMode::H3s,
            kubeconfig: None,
            node_labels: Default::default(),
            token_audience: None,
        }
    }
}

/// Native worker enrollment and lifecycle; runtime readiness is explicit.
#[derive(Debug, Args)]
struct AgentArgs {
    /// Read flat or agent-scoped YAML before applying command-line overrides.
    #[arg(long, value_name = "FILE")]
    _config: Option<std::path::PathBuf>,
    /// Human-readable text or one-JSON-object-per-line logs.
    #[arg(long, value_enum, default_value = "text")]
    log_format: LogFormat,
    /// Enable the native Service proxy with this absolute nft helper path.
    #[arg(long)]
    service_proxy_nft: Option<std::path::PathBuf>,
    /// IPv4 DNS Service address used by ClusterFirst Pods on this node.
    #[arg(long)]
    cluster_dns: Option<std::net::Ipv4Addr>,
    /// DNS suffix shared by the cluster's DNS server and all nodes.
    #[arg(long, default_value = "cluster.local")]
    cluster_domain: String,
    /// Private loopback kubelet listener; never binds a reachable interface.
    #[arg(long,default_value_t=10250,value_parser=clap::value_parser!(u16).range(1..))]
    kubelet_port: u16,
    /// Use an operator-configured local CRI v1 runtime for assigned Pods.
    #[arg(long)]
    container_runtime_endpoint: Option<String>,
    /// CRI runtime handler used when a Pod does not select a RuntimeClass.
    #[arg(long, default_value = h3s_kubelet::runtime_class::DEFAULT_RUNTIME_HANDLER, value_parser = runtime_inspect::parse_handler)]
    default_runtime_handler: String,
    /// Private kubeconfig for stock Kubernetes/GKE join; conflicts with h3s flags.
    #[arg(long, value_name = "PATH")]
    kubeconfig: Option<std::path::PathBuf>,
    /// One or more HTTPS server origins; repeat or comma-separate.
    #[arg(
        long,
        value_delimiter = ',',
        required_unless_present = "kubeconfig",
        conflicts_with = "kubeconfig"
    )]
    server: Vec<String>,
    /// Trusted CA. Omit only with a secure token-file that authenticates a fetched CA.
    #[arg(long, conflicts_with = "kubeconfig")]
    server_ca_file: Option<std::path::PathBuf>,
    #[arg(long)]
    node_name: String,
    #[arg(long)]
    node_ip: std::net::IpAddr,
    #[arg(long, default_value = "/var/lib/hedronetes")]
    data_dir: std::path::PathBuf,
    #[arg(
        long,
        env = "H3S_TOKEN",
        hide_env_values = true,
        conflicts_with_all = ["token_file", "kubeconfig"]
    )]
    token: Option<h3s_auth::bootstrap::Token>,
    #[arg(long, conflicts_with = "kubeconfig")]
    token_file: Option<std::path::PathBuf>,
    /// Kubelet-allowed node labels as key=value; repeat or comma-separate.
    #[arg(long, value_delimiter = ',', value_name = "KEY=VALUE")]
    node_labels: Vec<String>,
    /// Explicit TokenRequest audience; omit to use the API server default.
    #[arg(long)]
    token_audience: Option<String>,
}

#[derive(Debug, Args)]
struct RuntimeArgs {
    /// Human-readable text or one-JSON-object-per-line logs.
    #[arg(long, value_enum, default_value = "text")]
    log_format: LogFormat,
    #[arg(
        long,
        default_value = "unix:///run/hedronetes/containerd/containerd.sock"
    )]
    container_runtime_endpoint: String,
}
async fn runtime_info(args: RuntimeArgs) -> RunResult {
    let cri = h3s_cri::Cri::connect(&args.container_runtime_endpoint).await?;
    let status = cri
        .runtime()
        .status(h3s_cri::v1::StatusRequest { verbose: false })
        .await
        .map_err(h3s_cri::Error::from)?
        .into_inner();
    println!("{}", runtime_inspect::summary(cri.version(), &status)?);
    Ok(())
}

fn command_name(args: &[std::ffi::OsString]) -> Option<(usize, String)> {
    let direct = std::path::Path::new(args.first()?)
        .file_name()?
        .to_str()?
        .to_owned();
    if matches!(direct.as_str(), "server" | "agent") {
        return Some((0, direct));
    }
    let command = args.get(1)?.to_str()?;
    matches!(command, "server" | "agent").then(|| (1, command.to_owned()))
}

fn option_name(value: &str) -> Option<&str> {
    value
        .strip_prefix("--")
        .filter(|name| !name.is_empty())
        .map(|name| name.split('=').next().expect("nonempty option"))
}

fn unquote_config(value: &str) -> Result<String, String> {
    let value = value.trim();
    if value.len() >= 2
        && ((value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\'')))
    {
        return Ok(value[1..value.len() - 1].to_owned());
    }
    if value.contains(['"', '\'']) {
        return Err("config has unmatched quote".into());
    }
    Ok(value.to_owned())
}

fn config_values(value: &str) -> Result<Vec<String>, String> {
    let value = value.trim();
    if let Some(inner) = value.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
        if inner.trim().is_empty() {
            return Ok(Vec::new());
        }
        return inner.split(',').map(unquote_config).collect();
    }
    Ok(vec![unquote_config(value)?])
}

fn allowed_config(command: &str, key: &str) -> bool {
    const COMMON: &str = "config data-dir node-name node-ip kubelet-port container-runtime-endpoint default-runtime-handler service-proxy-nft cluster-dns cluster-domain token token-file log-format";
    if COMMON.split_whitespace().any(|name| name == key) {
        return true;
    }
    let allowed = match command {
        "server" => "store bind-address https-listen-port observability-port tls-san pki-dir write-kubeconfig cluster-cidr node-cidr-mask-size disable-agent datastore-endpoint datastore-ca-file disable traefik-http-port max-nodes",
        "agent" => "kubeconfig server server-ca-file node-labels token-audience",
        _ => "",
    };
    allowed.split_whitespace().any(|name| name == key)
}

fn read_config(
    path: &std::path::Path,
    command: &str,
) -> Result<Vec<(String, Vec<String>)>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("config {}: {error}", path.display()))?;
    let mut selected = None::<String>;
    let mut values = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        if raw.contains('\t') {
            return Err(format!("config line {}: tabs are not supported", index + 1));
        }
        let indent = raw.len() - raw.trim_start_matches(' ').len();
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line
            .split_once(" #")
            .map_or(line, |(value, _)| value.trim_end());
        let (raw_key, raw_value) = line
            .split_once(':')
            .ok_or_else(|| format!("config line {}: expected key: value", index + 1))?;
        let key = raw_key.trim().replace('_', "-");
        let value = raw_value.trim();
        if indent == 0 && value.is_empty() && matches!(key.as_str(), "server" | "agent") {
            selected = Some(key);
            continue;
        }
        let applies = indent == 0 || selected.as_deref() == Some(command);
        if !applies {
            continue;
        }
        if !allowed_config(command, &key) {
            return Err(format!(
                "config line {}: unsupported {command} key {key}",
                index + 1
            ));
        }
        values.push((key, config_values(value)?));
    }
    Ok(values)
}

fn configured_args<I, T>(args: I) -> Result<Vec<std::ffi::OsString>, String>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString>,
{
    let mut args: Vec<std::ffi::OsString> = args.into_iter().map(Into::into).collect();
    let Some((command_index, command)) = command_name(&args).map(|(i, c)| (i, c.to_owned())) else {
        return Ok(args);
    };
    let mut explicit = None::<std::path::PathBuf>;
    let mut present = std::collections::BTreeSet::new();
    let mut iter = args.iter().skip(command_index + 1);
    while let Some(value) = iter.next() {
        let value = value.to_string_lossy();
        if let Some(name) = option_name(&value) {
            present.insert(name.to_owned());
            if name == "config" {
                explicit = if let Some((_, path)) = value.split_once('=') {
                    Some(path.into())
                } else {
                    iter.next().map(std::path::PathBuf::from)
                };
            }
        }
    }
    let path = explicit.unwrap_or_else(|| DEFAULT_CONFIG.into());
    if !path
        .try_exists()
        .map_err(|error| format!("config {}: {error}", path.display()))?
    {
        return Ok(args);
    }
    let mut injected = Vec::<std::ffi::OsString>::new();
    for (key, values) in read_config(&path, &command)? {
        if key == "config" || present.contains(&key) {
            continue;
        }
        if key == "disable-agent" {
            match values.as_slice() {
                [value] if value == "true" => injected.push("--disable-agent".into()),
                [value] if value == "false" => {}
                _ => return Err("config disable-agent must be true or false".into()),
            }
            continue;
        }
        for value in values {
            injected.push(format!("--{key}").into());
            injected.push(value.into());
        }
    }
    args.splice(command_index + 1..command_index + 1, injected);
    Ok(args)
}

fn init_tracing(format: LogFormat) {
    use tracing_subscriber::prelude::*;
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let result = match format {
        LogFormat::Text => tracing_subscriber::registry()
            .with(filter)
            .with(tracing_subscriber::fmt::layer().with_target(false))
            .try_init(),
        LogFormat::Json => tracing_subscriber::registry()
            .with(filter)
            .with(tracing_subscriber::fmt::layer().json().with_target(false))
            .try_init(),
    };
    let _ = result;
}

fn command_log_format(command: &Multicall) -> LogFormat {
    match command {
        Multicall::H3s(H3sCli {
            command: Command::Server(args),
        })
        | Multicall::Server(args) => args.log_format,
        Multicall::H3s(H3sCli {
            command: Command::Agent(args),
        })
        | Multicall::Agent(args) => args.log_format,
        Multicall::H3s(H3sCli {
            command: Command::RuntimeInfo(args),
        })
        | Multicall::RuntimeInfo(args) => args.log_format,
        Multicall::H3s(H3sCli {
            command: Command::Token(_) | Command::Backup(_) | Command::Restore(_),
        }) => LogFormat::Text,
    }
}

fn install_rustls_provider() {
    // rustls 0.23 default crypto is aws-lc-rs. OpenSSL is not a default feature.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

type RunResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

fn input_error(message: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, message.into())
}

fn postgres_endpoint<'a>(
    store: &str,
    endpoint: Option<&'a str>,
) -> Result<Option<&'a str>, std::io::Error> {
    if store != "postgres" {
        return Ok(None);
    }
    let endpoint = endpoint.ok_or_else(|| {
        input_error("--store=postgres requires --datastore-endpoint=postgres://...")
    })?;
    if !endpoint.starts_with("postgres://") {
        return Err(input_error(
            "--store=postgres requires a postgres:// --datastore-endpoint",
        ));
    }
    Ok(Some(endpoint))
}

fn postgres_secrets_dir(endpoint: &str) -> std::path::PathBuf {
    std::env::temp_dir()
        .join("h3s-postgres-secrets")
        .join(hex_digest(endpoint))
}

fn hex_digest(value: &str) -> String {
    use std::fmt::Write;
    h3s_auth::bootstrap::digest(value)
        .iter()
        .fold(String::with_capacity(64), |mut output, byte| {
            write!(&mut output, "{byte:02x}").expect("write to String");
            output
        })
}

fn secure_token(ca_pem: &str, secret: &str) -> String {
    format!("K10{}::{secret}", hex_digest(ca_pem))
}

fn secure_token_ca_hash(token: &str) -> Option<&str> {
    let (hash, secret) = token.strip_prefix("K10")?.split_once("::")?;
    (hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()) && !secret.is_empty())
        .then_some(hash)
}

fn server_authority(server: &str) -> Result<(String, u16), std::io::Error> {
    let authority = server
        .strip_prefix("https://")
        .ok_or_else(|| input_error("--server must use https://"))?;
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    if authority.is_empty() || authority.contains(['/', '?', '#', '@']) {
        return Err(input_error(
            "--server must be an HTTPS origin without path, query, fragment or userinfo",
        ));
    }
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, port) = bracketed
            .split_once("]:")
            .ok_or_else(|| input_error("IPv6 --server requires [address]:port"))?;
        return Ok((
            host.to_owned(),
            port.parse()
                .map_err(|_| input_error("invalid --server port"))?,
        ));
    }
    let (host, port) = authority
        .rsplit_once(':')
        .ok_or_else(|| input_error("--server requires an explicit port"))?;
    if host.is_empty() || host.contains(':') {
        return Err(input_error("invalid --server host"));
    }
    Ok((
        host.to_owned(),
        port.parse()
            .map_err(|_| input_error("invalid --server port"))?,
    ))
}

#[derive(Debug)]
struct BootstrapVerifier;
impl rustls::client::danger::ServerCertVerifier for BootstrapVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn fetch_server_ca_blocking(
    server: &str,
    token: &str,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    use std::io::{Read, Write};
    let expected = secure_token_ca_hash(token).ok_or_else(|| {
        input_error("CA fetch requires a secure token-file generated by h3s server")
    })?;
    let (host, port) = server_authority(server)?;
    let tcp = std::net::TcpStream::connect((host.as_str(), port))?;
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
    tcp.set_write_timeout(Some(std::time::Duration::from_secs(10)))?;
    let server_name = rustls::pki_types::ServerName::try_from(host.clone())
        .map_err(|_| input_error("invalid --server TLS name"))?;
    let config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(BootstrapVerifier))
        .with_no_client_auth();
    let connection = rustls::ClientConnection::new(std::sync::Arc::new(config), server_name)?;
    let mut tls = rustls::StreamOwned::new(connection, tcp);
    write!(
        tls,
        "GET /v1-h3s/server/cacerts HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\nAccept: application/x-pem-file\r\n\r\n"
    )?;
    tls.flush()?;
    let mut response = Vec::new();
    tls.take(1024 * 1024 + 8192).read_to_end(&mut response)?;
    let header_end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| input_error("CA endpoint returned an invalid HTTP response"))?;
    let headers = std::str::from_utf8(&response[..header_end])?;
    if !headers
        .lines()
        .next()
        .is_some_and(|line| line.contains(" 200 "))
    {
        return Err(input_error("CA endpoint did not return HTTP 200").into());
    }
    let body = &response[header_end + 4..];
    if body.is_empty() || body.len() > 1024 * 1024 {
        return Err(input_error("CA endpoint returned an empty or oversized certificate").into());
    }
    let ca = std::str::from_utf8(body)?.to_owned();
    if hex_digest(&ca) != expected {
        return Err(input_error("fetched CA does not match the secure token-file hash").into());
    }
    rustls::pki_types::CertificateDer::from_pem_slice(ca.as_bytes())
        .map_err(|_| input_error("CA endpoint returned invalid PEM"))?;
    Ok(ca)
}

async fn fetch_server_ca(
    server: &str,
    data_dir: &std::path::Path,
    token: &str,
) -> Result<std::path::PathBuf, Box<dyn std::error::Error + Send + Sync>> {
    let server = server.to_owned();
    let token = token.to_owned();
    let ca = tokio::task::spawn_blocking(move || fetch_server_ca_blocking(&server, &token))
        .await
        .map_err(|_| input_error("CA fetch task failed"))??;
    let directory = data_dir.join("agent");
    h3s_certs::private::directory(&directory)?;
    let path = directory.join("server-ca.crt");
    if path.try_exists()? {
        if h3s_certs::private::read(&path, 1024 * 1024)? != ca.as_bytes() {
            return Err(input_error("fetched CA differs from the persisted agent CA").into());
        }
    } else {
        h3s_certs::private::write(&path, ca.as_bytes(), false)?;
    }
    Ok(path)
}

fn metric_text(snapshot: h3s_apiserver::Snapshot) -> String {
    format!(
        concat!(
            "# TYPE h3s_apiserver_requests_total counter\n",
            "h3s_apiserver_requests_total {}\n",
            "# TYPE h3s_store_revision gauge\n",
            "h3s_store_revision {}\n",
            "# TYPE h3s_watchers gauge\n",
            "h3s_watchers {}\n",
            "# TYPE h3s_scheduler_binds_total counter\n",
            "h3s_scheduler_binds_total {}\n",
            "# TYPE h3s_proxy_apply_total counter\n",
            "h3s_proxy_apply_total {}\n",
            "# TYPE h3s_supervisor_restarts_total counter\n",
            "h3s_supervisor_restarts_total {}\n"
        ),
        snapshot.requests,
        snapshot.store_revision,
        snapshot.watches,
        h3s_scheduler::binds(),
        h3s_proxy::applies(),
        SUPERVISOR_RESTARTS.load(Ordering::Relaxed),
    )
}

async fn observe_connection(
    mut stream: tokio::net::TcpStream,
    api: h3s_apiserver::Api,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut request = Vec::with_capacity(1024);
    loop {
        if request.len() >= 8192 {
            return Err(input_error("observability request headers exceed 8 KiB").into());
        }
        let mut chunk = [0_u8; 1024];
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Ok(());
        }
        request.extend_from_slice(&chunk[..read]);
        if request.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    let line = std::str::from_utf8(&request)?
        .lines()
        .next()
        .ok_or_else(|| input_error("empty observability request"))?;
    let (status, content_type, body) = match line {
        "GET /livez HTTP/1.1" | "GET /readyz HTTP/1.1" => {
            ("200 OK", "text/plain; charset=utf-8", "ok\n".to_owned())
        }
        "GET /metrics HTTP/1.1" => match api.snapshot().await {
            Ok(snapshot) => (
                "200 OK",
                "text/plain; version=0.0.4; charset=utf-8",
                metric_text(snapshot),
            ),
            Err(error) => (
                "503 Service Unavailable",
                "text/plain; charset=utf-8",
                format!("metrics unavailable: {error}\n"),
            ),
        },
        _ => (
            "404 Not Found",
            "text/plain; charset=utf-8",
            "not found\n".to_owned(),
        ),
    };
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.shutdown().await?;
    Ok(())
}

async fn serve_observability(
    listener: tokio::net::TcpListener,
    api: h3s_apiserver::Api,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    loop {
        let (stream, _) = listener.accept().await?;
        let api = api.clone();
        tokio::spawn(async move {
            if let Err(error) = observe_connection(stream, api).await {
                tracing::warn!(%error, "observability request failed");
            }
        });
    }
}

fn local_node(
    args: &ServerArgs,
) -> Result<Option<(String, std::net::IpAddr)>, Box<dyn std::error::Error + Send + Sync>> {
    if args.disable_agent {
        return Ok(None);
    }
    let name = match &args.node_name {
        Some(name) => name.clone(),
        None => hostname::get()?
            .into_string()
            .map_err(|_| "hostname is not UTF-8; set --node-name")?
            .to_lowercase(),
    };
    if !h3s_api::valid_node_name(&name) {
        return Err("invalid local node name; set --node-name to a lowercase DNS name".into());
    }
    let ip = match args.node_ip {
        Some(ip) => ip,
        None if !args.bind_address.is_unspecified() && !args.bind_address.is_loopback() => {
            args.bind_address
        }
        None => {
            // UDP connect asks the kernel for its route's source address. No
            // datagram is sent, and the documentation-only destination need
            // not respond. Explicit --node-ip is required on ambiguous hosts.
            let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
            socket
                .connect("192.0.2.1:9")
                .map_err(|_| "cannot select a local node IP; set --node-ip")?;
            socket.local_addr()?.ip()
        }
    };
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return Err("local node IP must identify its reachable node interface".into());
    }
    Ok(Some((name, ip)))
}

/// Validate the `--disable` list. Only shipped add-ons may be turned off.
fn parse_addons(disabled: &[String]) -> std::result::Result<(bool, bool), String> {
    let mut traefik = true;
    let mut servicelb = true;
    for name in disabled {
        match name.as_str() {
            "traefik" => traefik = false,
            "servicelb" => servicelb = false,
            other => {
                return Err(format!(
                    "unknown add-on {other:?} in --disable; supported: traefik, servicelb"
                ))
            }
        }
    }
    Ok((traefik, servicelb))
}

/// Run `maintain` every `period`. A failed pass is logged and the next one
/// still runs; nothing here can stop the API.
async fn maintain_forever(
    store: std::sync::Arc<dyn h3s_storage::Storage>,
    window: h3s_storage::ResourceVersion,
    period: std::time::Duration,
) {
    let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        match store.maintain(window).await {
            Ok(leases) if leases > 0 => tracing::info!(leases, "h3s store maintenance"),
            Ok(_) => {}
            Err(error) => tracing::warn!(%error, "h3s store maintenance failed"),
        }
    }
}

async fn run_server(args: ServerArgs) -> RunResult {
    let node = local_node(&args)?;
    let cluster_dns = resolve_cluster_dns(args.cluster_dns, false, &args.cluster_domain)?;
    let server_dir = args.data_dir.join("server");
    let mut sans = vec![
        "localhost".into(),
        "127.0.0.1".into(),
        "kubernetes".into(),
        "kubernetes.default".into(),
        "kubernetes.default.svc".into(),
        "kubernetes.default.svc.cluster.local".into(),
        "10.43.0.1".into(),
    ];
    if cluster_dns.is_some() {
        sans.push(format!("kubernetes.default.svc.{}", args.cluster_domain));
    }
    if !args.bind_address.is_unspecified() {
        sans.push(args.bind_address.to_string());
    }
    if args.bind_address.is_ipv6() {
        sans.push("::1".into());
    }
    sans.extend(args.tls_san.clone());
    sans.sort();
    sans.dedup();
    let tls_dir = args.pki_directory(&server_dir);
    h3s_certs::ClusterPki::renew_serving_certificate_if_expiring(&tls_dir, &sans)?;
    let pki = std::sync::Arc::new(h3s_certs::ClusterPki::open_or_create(&tls_dir, &sans)?);
    let token = read_token(
        args.token.as_ref(),
        args.token_file.as_deref(),
        Some((&server_dir, pki.ca_pem())),
    )?
    .expect("server token generated");
    let ca_file = server_dir.join("ca.crt");
    ensure_ca_export(&ca_file, pki.ca_pem())?;
    ensure_ca_export(&tls_dir.join("ca.crt"), pki.ca_pem())?;
    let db_dir = server_dir.join("db");
    let _registry_lock = if args.store == h3s_storage::SqliteStore::DEFAULT_BACKEND {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&db_dir)?;
        let metadata = std::fs::symlink_metadata(&db_dir)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err("registry directory must not be a symlink".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err("registry directory requires mode 0700".into());
            }
        }
        Some(
            h3s_certs::private::exclusive_process_lock(&db_dir.join(".registry.lock")).map_err(
                |error| {
                    format!(
                        "registry {} is locked by another h3s server: {error}",
                        db_dir.display()
                    )
                },
            )?,
        )
    } else {
        None
    };
    let postgres_endpoint = postgres_endpoint(&args.store, args.datastore_endpoint.as_deref())?;
    let secrets_dir = postgres_endpoint
        .map(postgres_secrets_dir)
        .unwrap_or_else(|| server_dir.join("secrets"));
    let geode = if args.secrets_encryption {
        let mut candidates: Vec<std::path::PathBuf> = Vec::new();
        if let Some(paths) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&paths) {
                candidates.push(dir.join("geode"));
            }
        }
        if let Some(home) = std::env::var_os("HOME") {
            candidates.push(std::path::PathBuf::from(home).join(".cargo/bin/geode"));
        }
        let binary = candidates
            .into_iter()
            .find(|path| path.is_file())
            .ok_or_else(|| input_error("--secrets-encryption requires the geode binary on PATH"))?;
        Some(h3s_storage::GeodeSealer::create(binary, secrets_dir)?)
    } else {
        None
    };
    let store: std::sync::Arc<dyn h3s_storage::Storage> = match args.store.as_str() {
        "postgres" => {
            let endpoint =
                postgres_endpoint.expect("postgres endpoint validated before opening store");
            let store = h3s_storage::PostgresStore::open_with_tls(
                endpoint,
                args.datastore_ca_file.as_deref(),
            )
            .await?;
            match geode {
                Some(sealer) => std::sync::Arc::new(store.with_secrets_sealer(sealer)),
                None => std::sync::Arc::new(store),
            }
        }
        "sqlite" | "memory" => {
            let store =
                h3s_storage::SqliteStore::open_backend(&args.store, db_dir.join("h3s.db")).await?;
            match geode {
                Some(sealer) => std::sync::Arc::new(store.with_secrets_sealer(sealer)),
                None => std::sync::Arc::new(store),
            }
        }
        _ => unreachable!("clap store parser admits only supported backends"),
    };
    // Bound the MVCC log before the API serves. A store error fails start.
    store.maintain(GC_WINDOW).await?;
    let api = h3s_apiserver::Api::new(store.clone())
        .await?
        .with_max_nodes(usize::from(args.max_nodes))
        .with_node_cidrs(&args.cluster_cidr, args.node_cidr_mask_size)
        .await?
        .with_bootstrap(pki.clone(), &token)?;
    let listener =
        tokio::net::TcpListener::bind((args.bind_address, args.https_listen_port)).await?;
    let local = listener.local_addr()?;
    let admin_port = match args.observability_port {
        Some(port) => port,
        None => local
            .port()
            .checked_add(ADMIN_PORT_OFFSET)
            .ok_or_else(|| input_error("HTTPS listen port leaves no observability port"))?,
    };
    let observe_listener = tokio::net::TcpListener::bind((args.bind_address, admin_port)).await?;
    let observe_local = observe_listener.local_addr()?;
    let connect_ip = if args.bind_address.is_unspecified() {
        if args.bind_address.is_ipv6() {
            std::net::Ipv6Addr::LOCALHOST.into()
        } else {
            std::net::Ipv4Addr::LOCALHOST.into()
        }
    } else {
        args.bind_address
    };
    let endpoint = format!(
        "https://{}",
        std::net::SocketAddr::new(connect_ip, local.port())
    );
    let (traefik_on, servicelb_on) =
        parse_addons(&args.disable).map_err(|message| input_error(&message))?;
    let config = pki.kubeconfig(&endpoint, pki.admin())?;
    write_kubeconfig(&args.write_kubeconfig, &config)?;
    tracing::info!(
        api = %format!("https://{local}"),
        metrics = %format!("http://{observe_local}/metrics"),
        kubeconfig = %args.write_kubeconfig.display(),
        store = %args.store,
        "h3s server listening"
    );
    let observe = tokio::spawn(serve_observability(observe_listener, api.clone()));
    let shutdown = tokio_util::sync::CancellationToken::new();
    let signals = tokio::spawn(leader::watch_shutdown(shutdown.clone()));
    let leader_task = tokio::spawn(leader::run(
        leader::LeaderConfig {
            pki: std::sync::Arc::clone(&pki),
            endpoint: endpoint.clone(),
            node_name: node.as_ref().map(|(name, _)| name.clone()),
            servicelb: servicelb_on,
            traefik: traefik_on.then_some((connect_ip, args.traefik_http_port)),
            store: std::sync::Arc::clone(&store),
            timing: leader::Timing::default(),
        },
        shutdown.clone(),
    ));
    let server = h3s_apiserver::serve(
        listener,
        pki.server_config()?,
        api.router(),
        leader::server_shutdown(shutdown.clone(), leader_task),
    );
    // The local embedded agent is active-active and supervised on every server.
    let mut children = tokio::task::JoinSet::new();
    // Enrollment is polled alongside serving: awaiting it before the API is
    // driven would deadlock this process against its own TLS listener. The
    // agent may die and come back; the API does not follow it down.
    if let Some(node) = node {
        let config = args.agent_config(endpoint, ca_file, node, token, cluster_dns);
        children.spawn(supervise("local agent", move || {
            run_native_agent(config.clone())
        }));
    }
    // API shutdown waits for leader children to stop and release the Lease.
    server.await?;
    observe.abort();
    signals.abort();
    shutdown.cancel();
    children.abort_all();
    Ok(())
}
async fn client_for(
    pki: &h3s_certs::ClusterPki,
    endpoint: &str,
    id: &str,
) -> Result<kube::Client, Box<dyn std::error::Error + Send + Sync>> {
    let identity = pki.issue_client(id, None)?;
    let config = pki.kubeconfig(endpoint, &identity)?;
    h3s_controllers::client_from_kubeconfig(&config).await
}
/// Copied from the kubelet tunnel loop: a child that returns or fails is
/// restarted after a delay that doubles up to 30s and resets once a run has
/// stayed up for a minute. Nothing a child does ends the process.
async fn supervise<F, Fut, E>(name: &'static str, mut start: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<(), E>>,
    E: std::fmt::Display,
{
    let mut delay = 1;
    loop {
        let started = tokio::time::Instant::now();
        let result = start().await;
        if started.elapsed() > std::time::Duration::from_secs(60) {
            delay = 1;
        }
        SUPERVISOR_RESTARTS.fetch_add(1, Ordering::Relaxed);
        match result {
            Ok(()) => tracing::warn!("h3s {name} stopped; restarting in {delay}s"),
            Err(error) => tracing::warn!("h3s {name}: {error}; restarting in {delay}s"),
        }
        tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
        delay = (delay * 2).min(30);
    }
}
fn write_kubeconfig(path: &std::path::Path, contents: &str) -> RunResult {
    use std::io::Write;
    if path.try_exists()? {
        let metadata = std::fs::symlink_metadata(path)?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err("kubeconfig must be a regular file".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err("kubeconfig requires mode 0600".into());
            }
        }
        if std::fs::read_to_string(path)? == contents {
            return Ok(());
        }
        return Err("refusing to overwrite a different kubeconfig; choose a project-owned --write-kubeconfig path".into());
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(contents.as_bytes())?;
    temp.as_file().sync_all()?;
    temp.persist_noclobber(path)?;
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}
/// Compare an existing CA export with the cluster CA bytes.
///
/// # Errors
/// Returns read failures or a divergence error when the bytes differ.
fn verify_ca_export(path: &std::path::Path, expected: &[u8]) -> RunResult {
    if h3s_certs::private::read(path, 1024 * 1024)? != expected {
        return Err("existing CA export differs from cluster PKI".into());
    }
    Ok(())
}

/// Accept a CA write result and recheck a concurrent create race.
///
/// # Errors
/// Returns write failures or a mismatch failure from verification.
fn export_ca_result(
    path: &std::path::Path,
    expected: &[u8],
    result: h3s_certs::Result<()>,
) -> RunResult {
    match result {
        Ok(()) => Ok(()),
        Err(h3s_certs::Error::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            verify_ca_export(path, expected)
        }
        Err(error) => Err(error.into()),
    }
}

/// Ensure a CA export exists with the exact cluster CA bytes.
///
/// # Errors
/// Returns existence, read, write or mismatch failures.
fn ensure_ca_export(path: &std::path::Path, ca_pem: &str) -> RunResult {
    let expected = ca_pem.as_bytes();
    if path.try_exists()? {
        return verify_ca_export(path, expected);
    }
    export_ca_result(
        path,
        expected,
        h3s_certs::private::write(path, expected, false),
    )
}
fn read_token(
    token: Option<&h3s_auth::bootstrap::Token>,
    file: Option<&std::path::Path>,
    server: Option<(&std::path::Path, &str)>,
) -> Result<Option<String>, Box<dyn std::error::Error + Send + Sync>> {
    let text = if let Some(token) = token {
        Some(token.expose().to_owned())
    } else if let Some(file) = file {
        Some(
            String::from_utf8(h3s_certs::private::read(file, 1024)?)
                .map_err(|_| "token file is not UTF-8")?
                .trim()
                .to_owned(),
        )
    } else if let Some((dir, ca_pem)) = server {
        let _lock = h3s_certs::private::exclusive_process_lock(&dir.join(".node-token.lock"))?;
        let path = dir.join("node-token");
        if !path.try_exists()? {
            let secret = h3s_auth::bootstrap::random_secret()
                .map_err(|_| "secure random source unavailable")?;
            let token = secure_token(ca_pem, &secret);
            h3s_certs::private::write(&path, token.as_bytes(), false)?;
        }
        Some(
            String::from_utf8(h3s_certs::private::read(&path, 1024)?)
                .map_err(|_| "token file is not UTF-8")?
                .trim()
                .to_owned(),
        )
    } else {
        None
    };
    if text
        .as_deref()
        .is_some_and(|v| !h3s_auth::bootstrap::valid_token(v))
    {
        return Err("join token must be 32-256 printable ASCII bytes".into());
    }
    Ok(text)
}
fn copy_regular(
    source: &std::path::Path,
    destination: &std::path::Path,
    replace: bool,
) -> RunResult {
    let metadata = std::fs::symlink_metadata(source)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(format!("{} must be a regular file", source.display()).into());
    }
    if destination.try_exists()? {
        if !replace {
            return Err(format!("{} already exists", destination.display()).into());
        }
        std::fs::remove_file(destination)?;
    }
    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::copy(source, destination)?;
    #[cfg(unix)]
    std::fs::set_permissions(destination, metadata.permissions())?;
    Ok(())
}

fn copy_tree(source: &std::path::Path, destination: &std::path::Path) -> RunResult {
    let metadata = std::fs::symlink_metadata(source)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(format!("{} must be a real directory", source.display()).into());
    }
    std::fs::create_dir_all(destination)?;
    #[cfg(unix)]
    std::fs::set_permissions(destination, metadata.permissions())?;
    for entry in std::fs::read_dir(source)? {
        let entry = entry?;
        let source = entry.path();
        let destination = destination.join(entry.file_name());
        let metadata = std::fs::symlink_metadata(&source)?;
        if metadata.is_dir() {
            copy_tree(&source, &destination)?;
        } else {
            copy_regular(&source, &destination, false)?;
        }
    }
    Ok(())
}

fn rotate_token(args: DurabilityArgs) -> RunResult {
    let server = args.data_dir.join("server");
    let _registry = h3s_certs::private::exclusive_process_lock(&server.join("db/.registry.lock"))?;
    let _token_lock = h3s_certs::private::exclusive_process_lock(&server.join(".node-token.lock"))?;
    let ca = String::from_utf8(h3s_certs::private::read(
        &server.join("ca.crt"),
        1024 * 1024,
    )?)?;
    let secret =
        h3s_auth::bootstrap::random_secret().map_err(|_| "secure random source unavailable")?;
    let token = secure_token(&ca, &secret);
    if !h3s_auth::bootstrap::valid_token(&token) {
        return Err("rotated token failed validation".into());
    }
    h3s_certs::private::write(&server.join("node-token"), token.as_bytes(), true)?;
    println!("{token}");
    Ok(())
}

fn backup(args: BackupArgs) -> RunResult {
    let server = args.data_dir.join("server");
    let _registry = h3s_certs::private::exclusive_process_lock(&server.join("db/.registry.lock"))?;
    h3s_storage::backup::backup(&args.data_dir, &args.output)?;
    copy_tree(&server.join("tls"), &args.output.join("server/tls"))?;
    copy_regular(
        &server.join("ca.crt"),
        &args.output.join("server/ca.crt"),
        false,
    )?;
    copy_regular(
        &server.join("node-token"),
        &args.output.join("server/node-token"),
        false,
    )?;
    Ok(())
}

fn restore(args: RestoreArgs) -> RunResult {
    let server = args.data_dir.join("server");
    let _registry = h3s_certs::private::exclusive_process_lock(&server.join("db/.registry.lock"))?;
    h3s_storage::backup::restore(&args.data_dir, &args.from)?;
    let source_server = args.from.join("server");
    let tls = server.join("tls");
    if tls.try_exists()? {
        std::fs::remove_dir_all(&tls)?;
    }
    copy_tree(&source_server.join("tls"), &tls)?;
    copy_regular(&source_server.join("ca.crt"), &server.join("ca.crt"), true)?;
    copy_regular(
        &source_server.join("node-token"),
        &server.join("node-token"),
        true,
    )?;
    Ok(())
}

/// # Errors
/// Returns when every configured endpoint fails CA fetch or validation.
async fn fetch_server_ca_any(
    servers: &[String],
    data_dir: &std::path::Path,
    token: &str,
) -> Result<std::path::PathBuf, Box<dyn std::error::Error + Send + Sync>> {
    let path = agent_servers::try_servers(servers, |server| async move {
        fetch_server_ca(&server, data_dir, token).await
    })
    .await?;
    path.ok_or_else(|| input_error("CA fetch requires at least one --server endpoint").into())
}

type AgentResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const DEFAULT_CLUSTER_DNS: std::net::Ipv4Addr = std::net::Ipv4Addr::new(10, 43, 0, 10);

/// Resolve cluster DNS, defaulting to 10.43.0.10 only for native h3s mode.
///
/// # Errors
/// Returns an error for an invalid cluster DNS IP or domain.
fn resolve_cluster_dns(
    explicit: Option<std::net::Ipv4Addr>,
    kubeconfig_mode: bool,
    domain: &str,
) -> AgentResult<Option<h3s_kubelet::ClusterDns>> {
    let ip = explicit.or_else(|| (!kubeconfig_mode).then_some(DEFAULT_CLUSTER_DNS));
    ip.map(|addr| h3s_kubelet::ClusterDns::new(addr, domain.to_owned()))
        .transpose()
        .map_err(Into::into)
}

/// Parse common agent cluster DNS and node label configuration.
///
/// # Errors
/// Returns an error for invalid cluster DNS or rejected node labels.
fn agent_common(
    args: &AgentArgs,
) -> AgentResult<(
    Option<h3s_kubelet::ClusterDns>,
    std::collections::BTreeMap<String, String>,
)> {
    let cluster_dns = resolve_cluster_dns(
        args.cluster_dns,
        args.kubeconfig.is_some(),
        &args.cluster_domain,
    )?;
    let node_labels = h3s_kubelet::parse_node_labels(&args.node_labels)?;
    Ok((cluster_dns, node_labels))
}

/// Use an explicit CA file or fetch the CA through the token-authenticated endpoints.
///
/// # Errors
/// Returns an error when no CA file or token is supplied, or every CA fetch fails.
async fn resolve_agent_ca(
    args: &AgentArgs,
    servers: &[String],
    token: Option<&str>,
) -> AgentResult<std::path::PathBuf> {
    if let Some(path) = &args.server_ca_file {
        return Ok(path.clone());
    }
    let token = token.ok_or_else(|| input_error("CA fetch requires --token or --token-file"))?;
    fetch_server_ca_any(servers, &args.data_dir, token).await
}

/// Run the agent in kubeconfig or native h3s join mode.
///
/// # Errors
/// Returns configuration, kubeconfig/credential, CA fetch, connect or run errors.
async fn run_agent(args: AgentArgs) -> RunResult {
    let (cluster_dns, node_labels) = agent_common(&args)?;
    if let Some(kubeconfig) = args.kubeconfig.clone() {
        let config = kubeconfig_agent_config(&args, kubeconfig, node_labels, cluster_dns);
        return run_native_agent(config).await;
    }
    let token = read_token(args.token.as_ref(), args.token_file.as_deref(), None)?;
    let servers = h3s_kubelet::normalize_servers(&args.server)?;
    let ca_file = resolve_agent_ca(&args, &servers, token.as_deref()).await?;
    run_native_agent(h3s_kubelet::Config {
        servers,
        ca_file,
        node_name: args.node_name,
        node_ip: args.node_ip,
        data_dir: args.data_dir,
        token,
        kubelet_port: args.kubelet_port,
        runtime_endpoint: args.container_runtime_endpoint,
        default_runtime_handler: args.default_runtime_handler,
        service_proxy_nft: args.service_proxy_nft,
        cluster_dns,
        join_mode: h3s_kubelet::JoinMode::H3s,
        kubeconfig: None,
        node_labels,
        token_audience: args.token_audience,
    })
    .await
}
fn kubeconfig_agent_config(
    args: &AgentArgs,
    kubeconfig: std::path::PathBuf,
    node_labels: std::collections::BTreeMap<String, String>,
    cluster_dns: Option<h3s_kubelet::ClusterDns>,
) -> h3s_kubelet::Config {
    h3s_kubelet::Config {
        servers: Vec::new(),
        ca_file: std::path::PathBuf::new(),
        node_name: args.node_name.clone(),
        node_ip: args.node_ip,
        data_dir: args.data_dir.clone(),
        token: None,
        kubelet_port: args.kubelet_port,
        runtime_endpoint: args.container_runtime_endpoint.clone(),
        default_runtime_handler: args.default_runtime_handler.clone(),
        service_proxy_nft: args.service_proxy_nft.clone(),
        cluster_dns,
        join_mode: h3s_kubelet::JoinMode::Kubeconfig,
        kubeconfig: Some(kubeconfig),
        node_labels,
        token_audience: args.token_audience.clone(),
    }
}
async fn run_native_agent(config: h3s_kubelet::Config) -> RunResult {
    let agent = h3s_kubelet::Agent::connect(config).await?;
    tracing::info!("h3s agent enrolled; Node readiness follows configured runtime health");
    agent.run().await?;
    Ok(())
}
async fn run_command(command: Command) -> RunResult {
    match command {
        Command::Server(args) => run_server(args).await,
        Command::Agent(args) => run_agent(args).await,
        Command::RuntimeInfo(args) => runtime_info(args).await,
        Command::Token(TokenArgs {
            command: TokenCommand::Rotate(args),
        }) => rotate_token(args),
        Command::Backup(args) => backup(args),
        Command::Restore(args) => restore(args),
    }
}
#[tokio::main]
async fn main() {
    install_rustls_provider();
    let args = configured_args(std::env::args_os()).unwrap_or_else(|error| {
        eprintln!("h3s: {error}");
        std::process::exit(2);
    });
    let command = Multicall::parse_from(args);
    init_tracing(command_log_format(&command));
    let result = match command {
        Multicall::H3s(cli) => run_command(cli.command).await,
        Multicall::Server(args) => run_server(args).await,
        Multicall::Agent(args) => run_agent(args).await,
        Multicall::RuntimeInfo(args) => runtime_info(args).await,
    };
    if let Err(error) = result {
        tracing::error!(%error, "h3s command failed");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{CommandFactory, Parser};

    #[tokio::test]
    async fn maintain_forever_compacts_on_each_period_without_stopping() {
        use h3s_storage::{ListSelect, Storage, StoreKey, StoredObject};
        let store = h3s_storage::SqliteStore::open_backend("memory", "")
            .await
            .unwrap();
        let key = StoreKey::new("/registry/configmaps/default/gc").unwrap();
        let object = StoredObject {
            key: key.clone(),
            value: br#"{"metadata":{"name":"gc"}}"#.to_vec(),
            revision: 0,
        };
        let mut head = store.create(object.clone()).await.unwrap().revision;
        for _ in 0..16 {
            head = store.update(object.clone(), head).await.unwrap().revision;
        }
        let store: std::sync::Arc<dyn Storage> = std::sync::Arc::new(store);
        let task = tokio::spawn(maintain_forever(
            store.clone(),
            4,
            std::time::Duration::from_millis(20),
        ));
        let mut at_one = ListSelect::new("/registry/configmaps/default/");
        at_one.at_revision = Some(1);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !matches!(
                store.list(at_one.clone()).await,
                Err(h3s_storage::Error::Compacted { .. })
            ) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the interval never compacted revision 1");
        assert!(!task.is_finished(), "maintenance loop must keep running");
        task.abort();
    }

    #[test]
    fn h3s_help_lists_server_and_agent() {
        let mut cmd = Multicall::command();
        let h3s = cmd.find_subcommand_mut("h3s").expect("h3s applet");
        let mut buf = Vec::new();
        h3s.write_help(&mut buf).unwrap();
        let help = String::from_utf8(buf).unwrap();
        assert!(help.contains("server"), "{help}");
        assert!(help.contains("agent"), "{help}");
    }

    #[test]
    fn server_help_is_display_help() {
        let err = Multicall::try_parse_from(["h3s", "server", "--help"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
        let help = err.to_string();
        assert!(help.contains("server"), "{help}");
    }

    #[test]
    fn agent_help_is_display_help() {
        let err = Multicall::try_parse_from(["h3s", "agent", "--help"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
        let help = err.to_string();
        assert!(
            help.contains("reconcile assigned Pods through configured CRI"),
            "{help}"
        );
        assert!(!help.to_ascii_lowercase().contains("incomplete"), "{help}");
    }

    #[test]
    fn parses_server_via_h3s_applet() {
        let parsed = Multicall::try_parse_from(["h3s", "server"]).expect("parse server");
        assert!(matches!(
            parsed,
            Multicall::H3s(H3sCli {
                command: Command::Server(_)
            })
        ));
    }

    #[test]
    fn parses_agent_via_h3s_applet() {
        let parsed = Multicall::try_parse_from([
            "h3s",
            "agent",
            "--server",
            "https://server:6443",
            "--server-ca-file",
            "/tmp/ca.crt",
            "--node-name",
            "worker",
            "--node-ip",
            "192.0.2.2",
        ])
        .expect("parse agent");
        assert!(matches!(
            parsed,
            Multicall::H3s(H3sCli {
                command: Command::Agent(_)
            })
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn supervise_restarts_failed_and_stopped_children_with_capped_backoff() {
        use std::sync::{Arc, Mutex};
        let starts = Arc::new(Mutex::new(Vec::new()));
        let observed = starts.clone();
        let child = tokio::spawn(supervise("child", move || {
            let observed = observed.clone();
            async move {
                let mut starts = observed.lock().unwrap();
                starts.push(tokio::time::Instant::now());
                match starts.len() {
                    1 => Err("controller stream ended unexpectedly"),
                    2 => Ok(()),
                    _ => Err("still failing"),
                }
            }
        }));
        // 1s, 2s, 4s, 8s, 16s, 30s, 30s: the delay caps rather than growing.
        tokio::time::sleep(std::time::Duration::from_secs(120)).await;
        child.abort();
        let starts = starts.lock().unwrap();
        let gaps: Vec<u64> = starts.windows(2).map(|w| (w[1] - w[0]).as_secs()).collect();
        assert_eq!(gaps, vec![1, 2, 4, 8, 16, 30, 30], "{gaps:?}");
    }

    #[test]
    fn server_node_identity_uses_explicit_values_and_validates_before_startup() {
        fn args(extra: &[&str]) -> ServerArgs {
            let mut argv = vec!["h3s", "server", "--node-name", "server-node"];
            argv.extend_from_slice(extra);
            let Multicall::H3s(H3sCli {
                command: Command::Server(args),
            }) = Multicall::try_parse_from(argv).unwrap()
            else {
                panic!("server arguments")
            };
            args
        }
        let resolved = local_node(&args(&["--bind-address", "192.0.2.10"]))
            .unwrap()
            .unwrap();
        assert_eq!(
            resolved,
            ("server-node".into(), "192.0.2.10".parse().unwrap())
        );
        let resolved = local_node(&args(&[
            "--bind-address",
            "192.0.2.10",
            "--node-ip",
            "192.0.2.11",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(
            resolved.1,
            "192.0.2.11".parse::<std::net::IpAddr>().unwrap()
        );
        for ip in ["0.0.0.0", "127.0.0.1", "224.0.0.1", "::", "::1", "ff02::1"] {
            assert!(local_node(&args(&["--node-ip", ip])).is_err(), "{ip}");
        }
        let mut invalid = args(&["--node-ip", "192.0.2.10"]);
        invalid.node_name = Some("UPPER CASE".into());
        assert!(local_node(&invalid).is_err());
        invalid.disable_agent = true;
        assert!(local_node(&invalid).unwrap().is_none());
    }

    #[test]
    fn config_yaml_matches_flags_and_explicit_flags_win() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            file.path(),
            "server:\n  data-dir: /from-config\n  node-name: config-node\n  store: memory\n  disable-agent: true\nagent:\n  server: https://config.example:6443\n",
        )
        .unwrap();
        let args = vec![
            std::ffi::OsString::from("h3s"),
            "server".into(),
            "--config".into(),
            file.path().as_os_str().to_owned(),
            "--data-dir".into(),
            "/from-flag".into(),
        ];
        let configured = configured_args(args).unwrap();
        let Multicall::H3s(H3sCli {
            command: Command::Server(args),
        }) = Multicall::try_parse_from(configured).unwrap()
        else {
            panic!("server arguments")
        };
        assert_eq!(args.data_dir, std::path::Path::new("/from-flag"));
        assert_eq!(args.node_name.as_deref(), Some("config-node"));
        assert_eq!(args.store, "memory");
        assert!(args.disable_agent);
    }

    #[test]
    fn agent_config_supplies_required_fields_and_flags_override_it() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            file.path(),
            "agent:\n  server: https://config.example:6443\n  server-ca-file: /config/ca.crt\n  token-file: /config/token\n  node-name: config-worker\n  node-ip: 192.0.2.20\n  data-dir: /config/data\n",
        )
        .unwrap();
        let args = vec![
            std::ffi::OsString::from("h3s"),
            "agent".into(),
            "--config".into(),
            file.path().as_os_str().to_owned(),
            "--node-name".into(),
            "flag-worker".into(),
        ];
        let configured = configured_args(args).unwrap();
        let Multicall::H3s(H3sCli {
            command: Command::Agent(args),
        }) = Multicall::try_parse_from(configured).unwrap()
        else {
            panic!("agent arguments")
        };
        assert_eq!(args.server, vec!["https://config.example:6443".to_owned()]);
        assert_eq!(
            args.server_ca_file.as_deref(),
            Some(std::path::Path::new("/config/ca.crt"))
        );
        assert_eq!(
            args.token_file.as_deref(),
            Some(std::path::Path::new("/config/token"))
        );
        assert_eq!(args.node_name, "flag-worker");
        assert_eq!(
            args.node_ip,
            "192.0.2.20".parse::<std::net::IpAddr>().unwrap()
        );
        assert_eq!(args.data_dir, std::path::Path::new("/config/data"));
    }

    #[test]
    fn store_and_ha_flags_fail_explicitly() {
        let postgres = Multicall::try_parse_from([
            "h3s",
            "server",
            "--store=postgres",
            "--datastore-endpoint",
            "postgres://h3s@127.0.0.1:5401/h3s",
        ]);
        assert!(postgres.is_ok(), "{postgres:?}");
        for backend in ["etcd", "mysql", "xline"] {
            let error = Multicall::try_parse_from(["h3s", "server", "--store", backend])
                .unwrap_err()
                .to_string();
            assert!(error.contains("is not implemented"), "{error}");
        }
        for arguments in [
            vec!["h3s", "server", "--cluster-init"],
            vec!["h3s", "server", "--server", "https://vip:6443"],
        ] {
            let error = Multicall::try_parse_from(arguments).unwrap_err();
            assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
        }
    }

    #[test]
    fn postgres_endpoint_requires_postgres_url_and_shared_custody_dir() {
        assert!(postgres_endpoint("postgres", None).is_err());
        assert!(postgres_endpoint("postgres", Some("https://etcd.example:2379")).is_err());
        let url = "postgres://h3s@127.0.0.1:5401/h3s";
        assert_eq!(postgres_endpoint("postgres", Some(url)).unwrap(), Some(url));
        assert_eq!(postgres_endpoint("sqlite", None).unwrap(), None);
        assert_eq!(postgres_secrets_dir(url), postgres_secrets_dir(url));
    }

    #[test]
    /// Cover `--datastore-ca-file` CLI parsing.
    ///
    /// # Panics
    /// Panics when parsing fails.
    fn datastore_ca_file_flag_is_supported() {
        let parsed = Multicall::try_parse_from([
            "h3s",
            "server",
            "--store=postgres",
            "--datastore-endpoint",
            "postgres://h3s@127.0.0.1:5401/h3s?sslmode=verify-full",
            "--datastore-ca-file",
            "/tmp/ca.crt",
        ])
        .expect("parse server with datastore CA");
        let Multicall::H3s(H3sCli {
            command: Command::Server(args),
        }) = parsed
        else {
            return;
        };
        assert_eq!(
            args.datastore_ca_file.as_deref(),
            Some(std::path::Path::new("/tmp/ca.crt"))
        );
    }

    #[test]
    /// Cover `config.yaml` `datastore-ca-file` wiring.
    ///
    /// # Panics
    /// Panics when config injection fails.
    fn datastore_ca_file_config_yaml_is_supported() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            file.path(),
            "server:\n  datastore-ca-file: /config/ca.crt\n",
        )
        .unwrap();
        let raw = vec![
            std::ffi::OsString::from("h3s"),
            "server".into(),
            "--config".into(),
            file.path().as_os_str().to_owned(),
        ];
        let configured = configured_args(raw).unwrap();
        let Multicall::H3s(H3sCli {
            command: Command::Server(args),
        }) = Multicall::try_parse_from(configured).unwrap()
        else {
            return;
        };
        assert_eq!(
            args.datastore_ca_file.as_deref(),
            Some(std::path::Path::new("/config/ca.crt"))
        );
    }

    #[tokio::test]
    /// Cover the Postgres store arm in `run_server` failing closed.
    ///
    /// # Panics
    /// Panics when the refused connection is not reported.
    async fn run_server_postgres_open_failure_returns_error() {
        let dir = tempfile::tempdir().unwrap();
        let raw = vec![
            std::ffi::OsString::from("h3s"),
            "server".into(),
            "--store=postgres".into(),
            "--datastore-endpoint".into(),
            "postgres://h3s@127.0.0.1:1/h3s?sslmode=disable".into(),
            "--data-dir".into(),
            dir.path().as_os_str().to_owned(),
        ];
        let parsed = Multicall::try_parse_from(raw).unwrap();
        let Multicall::H3s(H3sCli {
            command: Command::Server(args),
        }) = parsed
        else {
            return;
        };
        let error = run_server(args).await.expect_err("postgres open failure");
        let text = error.to_string();
        assert!(text.contains("postgres connect"), "error: {text}");
    }

    #[test]
    fn postgres_endpoint_contract_is_explicit() {
        let missing = Multicall::try_parse_from(["h3s", "server", "--store=postgres"])
            .expect("clap parses; run_server rejects missing endpoint");
        assert!(matches!(
            missing,
            Multicall::H3s(H3sCli {
                command: Command::Server(_)
            })
        ));
        for endpoint in ["https://etcd.example:2379", "mysql://h3s@localhost/h3s"] {
            let parsed = Multicall::try_parse_from([
                "h3s",
                "server",
                "--store=postgres",
                "--datastore-endpoint",
                endpoint,
            ]);
            assert!(
                parsed.is_ok(),
                "clap accepts then run_server validates {endpoint}"
            );
        }
        assert!(Multicall::try_parse_from(["h3s", "server"]).is_ok());
    }

    #[test]
    #[ignore = "needs two OS h3s processes and H3S_POSTGRES_URL; run on tower"]
    fn postgres_two_server_processes_share_primary() {
        // The tower proof starts two `target/release/h3s server` processes.
        // Keep it ignored for GHA, where no Postgres primary exists.
        assert!(std::env::var("H3S_POSTGRES_URL").is_ok());
    }

    #[test]
    fn version_reports_every_pinned_component() {
        let error = Multicall::try_parse_from(["h3s", "--version"]).unwrap_err();
        assert_eq!(error.kind(), clap::error::ErrorKind::DisplayVersion);
        let version = error.to_string();
        for pin in [
            "h3s 0.15.0",
            "Kubernetes 1.34",
            "youki 0.7.0-h3s.1",
            "containerd 2.3.5",
        ] {
            assert!(version.contains(pin), "{version}");
        }
    }

    #[test]
    fn addons_default_on_and_disable_list_is_strict() {
        assert_eq!(parse_addons(&[]).unwrap(), (true, true));
        assert_eq!(
            parse_addons(&["traefik".to_owned(), "servicelb".to_owned()]).unwrap(),
            (false, false)
        );
        let error = parse_addons(&["typo".to_owned()]).unwrap_err();
        assert!(error.contains("traefik, servicelb"), "{error}");
    }

    #[test]
    fn secure_join_token_authenticates_the_fetched_ca() {
        let ca = "-----BEGIN CERTIFICATE-----\ncluster-ca\n-----END CERTIFICATE-----\n";
        let token = secure_token(ca, "01234567890123456789012345678901");
        let digest = hex_digest(ca);
        assert_eq!(secure_token_ca_hash(&token), Some(digest.as_str()));
        assert!(secure_token_ca_hash("plain-token-without-a-ca-hash").is_none());
    }

    #[test]
    fn default_runtime_handler_flag_defaults_and_parses_for_server_and_agent() {
        let parsed = Multicall::try_parse_from(["h3s", "server"]).unwrap();
        let default = match parsed {
            Multicall::H3s(H3sCli {
                command: Command::Server(args),
            }) => args.default_runtime_handler,
            _ => String::new(),
        };
        assert_eq!(default, "youki");
        let parsed =
            Multicall::try_parse_from(["h3s", "server", "--default-runtime-handler", "kata-clh"])
                .unwrap();
        let server_handler = match parsed {
            Multicall::H3s(H3sCli {
                command: Command::Server(args),
            }) => args.default_runtime_handler,
            _ => String::new(),
        };
        assert_eq!(server_handler, "kata-clh");
        let parsed = Multicall::try_parse_from([
            "h3s",
            "agent",
            "--server",
            "https://server:6443",
            "--server-ca-file",
            "/tmp/ca.crt",
            "--node-name",
            "worker",
            "--node-ip",
            "192.0.2.2",
            "--default-runtime-handler",
            "runc",
        ])
        .unwrap();
        let agent_handler = match parsed {
            Multicall::H3s(H3sCli {
                command: Command::Agent(args),
            }) => args.default_runtime_handler,
            _ => String::new(),
        };
        assert_eq!(agent_handler, "runc");
    }

    #[test]
    fn default_runtime_handler_flag_rejects_invalid_labels_for_server_and_agent() {
        for invalid in ["", "Upper", "kata_clh", "kata.clh", "kata/clh", "-a", "a-"] {
            let server =
                Multicall::try_parse_from(["h3s", "server", "--default-runtime-handler", invalid]);
            assert!(server.is_err(), "server accepted {invalid:?}");
            let agent = Multicall::try_parse_from([
                "h3s",
                "agent",
                "--server",
                "https://server:6443",
                "--server-ca-file",
                "/tmp/ca.crt",
                "--node-name",
                "worker",
                "--node-ip",
                "192.0.2.2",
                "--default-runtime-handler",
                invalid,
            ]);
            assert!(agent.is_err(), "agent accepted {invalid:?}");
        }
    }

    #[test]
    fn server_agent_config_threads_default_runtime_handler_and_node_identity() {
        let parsed = Multicall::try_parse_from([
            "h3s",
            "server",
            "--default-runtime-handler",
            "kata-clh",
            "--node-name",
            "config-node",
            "--node-ip",
            "192.0.2.10",
            "--bind-address",
            "192.0.2.10",
        ])
        .unwrap();
        assert!(matches!(
            parsed,
            Multicall::H3s(H3sCli {
                command: Command::Server(_)
            })
        ));
        let Multicall::H3s(H3sCli {
            command: Command::Server(args),
        }) = parsed
        else {
            return;
        };
        let node = ("config-node".to_owned(), "192.0.2.10".parse().unwrap());
        let config = args.agent_config(
            "https://server.example:6443/".into(),
            "/tmp/ca.crt".into(),
            node,
            "token".into(),
            None,
        );
        assert_eq!(
            config.servers,
            vec!["https://server.example:6443/".to_owned()]
        );
        assert_eq!(config.node_name, "config-node");
        assert_eq!(config.default_runtime_handler, "kata-clh");
        assert_eq!(config.token.as_deref(), Some("token"));
    }

    #[test]
    fn config_yaml_rejects_unsupported_command_keys() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), "server:\n  bogus-key: value\n").unwrap();
        let args = vec![
            std::ffi::OsString::from("h3s"),
            "server".into(),
            "--config".into(),
            file.path().as_os_str().to_owned(),
        ];
        let error = configured_args(args).unwrap_err();
        assert!(
            error.contains("unsupported server key bogus-key"),
            "{error}"
        );
    }

    #[test]
    fn config_yaml_supplies_default_runtime_handler_and_flags_override_it() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            file.path(),
            "server:\n  default-runtime-handler: kata-clh\nagent:\n  default-runtime-handler: runc\n",
        )
        .unwrap();
        let args = vec![
            std::ffi::OsString::from("h3s"),
            "server".into(),
            "--config".into(),
            file.path().as_os_str().to_owned(),
        ];
        let configured = configured_args(args).unwrap();
        let parsed = Multicall::try_parse_from(configured).unwrap();
        let from_config = match parsed {
            Multicall::H3s(H3sCli {
                command: Command::Server(args),
            }) => args.default_runtime_handler,
            _ => String::new(),
        };
        assert_eq!(from_config, "kata-clh");
        let args = vec![
            std::ffi::OsString::from("h3s"),
            "server".into(),
            "--config".into(),
            file.path().as_os_str().to_owned(),
            "--default-runtime-handler".into(),
            "youki".into(),
        ];
        let configured = configured_args(args).unwrap();
        let parsed = Multicall::try_parse_from(configured).unwrap();
        let from_flag = match parsed {
            Multicall::H3s(H3sCli {
                command: Command::Server(args),
            }) => args.default_runtime_handler,
            _ => String::new(),
        };
        assert_eq!(from_flag, "youki");
    }

    #[test]
    fn config_yaml_rejects_invalid_default_runtime_handler() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            file.path(),
            "server:\n  default-runtime-handler: Bad_Name\n",
        )
        .unwrap();
        let args = vec![
            std::ffi::OsString::from("h3s"),
            "server".into(),
            "--config".into(),
            file.path().as_os_str().to_owned(),
        ];
        let configured = configured_args(args).unwrap();
        assert!(Multicall::try_parse_from(configured).is_err());
    }

    struct InfoCri;

    #[tonic::async_trait]
    impl h3s_cri::v1::runtime_service_server::RuntimeService for InfoCri {
        async fn version(
            &self,
            _request: tonic::Request<h3s_cri::v1::VersionRequest>,
        ) -> std::result::Result<tonic::Response<h3s_cri::v1::VersionResponse>, tonic::Status>
        {
            Ok(tonic::Response::new(h3s_cri::v1::VersionResponse {
                version: "0.1.0".into(),
                runtime_name: "fixture-cri".into(),
                runtime_version: "1.0.0".into(),
                runtime_api_version: "v1".into(),
            }))
        }

        async fn status(
            &self,
            _request: tonic::Request<h3s_cri::v1::StatusRequest>,
        ) -> std::result::Result<tonic::Response<h3s_cri::v1::StatusResponse>, tonic::Status>
        {
            Ok(tonic::Response::new(h3s_cri::v1::StatusResponse {
                status: Some(h3s_cri::v1::RuntimeStatus {
                    conditions: vec![h3s_cri::v1::RuntimeCondition {
                        r#type: "RuntimeReady".into(),
                        status: true,
                        ..Default::default()
                    }],
                }),
                runtime_handlers: vec![h3s_cri::v1::RuntimeHandler {
                    name: "kata-clh".into(),
                    features: None,
                }],
                ..Default::default()
            }))
        }
    }

    #[tokio::test]
    async fn runtime_info_reads_handlers_from_real_unix_fake_cri() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("cri.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(
                    h3s_cri::v1::runtime_service_server::RuntimeServiceServer::new(InfoCri),
                )
                .serve_with_incoming(tokio_stream::wrappers::UnixListenerStream::new(listener))
                .await
                .unwrap();
        });
        let args = RuntimeArgs {
            log_format: LogFormat::Text,
            container_runtime_endpoint: format!("unix://{}", socket.display()),
        };
        runtime_info(args).await.unwrap();
        task.abort();
    }

    /// # Panics
    /// Panics when the fixture config or command-line arguments fail to parse.
    fn server_args(parsed: Multicall) -> Option<ServerArgs> {
        match parsed {
            Multicall::H3s(H3sCli {
                command: Command::Server(args),
            }) => Some(args),
            _ => None,
        }
    }

    fn server_args_from_yaml(path: &std::path::Path, extra: &[&str]) -> Option<ServerArgs> {
        let mut argv = vec![
            std::ffi::OsString::from("h3s"),
            "server".into(),
            "--config".into(),
            path.as_os_str().to_owned(),
        ];
        argv.extend(extra.iter().map(std::ffi::OsString::from));
        let configured = configured_args(argv).ok()?;
        server_args(Multicall::try_parse_from(configured).ok()?)
    }

    /// Parse shared PKI directory and TLS SAN lists from server config YAML.
    ///
    /// # Panics
    ///
    /// Panics when the fixture config or command-line flags fail to parse.
    #[test]
    fn config_yaml_accepts_pki_dir_and_tls_san() {
        let root = tempfile::tempdir().unwrap();
        let config = root.path().join("server.yaml");
        let config_pki = root.path().join("config-pki");
        let config_token = root.path().join("config-token");
        std::fs::write(
            &config,
            format!(
                "server:\n  store: memory\n  disable-agent: true\n  pki-dir: {}\n  tls-san: [config-a.example, 10.0.0.4, 10.0.0.5]\n  token-file: {}\n",
                config_pki.display(),
                config_token.display()
            ),
        )
        .unwrap();
        let from_config = server_args_from_yaml(&config, &[]);
        assert!(
            from_config.is_some(),
            "fixture config must produce server arguments"
        );
        let Some(from_config) = from_config else {
            return;
        };
        assert_eq!(from_config.pki_dir.as_deref(), Some(config_pki.as_path()));
        assert_eq!(
            from_config.tls_san,
            vec!["config-a.example", "10.0.0.4", "10.0.0.5"]
        );
        assert_eq!(
            from_config.token_file.as_deref(),
            Some(config_token.as_path())
        );
    }

    /// CLI PKI directory, TLS SANs and token file override server config values.
    ///
    /// # Panics
    ///
    /// Panics when the fixture config or command-line flags fail to parse.
    #[test]
    fn cli_pki_dir_tls_san_and_token_file_override_config_yaml() {
        let root = tempfile::tempdir().unwrap();
        let config = root.path().join("server.yaml");
        let cli_pki = root.path().join("cli-pki");
        let cli_token = root.path().join("cli-token");
        std::fs::write(
            &config,
            "server:\n  store: memory\n  disable-agent: true\n  pki-dir: /config/pki\n  tls-san: [config.example, 10.0.0.4]\n  token-file: /config/token\n",
        )
        .unwrap();
        let overridden = server_args_from_yaml(
            &config,
            &[
                "--pki-dir",
                cli_pki.to_str().unwrap(),
                "--tls-san",
                "flag.example,10.0.0.9",
                "--tls-san",
                "second.example",
                "--token-file",
                cli_token.to_str().unwrap(),
            ],
        );
        assert!(
            overridden.is_some(),
            "fixture overrides must produce server arguments"
        );
        let Some(overridden) = overridden else {
            return;
        };
        assert_eq!(overridden.pki_dir.as_deref(), Some(cli_pki.as_path()));
        assert_eq!(
            overridden.tls_san,
            vec!["flag.example", "10.0.0.9", "second.example"]
        );
        assert_eq!(overridden.token_file.as_deref(), Some(cli_token.as_path()));
    }

    /// Default the PKI directory to the data directory server TLS path.
    ///
    /// # Panics
    ///
    /// Panics when default server arguments fail to parse.
    #[test]
    fn server_pki_dir_defaults_to_data_dir_server_tls() {
        let defaults = server_args(Multicall::try_parse_from(["h3s", "server"]).unwrap());
        assert!(defaults.is_some(), "default server arguments must parse");
        if let Some(defaults) = defaults {
            assert_eq!(defaults.pki_dir, None);
            assert_eq!(
                defaults.pki_directory(std::path::Path::new("/var/lib/hedronetes/server")),
                std::path::Path::new("/var/lib/hedronetes/server/tls")
            );
        }
    }

    /// Write one CA export atomically and reject divergent existing bytes.
    ///
    /// # Panics
    ///
    /// Panics when the fixture directory or CA export cannot be created.
    #[test]
    fn ca_export_is_atomic_idempotent_and_rejects_divergent_material() {
        let root = tempfile::tempdir().unwrap();
        let private = root.path().join("private");
        h3s_certs::private::directory(&private).unwrap();
        let path = private.join("ca.crt");
        ensure_ca_export(&path, "cluster-ca-pem").unwrap();
        assert_eq!(
            h3s_certs::private::read(&path, 1024).unwrap(),
            b"cluster-ca-pem"
        );
        ensure_ca_export(&path, "cluster-ca-pem").unwrap();
        let error = ensure_ca_export(&path, "other-ca-pem").unwrap_err();
        assert!(
            error.to_string().contains("differs from cluster PKI"),
            "{error}"
        );
        let raced =
            || h3s_certs::Error::Io(std::io::Error::from(std::io::ErrorKind::AlreadyExists));
        export_ca_result(&path, b"cluster-ca-pem", Err(raced())).unwrap();
        assert!(export_ca_result(&path, b"other-ca-pem", Err(raced())).is_err());
        assert!(export_ca_result(
            &path,
            b"cluster-ca-pem",
            Err(h3s_certs::Error::Invalid("fixture".into()))
        )
        .is_err());
        let denied =
            || h3s_certs::Error::Io(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert!(export_ca_result(&path, b"cluster-ca-pem", Err(denied())).is_err());
        let large = private.join("large-ca.crt");
        let large_ca = "x".repeat(4096);
        ensure_ca_export(&large, &large_ca).unwrap();
        ensure_ca_export(&large, &large_ca).unwrap();
    }

    fn write_shared_configs(
        root: &std::path::Path,
        shared: &std::path::Path,
        token: &std::path::Path,
    ) -> Option<Vec<ServerArgs>> {
        let names = "localhost,127.0.0.1,10.43.0.10,10.43.0.11,10.43.0.12";
        let mut configured = Vec::new();
        for index in 0..3 {
            let config = root.join(format!("server-{index}.yaml"));
            std::fs::write(
                &config,
                format!(
                    "server:\n  store: memory\n  disable-agent: true\n  data-dir: {}\n  pki-dir: {}\n  token-file: {}\n  tls-san: [{}]\n",
                    root.join(format!("server-{index}")).display(),
                    shared.display(),
                    token.display(),
                    names
                ),
            )
            .ok()?;
            configured.push(server_args_from_yaml(&config, &[])?);
        }
        Some(configured)
    }

    /// Spawn one shared-PKI worker that reads the token and exports the CA.
    ///
    /// # Panics
    ///
    /// Panics when the fixture token does not match the worker's token file.
    fn spawn_shared_pki_worker(
        args: ServerArgs,
        expected: String,
    ) -> std::thread::JoinHandle<Option<h3s_certs::ClusterPki>> {
        std::thread::spawn(move || -> Option<h3s_certs::ClusterPki> {
            let pki_dir = args.pki_directory(&args.data_dir.join("server"));
            let rotated =
                read_token(args.token.as_ref(), args.token_file.as_deref(), None).ok()??;
            assert_eq!(rotated, expected);
            let pki = h3s_certs::ClusterPki::open_or_create(&pki_dir, &args.tls_san).ok()?;
            ensure_ca_export(&pki_dir.join("ca.crt"), pki.ca_pem()).ok()?;
            Some(pki)
        })
    }

    /// Verify shared CA fingerprints, admin identity, export and node trust.
    ///
    /// # Panics
    ///
    /// Panics when shared PKI workers disagree on CA trust or exports.
    fn verify_shared_pki(shared: &std::path::Path, clusters: [&h3s_certs::ClusterPki; 3]) {
        let [first, second, third] = clusters;
        let fingerprint = hex_digest(first.ca_pem());
        for cluster in [first, second, third] {
            assert_eq!(hex_digest(cluster.ca_pem()), fingerprint);
            assert_eq!(cluster.ca_pem(), first.ca_pem());
            assert_eq!(
                cluster.admin().certificate_pem(),
                first.admin().certificate_pem()
            );
        }
        let exported = std::fs::read_to_string(shared.join("ca.crt"));
        assert!(exported.is_ok(), "shared CA export must exist");
        if let Ok(exported) = exported {
            assert_eq!(exported, first.ca_pem());
        }
        let node = first.issue_client("system:node:worker", Some("system:nodes"));
        assert!(node.is_ok(), "shared CA must issue node identities");
        if let Ok(node) = node {
            assert!([first, second, third]
                .iter()
                .all(
                    |cluster| h3s_certs::node_client_config(cluster.ca_pem(), &node, "worker")
                        .is_ok()
                ));
        }
    }

    /// Three shared PKI configs keep one CA and accept the common token file.
    ///
    /// # Panics
    ///
    /// Panics when fixture files, workers or certificate checks fail.
    #[test]
    fn three_shared_pki_configs_keep_one_ca_and_accept_the_shared_token_file() {
        let root = tempfile::tempdir().unwrap();
        let private = root.path().join("private");
        h3s_certs::private::directory(&private).unwrap();
        let shared = private.join("shared-pki");
        let token_path = private.join("node-token");
        let token = h3s_auth::bootstrap::random_secret().unwrap();
        h3s_certs::private::write(&token_path, token.as_bytes(), false).unwrap();
        let configured = write_shared_configs(root.path(), &shared, &token_path);
        assert!(configured.is_some(), "shared server configs must parse");
        let Some(configured) = configured else {
            return;
        };
        let mut workers = configured
            .into_iter()
            .map(|args| spawn_shared_pki_worker(args, token.clone()));
        let clusters = std::array::from_fn(|_| {
            workers
                .next()
                .and_then(|worker| worker.join().ok().flatten())
        });
        assert!(
            clusters.iter().all(Option::is_some),
            "shared PKI workers must succeed"
        );
        let [Some(first), Some(second), Some(third)] = clusters else {
            return;
        };
        verify_shared_pki(&shared, [&first, &second, &third]);
    }

    #[tokio::test]
    async fn runtime_info_fails_on_missing_cri_socket() {
        let dir = tempfile::tempdir().unwrap();
        let args = RuntimeArgs {
            log_format: LogFormat::Text,
            container_runtime_endpoint: format!(
                "unix://{}",
                dir.path().join("missing.sock").display()
            ),
        };
        assert!(runtime_info(args).await.is_err());
    }

    /// # Panics
    /// Panics when repeated or comma-separated server flags do not preserve order.
    #[test]
    fn agent_server_flag_accepts_repeated_and_comma_separated_endpoints() {
        let parsed = Multicall::try_parse_from([
            "h3s",
            "agent",
            "--server",
            "https://a.example:6443,https://b.example:6443",
            "--server",
            "https://c.example:6443",
            "--server-ca-file",
            "/tmp/ca.crt",
            "--node-name",
            "worker",
            "--node-ip",
            "192.0.2.2",
        ]);
        assert!(parsed.is_ok(), "agent parse: {parsed:?}");
        let Ok(parsed) = parsed else {
            return;
        };
        let Multicall::H3s(H3sCli {
            command: Command::Agent(args),
        }) = parsed
        else {
            return;
        };
        assert_eq!(
            args.server,
            vec![
                "https://a.example:6443".to_owned(),
                "https://b.example:6443".to_owned(),
                "https://c.example:6443".to_owned()
            ],
            "ordered endpoints"
        );
    }

    /// # Panics
    /// Panics when an inline YAML server list does not populate ordered endpoints.
    #[test]
    fn agent_config_accepts_inline_server_list() {
        let file = tempfile::NamedTempFile::new();
        assert!(file.is_ok(), "tempfile: {:?}", file.as_ref().err());
        let Ok(file) = file else {
            return;
        };
        let write = std::fs::write(
            file.path(),
            "agent:\n  server: [https://a.example:6443, https://b.example:6443]\n  server-ca-file: /config/ca.crt\n  token-file: /config/token\n  node-name: config-worker\n  node-ip: 192.0.2.20\n  data-dir: /config/data\n",
        );
        assert!(write.is_ok(), "write config: {write:?}");
        let args = vec![
            std::ffi::OsString::from("h3s"),
            "agent".into(),
            "--config".into(),
            file.path().as_os_str().to_owned(),
        ];
        let configured = configured_args(args);
        assert!(configured.is_ok(), "configured args: {configured:?}");
        let Ok(configured) = configured else {
            return;
        };
        let parsed = Multicall::try_parse_from(configured);
        assert!(parsed.is_ok(), "agent parse: {parsed:?}");
        let Ok(Multicall::H3s(H3sCli {
            command: Command::Agent(args),
        })) = parsed
        else {
            return;
        };
        assert_eq!(
            args.server,
            vec![
                "https://a.example:6443".to_owned(),
                "https://b.example:6443".to_owned()
            ],
            "config server list"
        );
    }

    /// # Panics
    /// Panics when CLI server flags do not override the configured server list.
    #[test]
    fn agent_server_flags_override_config_list() {
        let file = tempfile::NamedTempFile::new();
        assert!(file.is_ok(), "tempfile: {:?}", file.as_ref().err());
        let Ok(file) = file else {
            return;
        };
        let write = std::fs::write(
            file.path(),
            "agent:\n  server: [https://a.example:6443, https://b.example:6443]\n  server-ca-file: /config/ca.crt\n  token-file: /config/token\n  node-name: config-worker\n  node-ip: 192.0.2.20\n  data-dir: /config/data\n",
        );
        assert!(write.is_ok(), "write config: {write:?}");
        let args = vec![
            std::ffi::OsString::from("h3s"),
            "agent".into(),
            "--config".into(),
            file.path().as_os_str().to_owned(),
            "--server".into(),
            "https://override.example:6443,https://second.example:6443".into(),
        ];
        let configured = configured_args(args);
        assert!(configured.is_ok(), "configured args: {configured:?}");
        let Ok(configured) = configured else {
            return;
        };
        let parsed = Multicall::try_parse_from(configured);
        assert!(parsed.is_ok(), "agent parse: {parsed:?}");
        let Ok(Multicall::H3s(H3sCli {
            command: Command::Agent(args),
        })) = parsed
        else {
            return;
        };
        assert_eq!(
            args.server,
            vec![
                "https://override.example:6443".to_owned(),
                "https://second.example:6443".to_owned()
            ],
            "CLI server override"
        );
    }
    fn agent_raw(extra: &[&str]) -> Vec<String> {
        let mut raw: Vec<String> = [
            "h3s",
            "agent",
            "--kubeconfig",
            "/tmp/config",
            "--node-name",
            "worker",
            "--node-ip",
            "192.0.2.2",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        raw.extend(extra.iter().map(|value| (*value).to_owned()));
        raw
    }

    fn parse_agent(extra: &[&str]) -> Option<AgentArgs> {
        let parsed = Multicall::try_parse_from(agent_raw(extra)).ok()?;
        let Multicall::H3s(H3sCli {
            command: Command::Agent(args),
        }) = parsed
        else {
            return None;
        };
        Some(args)
    }

    /// # Panics
    /// Panics when `--kubeconfig` requires `--server`.
    #[test]
    fn agent_kubeconfig_parses_without_server() {
        let args = parse_agent(&[]).unwrap();
        assert_eq!(
            args.kubeconfig.as_deref(),
            Some(std::path::Path::new("/tmp/config"))
        );
        assert!(
            args.server.is_empty(),
            "kubeconfig mode needs no server list"
        );
    }

    /// # Panics
    /// Panics when kubeconfig conflicts are not rejected.
    #[test]
    fn agent_kubeconfig_rejects_h3s_flags() {
        let token = "a".repeat(64);
        let conflicts = [
            vec!["--server", "https://a.example:6443"],
            vec!["--token", token.as_str()],
            vec!["--token-file", "/tmp/token"],
            vec!["--server-ca-file", "/tmp/ca.crt"],
        ];
        for extra in conflicts {
            assert!(
                parse_agent(&extra).is_none(),
                "conflict rejected: {extra:?}"
            );
        }
    }

    /// # Panics
    /// Panics when node label or token audience flags do not parse.
    #[test]
    fn agent_node_labels_and_token_audience_parse() {
        let args = parse_agent(&[
            "--node-labels",
            "example.com/team=blue,topology.kubernetes.io/zone=us-central1-a",
            "--node-labels",
            "node.kubernetes.io/instance-type=e2-standard-2",
            "--token-audience",
            "https://issuer.example/cluster",
        ])
        .unwrap();
        assert_eq!(
            args.node_labels.len(),
            3,
            "repeated/comma labels: {:?}",
            args.node_labels
        );
        assert_eq!(
            args.token_audience.as_deref(),
            Some("https://issuer.example/cluster")
        );
    }

    /// # Panics
    /// Panics when kubeconfig agent config does not carry labels and audience.
    #[test]
    fn kubeconfig_agent_config_maps_labels_and_audience() {
        let args = parse_agent(&[
            "--node-labels",
            "example.com/team=blue",
            "--token-audience",
            "https://issuer.example/cluster",
        ])
        .unwrap();
        let labels = h3s_kubelet::parse_node_labels(&args.node_labels).unwrap();
        let config =
            kubeconfig_agent_config(&args, std::path::PathBuf::from("/tmp/config"), labels, None);
        assert_eq!(config.join_mode, h3s_kubelet::JoinMode::Kubeconfig);
        assert_eq!(
            config.kubeconfig.as_deref(),
            Some(std::path::Path::new("/tmp/config"))
        );
        assert!(
            config.servers.is_empty(),
            "kubeconfig mode has no h3s servers"
        );
        assert_eq!(
            config
                .node_labels
                .get("example.com/team")
                .map(String::as_str),
            Some("blue")
        );
        assert_eq!(
            config.token_audience.as_deref(),
            Some("https://issuer.example/cluster")
        );
    }

    /// # Panics
    /// Panics when agent config.yaml keys do not populate kubeconfig and labels.
    #[test]
    fn agent_kubeconfig_node_labels_and_token_audience_config_yaml() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            file.path(),
            "agent:\n  kubeconfig: /config/kubeconfig\n  node-labels: [example.com/team=blue]\n  token-audience: https://issuer.example/cluster\n  node-name: config-worker\n  node-ip: 192.0.2.20\n",
        )
        .unwrap();
        let raw = vec![
            std::ffi::OsString::from("h3s"),
            "agent".into(),
            "--config".into(),
            file.path().as_os_str().to_owned(),
        ];
        let configured = configured_args(raw).unwrap();
        let parsed = Multicall::try_parse_from(configured);
        assert!(parsed.is_ok(), "config parse: {parsed:?}");
        let Ok(Multicall::H3s(H3sCli {
            command: Command::Agent(args),
        })) = parsed
        else {
            return;
        };
        assert_eq!(
            args.kubeconfig.as_deref(),
            Some(std::path::Path::new("/config/kubeconfig"))
        );
        assert_eq!(args.node_labels, vec!["example.com/team=blue".to_owned()]);
        assert_eq!(
            args.token_audience.as_deref(),
            Some("https://issuer.example/cluster")
        );
    }

    /// # Panics
    /// Panics when agent_common fails to parse cluster DNS or labels.
    #[test]
    fn agent_common_validates_cluster_dns_and_labels() {
        let args = parse_agent(&[
            "--node-labels",
            "example.com/team=blue",
            "--cluster-dns",
            "10.43.0.10",
        ])
        .unwrap();
        let (dns, labels) = agent_common(&args).unwrap();
        assert!(dns.is_some(), "cluster DNS parsed");
        assert_eq!(
            labels.get("example.com/team").map(String::as_str),
            Some("blue")
        );
        let mut bad = parse_agent(&[]).unwrap();
        bad.node_labels = vec!["k8s.io/private=x".into()];
        assert!(agent_common(&bad).is_err(), "restricted label rejected");
    }

    /// # Panics
    /// Panics when default cluster DNS handling differs by join mode.
    #[test]
    fn agent_common_defaults_cluster_dns_only_in_native_mode() {
        let mut native = parse_agent(&[]).unwrap();
        native.kubeconfig = None;
        let (native_dns, _) = agent_common(&native).unwrap();
        assert!(format!("{native_dns:?}").contains("10.43.0.10"));

        native.cluster_dns = Some(std::net::Ipv4Addr::new(10, 96, 0, 10));
        let (explicit_dns, _) = agent_common(&native).unwrap();
        assert!(format!("{explicit_dns:?}").contains("10.96.0.10"));

        let kubeconfig = parse_agent(&[]).unwrap();
        let (kc_dns, _) = agent_common(&kubeconfig).unwrap();
        assert!(kc_dns.is_none());

        let kc_explicit = parse_agent(&["--cluster-dns", "10.96.0.10"]).unwrap();
        let (kc_explicit_dns, _) = agent_common(&kc_explicit).unwrap();
        assert!(format!("{kc_explicit_dns:?}").contains("10.96.0.10"));
    }

    /// # Panics
    /// Panics when explicit CA resolution or missing-token failure differs.
    #[tokio::test]
    async fn resolve_agent_ca_uses_explicit_file_or_token() {
        let mut args = parse_agent(&[]).unwrap();
        args.server_ca_file = Some(std::path::PathBuf::from("/tmp/ca.crt"));
        let path = resolve_agent_ca(&args, &["https://a.example:6443".into()], None)
            .await
            .unwrap();
        assert_eq!(path, std::path::PathBuf::from("/tmp/ca.crt"));
        args.server_ca_file = None;
        assert!(
            resolve_agent_ca(&args, &[], None).await.is_err(),
            "CA fetch needs a token"
        );
    }

    /// # Panics
    /// Panics when `--max-nodes` accepts out-of-range values or rejects bounds.
    #[test]
    fn max_nodes_cli_range_is_enforced() {
        let default = Multicall::try_parse_from(["h3s", "server"]);
        assert!(default.is_ok(), "default parse: {default:?}");
        let Ok(Multicall::H3s(H3sCli {
            command: Command::Server(args),
        })) = default
        else {
            return;
        };
        assert_eq!(args.max_nodes, 64, "default max-nodes");
        for (value, expected) in [("1", 1u16), ("192", 192u16)] {
            let parsed = Multicall::try_parse_from(["h3s", "server", "--max-nodes", value]);
            assert!(parsed.is_ok(), "accepted {value}: {parsed:?}");
            let Ok(Multicall::H3s(H3sCli {
                command: Command::Server(args),
            })) = parsed
            else {
                return;
            };
            assert_eq!(args.max_nodes, expected);
        }
        for value in ["0", "193"] {
            assert!(
                Multicall::try_parse_from(["h3s", "server", "--max-nodes", value]).is_err(),
                "rejected {value}"
            );
        }
    }

    /// # Panics
    /// Panics when server config.yaml max-nodes is not wired.
    #[test]
    fn max_nodes_config_yaml_is_supported() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), "server:\n  max-nodes: 192\n").unwrap();
        let raw = vec![
            std::ffi::OsString::from("h3s"),
            "server".into(),
            "--config".into(),
            file.path().as_os_str().to_owned(),
        ];
        let configured = configured_args(raw).unwrap();
        let parsed = Multicall::try_parse_from(configured);
        assert!(parsed.is_ok(), "config parse: {parsed:?}");
        let Ok(Multicall::H3s(H3sCli {
            command: Command::Server(args),
        })) = parsed
        else {
            return;
        };
        assert_eq!(args.max_nodes, 192);
    }
}
