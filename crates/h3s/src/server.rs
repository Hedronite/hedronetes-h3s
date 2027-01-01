//! Control-plane server startup composition extracted from `main.rs`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::{
    cert_reload, config, ensure_ca_export, input_error, kubeconfig, leader, local_node, observe,
    parse_addons, postgres_endpoint, postgres_secrets_dir, resolve_cluster_dns, run_native_agent,
    supervise, AddonFlags, RunResult, ServerArgs, ADMIN_PORT_OFFSET, GC_WINDOW,
};

/// Build the deduplicated serving certificate SAN list for this server.
pub(crate) fn server_sans(
    bind_address: IpAddr,
    has_cluster_dns: bool,
    cluster_domain: &str,
    extra: &[String],
) -> Vec<String> {
    let mut sans = vec![
        "localhost".into(),
        "127.0.0.1".into(),
        "kubernetes".into(),
        "kubernetes.default".into(),
        "kubernetes.default.svc".into(),
        "kubernetes.default.svc.cluster.local".into(),
        "10.43.0.1".into(),
    ];
    if has_cluster_dns {
        sans.push(format!("kubernetes.default.svc.{cluster_domain}"));
    }
    if !bind_address.is_unspecified() {
        sans.push(bind_address.to_string());
    }
    if bind_address.is_ipv6() {
        sans.push("::1".into());
    }
    sans.extend(extra.iter().cloned());
    sans.sort();
    sans.dedup();
    sans
}

/// # Errors
fn create_private_dir(db_dir: &Path) -> RunResult {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(db_dir)?;
    Ok(())
}

/// # Errors
fn check_registry_dir(db_dir: &Path) -> RunResult {
    let metadata = std::fs::symlink_metadata(db_dir)?;
    if !metadata.is_dir() {
        return Err("registry directory must not be a symlink".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err("registry directory requires mode 0700".into());
        }
    }
    Ok(())
}

/// # Errors
fn lock_sqlite_registry(
    backend: &str,
    db_dir: &Path,
) -> Result<Option<std::fs::File>, Box<dyn std::error::Error + Send + Sync>> {
    if backend != h3s_storage::SqliteStore::DEFAULT_BACKEND {
        return Ok(None);
    }
    create_private_dir(db_dir)?;
    check_registry_dir(db_dir)?;
    let lock = h3s_certs::private::exclusive_process_lock(&db_dir.join(".registry.lock")).map_err(
        |error| {
            format!(
                "registry {} is locked by another h3s server: {error}",
                db_dir.display()
            )
        },
    )?;
    Ok(Some(lock))
}

fn geode_candidates() -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(paths) = std::env::var_os("PATH") {
        candidates.extend(std::env::split_paths(&paths).map(|dir| dir.join("geode")));
    }
    if let Some(home) = std::env::var_os("HOME") {
        candidates.push(PathBuf::from(home).join(".cargo/bin/geode"));
    }
    candidates
}

/// # Errors
fn resolve_geode_sealer(
    enabled: bool,
    secrets_dir: PathBuf,
) -> Result<Option<h3s_storage::GeodeSealer>, Box<dyn std::error::Error + Send + Sync>> {
    if !enabled {
        return Ok(None);
    }
    let binary = geode_candidates()
        .into_iter()
        .find(|path| path.is_file())
        .ok_or_else(|| input_error("--secrets-encryption requires the geode binary on PATH"))?;
    Ok(Some(h3s_storage::GeodeSealer::create(binary, secrets_dir)?))
}

/// # Errors
async fn open_postgres_store(
    endpoint: Option<&str>,
    ca_file: Option<&Path>,
    geode: Option<h3s_storage::GeodeSealer>,
) -> Result<Arc<dyn h3s_storage::Storage>, Box<dyn std::error::Error + Send + Sync>> {
    let endpoint = endpoint.ok_or_else(|| input_error("missing postgres endpoint"))?;
    let store = h3s_storage::PostgresStore::open_with_tls(endpoint, ca_file).await?;
    Ok(match geode {
        Some(sealer) => Arc::new(store.with_secrets_sealer(sealer)),
        None => Arc::new(store),
    })
}

/// # Errors
async fn open_local_store(
    backend: &str,
    db_path: &Path,
    geode: Option<h3s_storage::GeodeSealer>,
) -> Result<Arc<dyn h3s_storage::Storage>, Box<dyn std::error::Error + Send + Sync>> {
    let store = h3s_storage::SqliteStore::open_backend(backend, db_path).await?;
    Ok(match geode {
        Some(sealer) => Arc::new(store.with_secrets_sealer(sealer)),
        None => Arc::new(store),
    })
}

fn store_secrets_dir(pg: Option<&str>, server_dir: &Path) -> PathBuf {
    pg.map(postgres_secrets_dir)
        .unwrap_or_else(|| server_dir.join("secrets"))
}

/// # Errors
async fn open_selected_store(
    args: &ServerArgs,
    db_dir: &Path,
    pg: Option<&str>,
    geode: Option<h3s_storage::GeodeSealer>,
) -> Result<Arc<dyn h3s_storage::Storage>, Box<dyn std::error::Error + Send + Sync>> {
    match args.store.as_str() {
        "postgres" => open_postgres_store(pg, args.datastore_ca_file.as_deref(), geode).await,
        "sqlite" | "memory" => open_local_store(&args.store, &db_dir.join("h3s.db"), geode).await,
        _ => Err(input_error("unsupported store backend").into()),
    }
}

/// # Errors
async fn open_store(
    args: &ServerArgs,
    server_dir: &Path,
    db_dir: &Path,
) -> Result<Arc<dyn h3s_storage::Storage>, Box<dyn std::error::Error + Send + Sync>> {
    let pg = postgres_endpoint(&args.store, args.datastore_endpoint.as_deref())?;
    let secrets_dir = store_secrets_dir(pg, server_dir);
    let geode = resolve_geode_sealer(args.secrets_encryption, secrets_dir)?;
    let store = open_selected_store(args, db_dir, pg, geode).await?;
    store.maintain(GC_WINDOW).await?;
    Ok(store)
}

fn connect_ip(bind_address: IpAddr) -> IpAddr {
    if !bind_address.is_unspecified() {
        return bind_address;
    }
    if bind_address.is_ipv6() {
        Ipv6Addr::LOCALHOST.into()
    } else {
        Ipv4Addr::LOCALHOST.into()
    }
}

/// # Errors
fn observability_port(explicit: Option<u16>, https_port: u16) -> Result<u16, std::io::Error> {
    match explicit {
        Some(port) => Ok(port),
        None => https_port
            .checked_add(ADMIN_PORT_OFFSET)
            .ok_or_else(|| input_error("HTTPS listen port leaves no observability port")),
    }
}

/// # Errors
async fn bind_observe_listener(
    bind_address: IpAddr,
    https_port: u16,
    obs_port: Option<u16>,
) -> Result<(TcpListener, SocketAddr), Box<dyn std::error::Error + Send + Sync>> {
    let admin_port = observability_port(obs_port, https_port)?;
    let observe_listener = TcpListener::bind((bind_address, admin_port)).await?;
    let observe_local = observe_listener.local_addr()?;
    Ok((observe_listener, observe_local))
}

/// # Errors
async fn bind_listeners(
    bind_address: IpAddr,
    https_port: u16,
    obs_port: Option<u16>,
) -> Result<
    (TcpListener, SocketAddr, TcpListener, SocketAddr),
    Box<dyn std::error::Error + Send + Sync>,
> {
    let listener = TcpListener::bind((bind_address, https_port)).await?;
    let local = listener.local_addr()?;
    let (observe_listener, observe_local) =
        bind_observe_listener(bind_address, local.port(), obs_port).await?;
    Ok((listener, local, observe_listener, observe_local))
}

struct ServerPkiState {
    tls_dir: PathBuf,
    ca_file: PathBuf,
    sans: Vec<String>,
    pki: Arc<h3s_certs::ClusterPki>,
    token: String,
}

/// # Errors
fn export_cluster_ca(
    server_dir: &Path,
    tls_dir: &Path,
    ca_pem: &str,
) -> Result<PathBuf, Box<dyn std::error::Error + Send + Sync>> {
    let ca_file = server_dir.join("ca.crt");
    ensure_ca_export(&ca_file, ca_pem)?;
    ensure_ca_export(&tls_dir.join("ca.crt"), ca_pem)?;
    Ok(ca_file)
}

struct LoadedPki {
    tls_dir: PathBuf,
    sans: Vec<String>,
    pki: Arc<h3s_certs::ClusterPki>,
}

/// # Errors
fn load_server_pki(
    args: &ServerArgs,
    server_dir: &Path,
    has_cluster_dns: bool,
) -> Result<LoadedPki, Box<dyn std::error::Error + Send + Sync>> {
    let sans = server_sans(
        args.bind_address,
        has_cluster_dns,
        &args.cluster_domain,
        &args.tls_san,
    );
    let tls_dir = args.pki_directory(server_dir);
    h3s_certs::ClusterPki::renew_serving_certificate_if_expiring(&tls_dir, &sans)?;
    let pki = Arc::new(h3s_certs::ClusterPki::open_or_create(&tls_dir, &sans)?);
    Ok(LoadedPki { tls_dir, sans, pki })
}

/// # Errors
fn prepare_pki(
    args: &ServerArgs,
    server_dir: &Path,
    has_cluster_dns: bool,
) -> Result<ServerPkiState, Box<dyn std::error::Error + Send + Sync>> {
    let LoadedPki { tls_dir, sans, pki } = load_server_pki(args, server_dir, has_cluster_dns)?;
    let token = config::read_token(
        args.token.as_ref(),
        args.token_file.as_deref(),
        Some((server_dir, pki.ca_pem())),
    )?
    .ok_or_else(|| input_error("server token was not generated"))?;
    let ca_file = export_cluster_ca(server_dir, &tls_dir, pki.ca_pem())?;
    Ok(ServerPkiState {
        tls_dir,
        ca_file,
        sans,
        pki,
        token,
    })
}

/// # Errors
async fn build_api(
    store: &Arc<dyn h3s_storage::Storage>,
    args: &ServerArgs,
    pki: &Arc<h3s_certs::ClusterPki>,
    token: &str,
    advertise_ip: Ipv4Addr,
    https_port: u16,
) -> Result<h3s_apiserver::Api, Box<dyn std::error::Error + Send + Sync>> {
    let api = h3s_apiserver::Api::new_with_kubernetes_endpoint(
        Arc::clone(store),
        advertise_ip,
        https_port,
    )
    .await?
    .with_max_nodes(usize::from(args.max_nodes))
    .with_node_cidrs(&args.cluster_cidr, args.node_cidr_mask_size)
    .await?
    .with_bootstrap(Arc::clone(pki), token)?;
    Ok(api)
}

struct RuntimeHandles {
    observe: JoinHandle<RunResult>,
    signals: JoinHandle<()>,
    cert_loop: JoinHandle<()>,
    leader_task: JoinHandle<()>,
    children: tokio::task::JoinSet<()>,
}

struct LocalAgentCtx<'a> {
    args: &'a ServerArgs,
    endpoint: &'a str,
    ca_file: PathBuf,
    node: Option<(String, IpAddr)>,
    token: String,
    cluster_dns: Option<h3s_kubelet::ClusterDns>,
}

fn spawn_local_agent(children: &mut tokio::task::JoinSet<()>, ctx: LocalAgentCtx<'_>) {
    let Some(node) = ctx.node else {
        return;
    };
    let agent_cfg = ctx.args.agent_config(
        ctx.endpoint.to_owned(),
        ctx.ca_file,
        node,
        ctx.token,
        ctx.cluster_dns,
    );
    children.spawn(supervise("local agent", move || {
        run_native_agent(agent_cfg.clone())
    }));
}

struct BackgroundContext<'a> {
    args: &'a ServerArgs,
    pki_state: &'a ServerPkiState,
    store: &'a Arc<dyn h3s_storage::Storage>,
    api: &'a h3s_apiserver::Api,
    observe_listener: TcpListener,
    resolver: h3s_certs::ReloadableServerCert,
    endpoint: &'a str,
    node: Option<(String, IpAddr)>,
    cluster_dns: Option<h3s_kubelet::ClusterDns>,
    addons: AddonFlags,
}

fn spawn_leader_task(ctx: &BackgroundContext<'_>, shutdown: &CancellationToken) -> JoinHandle<()> {
    let local_ip = connect_ip(ctx.args.bind_address);
    tokio::spawn(leader::run(
        leader::LeaderConfig {
            pki: Arc::clone(&ctx.pki_state.pki),
            endpoint: ctx.endpoint.to_owned(),
            node_name: ctx.node.as_ref().map(|(name, _)| name.clone()),
            servicelb: ctx.addons.servicelb,
            coredns: ctx.addons.coredns,
            coredns_image: ctx.args.coredns_image.clone(),
            traefik: ctx
                .addons
                .traefik
                .then_some((local_ip, ctx.args.traefik_http_port)),
            store: Arc::clone(ctx.store),
            timing: leader::Timing::default(),
        },
        shutdown.clone(),
    ))
}

fn spawn_cert_loop(ctx: &BackgroundContext<'_>, shutdown: &CancellationToken) -> JoinHandle<()> {
    let rotation_cfg = cert_reload::RotationConfig::new(
        ctx.pki_state.tls_dir.clone(),
        ctx.pki_state.sans.clone(),
        ctx.endpoint.to_owned(),
        ctx.args.write_kubeconfig.clone(),
        ctx.resolver.clone(),
    );
    tokio::spawn(cert_reload::run_loop(rotation_cfg, shutdown.clone()))
}

fn spawn_background_tasks(
    ctx: BackgroundContext<'_>,
    shutdown: &CancellationToken,
) -> RuntimeHandles {
    let signals = tokio::spawn(leader::watch_shutdown(shutdown.clone()));
    let cert_loop = spawn_cert_loop(&ctx, shutdown);
    let leader_task = spawn_leader_task(&ctx, shutdown);
    let observe = tokio::spawn(observe::serve_observability(
        ctx.observe_listener,
        ctx.api.clone(),
    ));
    let mut children = tokio::task::JoinSet::new();
    let agent_ctx = LocalAgentCtx {
        args: ctx.args,
        endpoint: ctx.endpoint,
        ca_file: ctx.pki_state.ca_file.clone(),
        node: ctx.node,
        token: ctx.pki_state.token.clone(),
        cluster_dns: ctx.cluster_dns,
    };
    spawn_local_agent(&mut children, agent_ctx);
    RuntimeHandles {
        observe,
        signals,
        cert_loop,
        leader_task,
        children,
    }
}

fn shutdown_handles(handles: RuntimeHandles, shutdown: &CancellationToken) {
    handles.observe.abort();
    handles.signals.abort();
    handles.cert_loop.abort();
    shutdown.cancel();
    drop(handles.children);
}

struct PreparedServer {
    api: h3s_apiserver::Api,
    listener: TcpListener,
    observe_listener: TcpListener,
    endpoint: String,
    addons: AddonFlags,
    tls: rustls::ServerConfig,
    resolver: h3s_certs::ReloadableServerCert,
}

/// # Errors
fn init_serving_tls(
    args: &ServerArgs,
    pki: &h3s_certs::ClusterPki,
    endpoint: &str,
) -> Result<
    (rustls::ServerConfig, h3s_certs::ReloadableServerCert),
    Box<dyn std::error::Error + Send + Sync>,
> {
    let initial_kc = pki.kubeconfig(endpoint, pki.admin())?;
    kubeconfig::write_kubeconfig(&args.write_kubeconfig, &initial_kc)?;
    pki.server_config_with_resolver().map_err(Into::into)
}

/// # Errors
async fn prepare_serving(
    args: &ServerArgs,
    pki_state: &ServerPkiState,
    store: &Arc<dyn h3s_storage::Storage>,
) -> Result<PreparedServer, Box<dyn std::error::Error + Send + Sync>> {
    let (listener, local, observe_listener, observe_local) = bind_listeners(
        args.bind_address,
        args.https_listen_port,
        args.observability_port,
    )
    .await?;
    let advertise_ip = local_node::advertise_ipv4(args.bind_address, args.node_ip);
    let api = build_api(
        store,
        args,
        &pki_state.pki,
        &pki_state.token,
        advertise_ip,
        local.port(),
    )
    .await?;
    let endpoint = format!(
        "https://{}",
        SocketAddr::new(connect_ip(args.bind_address), local.port())
    );
    let addons = parse_addons(&args.disable).map_err(input_error)?;
    let (tls, resolver) = init_serving_tls(args, &pki_state.pki, &endpoint)?;
    tracing::info!(
        api = %format!("https://{local}"),
        metrics = %format!("http://{observe_local}/metrics"),
        kubeconfig = %args.write_kubeconfig.display(),
        store = %args.store,
        "h3s server listening"
    );
    Ok(PreparedServer {
        api,
        listener,
        observe_listener,
        endpoint,
        addons,
        tls,
        resolver,
    })
}

/// # Errors
async fn serve_prepared(
    args: &ServerArgs,
    pki_state: ServerPkiState,
    store: Arc<dyn h3s_storage::Storage>,
    node: Option<(String, IpAddr)>,
    cluster_dns: Option<h3s_kubelet::ClusterDns>,
) -> RunResult {
    let prep = prepare_serving(args, &pki_state, &store).await?;
    let shutdown = CancellationToken::new();
    let ctx = BackgroundContext {
        args,
        pki_state: &pki_state,
        store: &store,
        api: &prep.api,
        observe_listener: prep.observe_listener,
        resolver: prep.resolver,
        endpoint: &prep.endpoint,
        node,
        cluster_dns,
        addons: prep.addons,
    };
    let handles = spawn_background_tasks(ctx, &shutdown);
    let result = h3s_apiserver::serve(
        prep.listener,
        prep.tls,
        prep.api.router(),
        leader::server_shutdown(shutdown.clone(), handles.leader_task),
    )
    .await;
    let handles_left = RuntimeHandles {
        leader_task: tokio::spawn(async {}),
        ..handles
    };
    shutdown_handles(handles_left, &shutdown);
    result?;
    Ok(())
}

type ServerInputs = (Option<(String, IpAddr)>, Option<h3s_kubelet::ClusterDns>);

/// # Errors
fn resolve_server_inputs(
    args: &ServerArgs,
) -> Result<ServerInputs, Box<dyn std::error::Error + Send + Sync>> {
    let node = local_node::resolve(
        args.disable_agent,
        args.node_name.as_deref(),
        args.node_ip,
        args.bind_address,
    )?;
    let cluster_dns = resolve_cluster_dns(args.cluster_dns, false, &args.cluster_domain)?;
    Ok((node, cluster_dns))
}

/// Start the `h3s` control plane, observability listener, cert reload loop, and optional agent.
///
/// # Errors
/// Returns configuration, PKI, locking, store, listener, kubeconfig, or server errors.
pub(crate) async fn run(args: ServerArgs) -> RunResult {
    let (node, cluster_dns) = resolve_server_inputs(&args)?;
    let server_dir = args.data_dir.join("server");
    let pki_state = prepare_pki(&args, &server_dir, cluster_dns.is_some())?;
    let db_dir = server_dir.join("db");
    let _registry_lock = lock_sqlite_registry(&args.store, &db_dir)?;
    let store = open_store(&args, &server_dir, &db_dir).await?;
    serve_prepared(&args, pki_state, store, node, cluster_dns).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics when SAN derivation, connect IP, or port validation differs.
    #[test]
    fn sans_connect_ip_and_observability_port_helpers() {
        let sans = server_sans(
            Ipv6Addr::UNSPECIFIED.into(),
            true,
            "example.local",
            &["custom.local".into(), "localhost".into()],
        );
        assert!(sans.contains(&"::1".to_owned()), "ipv6 loopback SAN");
        assert!(
            sans.contains(&"kubernetes.default.svc.example.local".to_owned()),
            "dns SAN"
        );
        assert!(sans.contains(&"custom.local".to_owned()), "extra SAN");
        let explicit = server_sans(
            "192.0.2.5"
                .parse()
                .ok()
                .unwrap_or(Ipv4Addr::LOCALHOST.into()),
            false,
            "c",
            &[],
        );
        assert!(explicit.contains(&"192.0.2.5".to_owned()), "bind SAN");
        assert_eq!(
            connect_ip(Ipv4Addr::UNSPECIFIED.into()),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        assert_eq!(
            connect_ip(Ipv6Addr::UNSPECIFIED.into()),
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );
        assert_eq!(
            connect_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))
        );
        assert_eq!(observability_port(Some(9999), 6443).ok(), Some(9999));
        assert_eq!(observability_port(None, 6443).ok(), Some(6444));
        assert!(
            observability_port(None, u16::MAX).is_err(),
            "overflow rejected"
        );
    }

    /// # Panics
    /// Panics when registry directory or geode validation differs.
    #[test]
    fn registry_dir_and_geode_validation_cover_edges() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("db");
        let lock = lock_sqlite_registry("sqlite", &db).expect("sqlite lock");
        assert!(lock.is_some(), "sqlite locks registry");
        assert!(
            lock_sqlite_registry("memory", &db).expect("mem").is_none(),
            "memory"
        );
        drop(lock);
        let file = dir.path().join("not-a-dir");
        assert!(std::fs::write(&file, b"x").is_ok(), "write file");
        assert!(check_registry_dir(&file).is_err(), "file rejected");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert!(
                std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o755)).is_ok(),
                "chmod"
            );
            assert!(check_registry_dir(&db).is_err(), "non-0700 rejected");
        }
    }

    /// # Panics
    /// Panics when geode candidate or store secrets directory helpers differ.
    #[test]
    fn geode_and_store_secrets_helpers() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cands = geode_candidates();
        assert!(!cands.is_empty(), "geode candidates discovered");
        assert!(
            cands
                .iter()
                .all(|p| p.file_name().and_then(|n| n.to_str()) == Some("geode")),
            "every candidate ends in geode"
        );
        assert!(
            resolve_geode_sealer(false, dir.path().join("sec"))
                .expect("off")
                .is_none(),
            "disabled returns None"
        );
        assert!(
            !matches!(resolve_geode_sealer(true, dir.path().join("sec")), Ok(None)),
            "enabled never silently returns Ok(None)"
        );
        assert_eq!(
            store_secrets_dir(None, Path::new("/srv")),
            Path::new("/srv/secrets"),
            "sqlite secrets dir"
        );
        assert!(
            !store_secrets_dir(Some("postgres://127.0.0.1/h3s"), Path::new("/srv"))
                .as_os_str()
                .is_empty(),
            "postgres secrets dir non-empty"
        );
    }

    /// # Panics
    /// Panics if shutdown_handles does not cancel the shutdown token.
    #[tokio::test]
    async fn shutdown_handles_cancels_token() {
        let shutdown = CancellationToken::new();
        let handles = RuntimeHandles {
            observe: tokio::spawn(async { Ok(()) }),
            signals: tokio::spawn(async {}),
            cert_loop: tokio::spawn(async {}),
            leader_task: tokio::spawn(async {}),
            children: tokio::task::JoinSet::new(),
        };
        shutdown_handles(handles, &shutdown);
        assert!(shutdown.is_cancelled(), "shutdown token must be cancelled");
    }
}
