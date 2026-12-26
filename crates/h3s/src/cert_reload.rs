//! Live server serving/admin certificate renewal and hot-reload loop (`#40`).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio_util::sync::CancellationToken;

use crate::{input_error, RunResult};

/// Default background poll cadence for server certificate expiry checks.
pub(crate) const DEFAULT_ROTATION_INTERVAL: Duration = Duration::from_secs(3600);

/// Configuration driving background server serving and admin certificate renewal.
#[derive(Clone, Debug)]
pub(crate) struct RotationConfig {
    pub(crate) tls_dir: PathBuf,
    pub(crate) sans: Vec<String>,
    pub(crate) endpoint: String,
    pub(crate) kubeconfig_path: PathBuf,
    pub(crate) resolver: h3s_certs::ReloadableServerCert,
    pub(crate) window: time::Duration,
    pub(crate) interval: Duration,
}

impl RotationConfig {
    /// Build a production config using the default renewal window and hourly poll interval.
    pub(crate) fn new(
        tls_dir: PathBuf,
        sans: Vec<String>,
        endpoint: String,
        kubeconfig_path: PathBuf,
        resolver: h3s_certs::ReloadableServerCert,
    ) -> Self {
        Self {
            tls_dir,
            sans,
            endpoint,
            kubeconfig_path,
            resolver,
            window: h3s_certs::SERVING_RENEWAL_WINDOW,
            interval: DEFAULT_ROTATION_INTERVAL,
        }
    }
}

#[cfg(unix)]
/// # Errors
fn enforce_owner_only(temp: &tempfile::NamedTempFile) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
/// # Errors
fn enforce_owner_only(_temp: &tempfile::NamedTempFile) -> std::io::Result<()> {
    Ok(())
}

fn kubeconfig_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// # Errors
fn write_owner_only_temp(
    parent: &Path,
    contents: &str,
) -> Result<tempfile::NamedTempFile, std::io::Error> {
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    enforce_owner_only(&temp)?;
    temp.write_all(contents.as_bytes())?;
    temp.as_file().sync_all()?;
    Ok(temp)
}

/// Atomically replace a kubeconfig file with mode `0600` using temp file + rename.
///
/// # Errors
/// Returns directory creation, temp write, permission, sync, or rename errors.
pub(crate) fn write_kubeconfig_atomic_replace(path: &Path, contents: &str) -> RunResult {
    let parent = kubeconfig_parent(path);
    std::fs::create_dir_all(parent)?;
    let temp = write_owner_only_temp(parent, contents)?;
    temp.persist(path)?;
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}

/// # Errors
fn rewrite_admin_kubeconfig(config: &RotationConfig, pki: &h3s_certs::ClusterPki) -> RunResult {
    let kc = pki.kubeconfig(&config.endpoint, pki.admin())?;
    write_kubeconfig_atomic_replace(&config.kubeconfig_path, &kc)
}

/// # Errors
fn maybe_reload_serving(
    config: &RotationConfig,
    pki: &h3s_certs::ClusterPki,
    renewed: bool,
) -> RunResult {
    if renewed {
        config.resolver.update(pki.server())?;
    }
    Ok(())
}

/// # Errors
fn maybe_rewrite_admin(
    config: &RotationConfig,
    pki: &h3s_certs::ClusterPki,
    renewed: bool,
) -> RunResult {
    if renewed {
        rewrite_admin_kubeconfig(config, pki)?;
    }
    Ok(())
}

/// # Errors
fn apply_renewed_certs(
    config: &RotationConfig,
    serving_renewed: bool,
    admin_renewed: bool,
) -> RunResult {
    let pki = h3s_certs::ClusterPki::open_or_create(&config.tls_dir, &config.sans)?;
    maybe_reload_serving(config, &pki, serving_renewed)?;
    maybe_rewrite_admin(config, &pki, admin_renewed)?;
    tracing::info!(
        serving_renewed,
        admin_renewed,
        "h3s certificates renewed and reloaded"
    );
    Ok(())
}

/// # Errors
fn renew_cert_flags(
    config: &RotationConfig,
) -> Result<(bool, bool), Box<dyn std::error::Error + Send + Sync>> {
    let serving = h3s_certs::ClusterPki::renew_serving_certificate_within(
        &config.tls_dir,
        &config.sans,
        config.window,
    )?;
    let admin =
        h3s_certs::ClusterPki::renew_admin_certificate_within(&config.tls_dir, config.window)?;
    Ok((serving, admin))
}

/// Perform one serving/admin renewal check, hot-swapping TLS and rewriting kubeconfig if renewed.
///
/// # Errors
/// Returns PKI renewal, reload, kubeconfig rendering, or atomic write errors.
pub(crate) fn rotate_once(
    config: &RotationConfig,
) -> Result<(bool, bool), Box<dyn std::error::Error + Send + Sync>> {
    let flags = renew_cert_flags(config)?;
    if flags != (false, false) {
        apply_renewed_certs(config, flags.0, flags.1)?;
    }
    Ok(flags)
}

/// # Errors
async fn run_rotation_tick(config: RotationConfig) -> RunResult {
    let _ = tokio::task::spawn_blocking(move || rotate_once(&config))
        .await
        .map_err(|error| input_error(format!("certificate rotation task failed: {error}")))??;
    Ok(())
}

/// Run the background serving and admin certificate renewal loop until `shutdown`.
pub(crate) async fn run_loop(config: RotationConfig, shutdown: CancellationToken) {
    let mut ticker = tokio::time::interval(config.interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ticker.tick().await;
    loop {
        tokio::select! {
            () = shutdown.cancelled() => return,
            _ = ticker.tick() => {
                if let Err(error) = run_rotation_tick(config.clone()).await {
                    tracing::warn!(%error, "h3s certificate renewal pass failed");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// # Errors
    fn peer_leaf_der(
        addr: std::net::SocketAddr,
        ca_pem: &str,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
        use rustls::pki_types::pem::PemObject;
        let mut roots = rustls::RootCertStore::empty();
        let ca = rustls::pki_types::CertificateDer::from_pem_slice(ca_pem.as_bytes())?;
        roots.add(ca)?;
        let cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from("localhost".to_owned())?;
        let mut conn = rustls::ClientConnection::new(Arc::new(cfg), name)?;
        let mut tcp = std::net::TcpStream::connect(addr)?;
        conn.complete_io(&mut tcp)?;
        let leaf = conn
            .peer_certificates()
            .and_then(|certs| certs.first())
            .ok_or_else(|| input_error("missing peer leaf certificate"))?;
        Ok(leaf.as_ref().to_vec())
    }

    /// # Errors
    async fn wait_for_kubeconfig_change(
        kc_path: &Path,
        initial: &str,
    ) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
        for _ in 0..50 {
            let current = std::fs::read_to_string(kc_path)?;
            if current != initial {
                return Ok(current);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        Err("timed out waiting for renewed kubeconfig".into())
    }

    struct TestServer {
        _dir: tempfile::TempDir,
        cfg: RotationConfig,
        addr: std::net::SocketAddr,
        original_ca: String,
        initial_kc: String,
        shutdown: CancellationToken,
        task: tokio::task::JoinHandle<std::io::Result<()>>,
    }

    /// # Errors
    async fn init_test_api() -> Result<h3s_apiserver::Api, Box<dyn std::error::Error + Send + Sync>>
    {
        let store: Arc<dyn h3s_storage::Storage> =
            Arc::new(h3s_storage::SqliteStore::open_backend("memory", "").await?);
        h3s_apiserver::Api::new(store).await.map_err(Into::into)
    }

    struct TestTlsSetup {
        tls_dir: PathBuf,
        sans: Vec<String>,
        pki: Arc<h3s_certs::ClusterPki>,
        tls: rustls::ServerConfig,
        resolver: h3s_certs::ReloadableServerCert,
    }

    /// # Errors
    fn init_test_tls(
        root: &Path,
    ) -> Result<TestTlsSetup, Box<dyn std::error::Error + Send + Sync>> {
        let tls_dir = root.join("tls");
        h3s_certs::private::directory(&tls_dir)?;
        let sans = vec!["localhost".to_owned(), "127.0.0.1".to_owned()];
        let pki = Arc::new(h3s_certs::ClusterPki::open_or_create(&tls_dir, &sans)?);
        let (tls, resolver) = pki.server_config_with_resolver()?;
        Ok(TestTlsSetup {
            tls_dir,
            sans,
            pki,
            tls,
            resolver,
        })
    }

    /// # Errors
    async fn start_test_server() -> Result<TestServer, Box<dyn std::error::Error + Send + Sync>> {
        let dir = tempfile::tempdir()?;
        let s = init_test_tls(dir.path())?;
        let original_ca = s.pki.ca_pem().to_owned();
        let api = init_test_api().await?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let endpoint = format!("https://{addr}");
        let kc_path = dir.path().join("admin.yaml");
        let initial_kc = s.pki.kubeconfig(&endpoint, s.pki.admin())?;
        write_kubeconfig_atomic_replace(&kc_path, &initial_kc)?;
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(h3s_apiserver::serve(
            listener,
            s.tls,
            api.router(),
            shutdown.clone().cancelled_owned(),
        ));
        let cfg = RotationConfig {
            tls_dir: s.tls_dir,
            sans: s.sans,
            endpoint,
            kubeconfig_path: kc_path,
            resolver: s.resolver,
            window: time::Duration::days(400),
            interval: Duration::from_millis(40),
        };
        Ok(TestServer {
            _dir: dir,
            cfg,
            addr,
            original_ca,
            initial_kc,
            shutdown,
            task,
        })
    }

    /// # Panics
    /// Panics when live TLS leaf rotation or kubeconfig rewrite fails.
    #[tokio::test]
    async fn server_rotation_loop_hot_swaps_tls_leaf_and_rewrites_kubeconfig() {
        let srv = start_test_server().await.expect("start test server");
        let ca_a = srv.original_ca.clone();
        let addr = srv.addr;
        let leaf_a = tokio::task::spawn_blocking(move || peer_leaf_der(addr, &ca_a))
            .await
            .expect("join leaf a")
            .expect("leaf a");
        let noop = rotate_once(&RotationConfig {
            window: time::Duration::days(1),
            ..srv.cfg.clone()
        })
        .expect("noop rotate");
        assert_eq!(noop, (false, false), "non-expiring certs must not rotate");
        let loop_task = tokio::spawn(run_loop(srv.cfg.clone(), srv.shutdown.clone()));
        let renewed_kc = wait_for_kubeconfig_change(&srv.cfg.kubeconfig_path, &srv.initial_kc)
            .await
            .expect("renewed kc");
        verify_rotated_server(&srv.cfg, srv.addr, &srv.original_ca, &leaf_a, &renewed_kc)
            .await
            .expect("verify rotated");
        srv.shutdown.cancel();
        assert!(loop_task.await.is_ok(), "rotation loop exits cleanly");
        assert!(srv.task.await.is_ok(), "server exits cleanly");
    }

    /// # Errors
    /// # Panics
    /// Panics if the rotated certificate, CA, or kubeconfig mode differs.
    async fn verify_rotated_server(
        cfg: &RotationConfig,
        addr: std::net::SocketAddr,
        original_ca: &str,
        leaf_a: &[u8],
        renewed_kc: &str,
    ) -> RunResult {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&cfg.kubeconfig_path)?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "kubeconfig must remain mode 0600");
        }
        let ca_b = original_ca.to_owned();
        let leaf_b = tokio::task::spawn_blocking(move || peer_leaf_der(addr, &ca_b)).await??;
        assert_ne!(leaf_b.as_slice(), leaf_a, "live TLS leaf must rotate");
        let after = h3s_certs::ClusterPki::open_or_create(&cfg.tls_dir, &cfg.sans)?;
        assert_eq!(after.ca_pem(), original_ca, "CA must stay unchanged");
        let client = h3s_controllers::client_from_kubeconfig(renewed_kc).await?;
        let ns: kube::Api<k8s_openapi::api::core::v1::Namespace> = kube::Api::all(client);
        assert!(ns.get("default").await.is_ok(), "renewed kubeconfig works");
        Ok(())
    }

    /// # Panics
    /// Panics if default rotation config values differ.
    #[test]
    fn rotation_config_uses_default_window_and_interval() {
        let dir = tempfile::tempdir();
        assert!(dir.is_ok(), "tempdir");
        let Ok(dir) = dir else { return };
        let tls_dir = dir.path().join("tls");
        assert!(h3s_certs::private::directory(&tls_dir).is_ok(), "priv");
        let sans = vec!["localhost".to_owned()];
        let pki = h3s_certs::ClusterPki::open_or_create(&tls_dir, &sans);
        assert!(pki.is_ok(), "pki");
        let Ok(pki) = pki else { return };
        let res = pki.server_config_with_resolver();
        assert!(res.is_ok(), "resolver");
        let Ok((_, resolver)) = res else { return };
        let cfg = RotationConfig::new(
            tls_dir,
            sans,
            "https://127.0.0.1:6443".to_owned(),
            dir.path().join("kc"),
            resolver,
        );
        assert_eq!(cfg.window, h3s_certs::SERVING_RENEWAL_WINDOW);
        assert_eq!(cfg.interval, DEFAULT_ROTATION_INTERVAL);
    }

    /// # Panics
    /// Panics if owner-only permissions or parent directory resolution differ.
    #[cfg(unix)]
    #[test]
    fn enforce_owner_only_and_kubeconfig_parent_cover_edges() {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(kubeconfig_parent(Path::new("admin.yaml")), Path::new("."));
        assert_eq!(
            kubeconfig_parent(Path::new("/tmp/admin.yaml")),
            Path::new("/tmp")
        );
        let dir = tempfile::tempdir();
        assert!(dir.is_ok(), "tempdir");
        let Ok(dir) = dir else { return };
        let temp = tempfile::NamedTempFile::new_in(dir.path());
        assert!(temp.is_ok(), "tempfile");
        let Ok(temp) = temp else { return };
        assert!(
            temp.as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o644))
                .is_ok(),
            "chmod 0644"
        );
        assert!(enforce_owner_only(&temp).is_ok(), "enforce 0600");
        let meta = temp.as_file().metadata();
        assert!(meta.is_ok(), "metadata");
        let Ok(meta) = meta else { return };
        assert_eq!(meta.permissions().mode() & 0o777, 0o600, "mode 0600");
    }
}
