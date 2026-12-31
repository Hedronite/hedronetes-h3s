//! Offline cluster PKI certificate commands and atomic export updates.
use clap::{Args, Subcommand, ValueEnum};
use h3s_certs::{CaRotationSummary, ClusterPki};
use rustls::pki_types::{pem::PemObject, CertificateDer};
use std::io::Write;
use std::path::{Path, PathBuf};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::{input_error, kubeconfig, secure_token, secure_token_ca_hash, RunResult};

type BoxError = Box<dyn std::error::Error + Send + Sync>;
const DEFAULT_DATA_DIR: &str = "/var/lib/hedronetes";

/// `h3s certs` subcommands.
#[derive(Debug, Args)]
pub(crate) struct CertsArgs {
    #[command(subcommand)]
    pub(crate) command: CertsCommand,
}

/// Offline certificate maintenance commands.
#[derive(Debug, Subcommand)]
pub(crate) enum CertsCommand {
    /// Rotate the cluster root CA through one rollover phase.
    RotateCa(RotateCaArgs),
}

/// Root CA rollover phase selected on the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum RotationPhase {
    /// Add a staged root CA to the trust bundle without reissuing leaves.
    Stage,
    /// Promote the staged CA and reissue server and admin leaves.
    Cutover,
    /// Retire the previous root CA from the trust bundle.
    Finalize,
}

impl RotationPhase {
    fn label(self) -> &'static str {
        match self {
            Self::Stage => "stage",
            Self::Cutover => "cutover",
            Self::Finalize => "finalize",
        }
    }

    fn ca_phase(self) -> h3s_certs::CaRotationPhase {
        match self {
            Self::Stage => h3s_certs::CaRotationPhase::Stage,
            Self::Cutover => h3s_certs::CaRotationPhase::Cutover,
            Self::Finalize => h3s_certs::CaRotationPhase::Finalize,
        }
    }

    fn next_step(self) -> &'static str {
        match self {
            Self::Stage => {
                "distribute updated ca.crt and kubeconfig, rolling-restart h3s server and h3s agent processes, and refresh join tokens (h3s token rotate, formatted K10<new-ca-hash>::<secret>) before cutover"
            }
            Self::Cutover => {
                "rolling-restart h3s server and h3s agent processes so all serving and client certificates are signed by the new CA, then verify all nodes are Ready under the new CA before finalize"
            }
            Self::Finalize => {
                "previous CA retired from the trust bundle; rolling-restart h3s server and h3s agent processes to drop trust in the old CA"
            }
        }
    }
}

/// Arguments for `h3s certs rotate-ca`.
#[derive(Debug, Args)]
pub(crate) struct RotateCaArgs {
    /// Rollover phase to apply.
    #[arg(long, value_enum, requires_if("finalize", "confirm"))]
    pub(crate) phase: RotationPhase,
    /// Server data directory (contains `server/tls` and `server/ca.crt`).
    #[arg(long, default_value = DEFAULT_DATA_DIR)]
    pub(crate) data_dir: PathBuf,
    /// Admin kubeconfig to update; defaults to a kubeconfig under the data directory.
    #[arg(long)]
    pub(crate) write_kubeconfig: Option<PathBuf>,
    /// Override reissued server certificate SANs; repeat or comma-separate.
    #[arg(long = "tls-san", value_delimiter = ',')]
    pub(crate) tls_san: Vec<String>,
    /// Attest that the previous root CA may be retired (required for finalize).
    #[arg(long)]
    pub(crate) confirm: bool,
}

/// Run one `h3s certs` command.
///
/// # Errors
/// Returns argument, PKI, filesystem, or output errors.
pub(crate) fn run(args: CertsArgs) -> RunResult {
    match args.command {
        CertsCommand::RotateCa(args) => {
            let (_, summary) = rotate_ca_command(&args)?;
            println!("{}", rotation_output(args.phase, &summary));
            Ok(())
        }
    }
}

/// # Errors
fn rotate_ca_command(args: &RotateCaArgs) -> Result<(ClusterPki, CaRotationSummary), BoxError> {
    check_confirmation(args.phase, args.confirm)?;
    let server_dir = args.data_dir.join("server");
    let tls_dir = server_dir.join("tls");
    let names = server_names(&tls_dir, &args.tls_san)?;
    let (pki, summary) = ClusterPki::rotate_ca(&tls_dir, &names, args.phase.ca_phase())?;
    apply_exports(args, &server_dir, &tls_dir, &pki)?;
    Ok((pki, summary))
}

/// # Errors
fn check_confirmation(phase: RotationPhase, confirm: bool) -> RunResult {
    if phase == RotationPhase::Finalize && !confirm {
        return Err(input_error(
            "--phase finalize requires --confirm: operator attestation is required before retiring the previous root CA from the trust bundle",
        )
        .into());
    }
    Ok(())
}

fn rotation_output(phase: RotationPhase, summary: &CaRotationSummary) -> String {
    format!(
        "phase: {}\nactive CA SHA-256: {}\ntrusted CA count: {}\nnext: {}",
        phase.label(),
        summary.active_ca_fingerprint,
        summary.trusted_ca_count,
        phase.next_step()
    )
}

/// # Errors
fn server_names(tls_dir: &Path, explicit: &[String]) -> Result<Vec<String>, BoxError> {
    if explicit.is_empty() {
        existing_server_names(tls_dir)
    } else {
        Ok(explicit.to_vec())
    }
}

/// # Errors
fn existing_server_names(tls_dir: &Path) -> Result<Vec<String>, BoxError> {
    let pem = read_server_cert_pem(tls_dir)?;
    let mut names = parse_server_sans(&pem)?;
    if names.is_empty() {
        names = vec!["localhost".into(), "127.0.0.1".into()];
    }
    names.sort();
    names.dedup();
    Ok(names)
}

/// # Errors
fn read_server_cert_pem(tls_dir: &Path) -> Result<String, BoxError> {
    let bytes = h3s_certs::private::read(&tls_dir.join("cluster-pki.json"), 1024 * 1024)?;
    let value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|error| input_error(format!("cluster PKI JSON: {error}")))?;
    let pem = value
        .pointer("/server/certificate_pem")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| input_error("cluster PKI is missing server certificate"))?;
    Ok(pem.to_owned())
}

/// # Errors
fn parse_server_sans(pem: &str) -> Result<Vec<String>, BoxError> {
    let der = CertificateDer::from_pem_slice(pem.as_bytes())
        .map_err(|error| input_error(format!("server certificate PEM: {error}")))?;
    let (_, cert) = X509Certificate::from_der(der.as_ref())
        .map_err(|error| input_error(format!("server certificate DER: {error}")))?;
    let Some(san) = cert
        .subject_alternative_name()
        .map_err(|error| input_error(format!("server certificate SAN: {error}")))?
    else {
        return Ok(Vec::new());
    };
    Ok(san
        .value
        .general_names
        .iter()
        .filter_map(general_name_string)
        .collect())
}

fn general_name_string(name: &GeneralName<'_>) -> Option<String> {
    match name {
        GeneralName::DNSName(dns) => Some((*dns).to_owned()),
        GeneralName::IPAddress(bytes) => ip_bytes_string(bytes),
        _ => None,
    }
}

fn ip_bytes_string(bytes: &[u8]) -> Option<String> {
    if let Ok(octets) = <[u8; 4]>::try_from(bytes) {
        return Some(std::net::Ipv4Addr::from(octets).to_string());
    }
    if let Ok(octets) = <[u8; 16]>::try_from(bytes) {
        return Some(std::net::Ipv6Addr::from(octets).to_string());
    }
    None
}

/// # Errors
fn apply_exports(
    args: &RotateCaArgs,
    server_dir: &Path,
    tls_dir: &Path,
    pki: &ClusterPki,
) -> RunResult {
    update_ca_exports(server_dir, tls_dir, pki.ca_pem())?;
    let path = kubeconfig_target(args.write_kubeconfig.as_deref(), &args.data_dir);
    update_existing_kubeconfig(&path, pki)?;
    update_join_tokens(server_dir, pki.ca_pem())?;
    Ok(())
}

/// # Errors
fn update_ca_exports(server_dir: &Path, tls_dir: &Path, ca_pem: &str) -> RunResult {
    update_export_if_present(&server_dir.join("ca.crt"), ca_pem)?;
    update_export_if_present(&tls_dir.join("ca.crt"), ca_pem)?;
    Ok(())
}

/// # Errors
fn update_export_if_present(path: &Path, ca_pem: &str) -> RunResult {
    if path.try_exists()? {
        write_private_atomic(path, ca_pem.as_bytes())?;
    }
    Ok(())
}

fn kubeconfig_target(explicit: Option<&Path>, data_dir: &Path) -> PathBuf {
    if let Some(path) = explicit {
        return path.to_path_buf();
    }
    let primary = data_dir.join("h3s.yaml");
    if primary.is_file() {
        return primary;
    }
    let nested = data_dir.join("server").join("h3s.yaml");
    if nested.is_file() {
        return nested;
    }
    primary
}

/// # Errors
fn update_existing_kubeconfig(path: &Path, pki: &ClusterPki) -> RunResult {
    if !path.try_exists()? {
        return Ok(());
    }
    rewrite_kubeconfig(path, pki)
}

/// # Errors
fn rewrite_kubeconfig(path: &Path, pki: &ClusterPki) -> RunResult {
    let contents = std::fs::read_to_string(path)?;
    let endpoint = kubeconfig_endpoint(&contents)?;
    let updated = pki.kubeconfig(&endpoint, pki.admin())?;
    kubeconfig::replace_kubeconfig(path, &updated)?;
    Ok(())
}

/// # Errors
fn kubeconfig_endpoint(contents: &str) -> Result<String, BoxError> {
    let value: serde_json::Value = serde_json::from_str(contents)
        .map_err(|error| input_error(format!("admin kubeconfig JSON: {error}")))?;
    let endpoint = value
        .pointer("/clusters/0/cluster/server")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| input_error("admin kubeconfig is missing clusters[0].cluster.server"))?;
    Ok(endpoint.to_owned())
}

/// # Errors
fn update_join_tokens(server_dir: &Path, ca_pem: &str) -> RunResult {
    for name in ["node-token", "token"] {
        update_token_if_present(&server_dir.join(name), ca_pem)?;
    }
    Ok(())
}

/// # Errors
fn update_token_if_present(path: &Path, ca_pem: &str) -> RunResult {
    if path.try_exists()? {
        rewrite_token_file(path, ca_pem)?;
    }
    Ok(())
}

/// # Errors
fn rewrite_token_file(path: &Path, ca_pem: &str) -> RunResult {
    let bytes = h3s_certs::private::read(path, 1024)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|error| input_error(format!("token file is not UTF-8: {error}")))?;
    let updated = rotated_token_text(text, ca_pem)?;
    write_private_atomic(path, updated.as_bytes())?;
    Ok(())
}

/// # Errors
fn rotated_token_text(token: &str, ca_pem: &str) -> Result<String, std::io::Error> {
    let trimmed = token.trim();
    let secret = secure_token_ca_hash(trimmed)
        .and_then(|_| trimmed.strip_prefix("K10"))
        .and_then(|rest| rest.split_once("::"))
        .map(|(_, secret)| secret)
        .filter(|secret| !secret.is_empty())
        .ok_or_else(|| input_error("server token file is not a K10 CA-hash token"))?;
    let updated = secure_token(ca_pem, secret);
    if !h3s_auth::bootstrap::valid_token(&updated) {
        return Err(input_error("rotated token failed validation"));
    }
    Ok(updated)
}

/// # Errors
fn write_private_atomic(path: &Path, bytes: &[u8]) -> RunResult {
    let parent = parent_directory(path);
    let temp = write_synced_temp(parent, bytes)?;
    temp.persist(path).map_err(|error| error.error)?;
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}

fn parent_directory(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// # Errors
fn write_synced_temp(parent: &Path, bytes: &[u8]) -> std::io::Result<tempfile::NamedTempFile> {
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    Ok(temp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{hex_digest, Command, H3sCli, Multicall};
    use clap::Parser;
    use h3s_certs::{
        parse_ca_bundle_pem, root_store_from_pem, validate_node_client_identity, Identity,
    };
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;

    const ENDPOINT: &str = "https://127.0.0.1:6443";
    const NODE_SECRET: &str = "0123456789abcdef0123456789abcdef";
    const LEGACY_SECRET: &str = "fedcba9876543210fedcba9876543210";

    struct Fixture {
        _root: tempfile::TempDir,
        data_dir: PathBuf,
        server_dir: PathBuf,
        tls_dir: PathBuf,
        kubeconfig_path: PathBuf,
        names: Vec<String>,
        ca1_pem: String,
        old_admin: Identity,
        old_node: Identity,
        old_server_pem: String,
    }

    /// # Panics
    /// Panics when the temporary server fixture cannot be initialized.
    fn fixture() -> Fixture {
        let root = tempfile::tempdir().expect("tempdir");
        let data_dir = root.path().join("data");
        let server_dir = data_dir.join("server");
        let tls_dir = server_dir.join("tls");
        h3s_certs::private::directory(&tls_dir).expect("tls dir");
        let names = vec![
            "localhost".to_owned(),
            "127.0.0.1".to_owned(),
            "kubernetes.local".to_owned(),
        ];
        let pki = ClusterPki::open_or_create(&tls_dir, &names).expect("pki");
        crate::ensure_ca_export(&server_dir.join("ca.crt"), pki.ca_pem()).expect("server ca");
        crate::ensure_ca_export(&tls_dir.join("ca.crt"), pki.ca_pem()).expect("tls ca");
        write_fixture_tokens(&server_dir, pki.ca_pem());
        let kubeconfig_path = server_dir.join("h3s.yaml");
        let kubeconfig = pki.kubeconfig(ENDPOINT, pki.admin()).expect("kubeconfig");
        kubeconfig::write_kubeconfig(&kubeconfig_path, &kubeconfig).expect("write kubeconfig");
        let old_admin = stored_identity(&tls_dir, "/admin");
        let old_node = pki
            .issue_client("system:node:ca1", Some("system:nodes"))
            .expect("ca1 node");
        let old_server_pem = pki.server().certificate_pem().to_owned();
        let ca1_pem = pki.ca_pem().to_owned();
        Fixture {
            _root: root,
            data_dir,
            server_dir,
            tls_dir,
            kubeconfig_path,
            names,
            ca1_pem,
            old_admin,
            old_node,
            old_server_pem,
        }
    }

    /// # Panics
    /// Panics when fixture token files cannot be written.
    fn write_fixture_tokens(server_dir: &Path, ca_pem: &str) {
        let node = secure_token(ca_pem, NODE_SECRET);
        h3s_certs::private::write(&server_dir.join("node-token"), node.as_bytes(), false)
            .expect("node token");
        let legacy = secure_token(ca_pem, LEGACY_SECRET);
        h3s_certs::private::write(&server_dir.join("token"), legacy.as_bytes(), false)
            .expect("legacy token");
    }

    /// # Panics
    /// Panics when the persisted CA identity or key cannot be parsed.
    fn stored_pair(tls_dir: &Path, prefix: &str) -> (String, String) {
        let bytes = h3s_certs::private::read(&tls_dir.join("cluster-pki.json"), 1024 * 1024)
            .expect("pki read");
        let value: serde_json::Value = serde_json::from_slice(&bytes).expect("pki json");
        let cert_pointer = format!("{prefix}/certificate_pem");
        let key_pointer = format!("{prefix}/private_key_pem");
        let cert = value
            .pointer(&cert_pointer)
            .and_then(serde_json::Value::as_str)
            .expect("certificate")
            .to_owned();
        let key = value
            .pointer(&key_pointer)
            .and_then(serde_json::Value::as_str)
            .expect("private key")
            .to_owned();
        (cert, key)
    }

    /// # Panics
    /// Panics when the persisted identity key pair is invalid.
    fn stored_identity(tls_dir: &Path, prefix: &str) -> Identity {
        let (cert, key) = stored_pair(tls_dir, prefix);
        Identity::from_pem(cert, key).expect("identity")
    }

    /// # Panics
    /// Panics when fixture signing material cannot mint a node leaf.
    fn sign_node_identity(cert_pem: &str, key_pem: &str, node: &str) -> Identity {
        let key = rcgen::KeyPair::generate().expect("leaf key");
        let issuer_key = rcgen::KeyPair::from_pem(key_pem).expect("issuer key");
        let issuer = rcgen::Issuer::from_ca_cert_pem(cert_pem, issuer_key).expect("issuer");
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, format!("system:node:{node}"));
        params
            .distinguished_name
            .push(rcgen::DnType::OrganizationName, "system:nodes");
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let cert = params.signed_by(&key, &issuer).expect("signed").pem();
        Identity::from_pem(cert, key.serialize_pem()).expect("identity")
    }

    fn rotate_args(fx: &Fixture, phase: RotationPhase, confirm: bool) -> CertsArgs {
        CertsArgs {
            command: CertsCommand::RotateCa(RotateCaArgs {
                phase,
                data_dir: fx.data_dir.clone(),
                write_kubeconfig: None,
                tls_san: Vec::new(),
                confirm,
            }),
        }
    }

    /// # Panics
    /// Panics when the rotated bundle cannot be reloaded from disk.
    fn reload_pki(fx: &Fixture) -> ClusterPki {
        ClusterPki::open_or_create(&fx.tls_dir, &fx.names).expect("reload pki")
    }

    /// # Panics
    /// Panics when a private file mode is not 0600.
    fn assert_mode_0600(path: &Path) {
        let mode = fs::metadata(path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{} must be 0600", path.display());
    }

    /// # Panics
    /// Panics when exports, kubeconfig, or restart checks differ from rotated PKI.
    fn assert_exports_kubeconfig_restart(fx: &Fixture, pki: &ClusterPki) {
        for path in [fx.server_dir.join("ca.crt"), fx.tls_dir.join("ca.crt")] {
            let contents = fs::read_to_string(&path).expect("ca export");
            assert_eq!(contents, pki.ca_pem(), "{}", path.display());
            assert_mode_0600(&path);
            crate::ensure_ca_export(&path, pki.ca_pem()).expect("restart ca export check");
        }
        let expected = pki
            .kubeconfig(ENDPOINT, pki.admin())
            .expect("expected kubeconfig");
        let actual = fs::read_to_string(&fx.kubeconfig_path).expect("kubeconfig");
        assert_eq!(actual, expected, "admin kubeconfig updated");
        assert_mode_0600(&fx.kubeconfig_path);
    }

    /// # Panics
    /// Panics when join token hashes or secrets do not match the rotated CA.
    fn assert_tokens(fx: &Fixture, ca_pem: &str) {
        let expected_hash = hex_digest(ca_pem);
        for (path, secret) in [
            (fx.server_dir.join("node-token"), NODE_SECRET),
            (fx.server_dir.join("token"), LEGACY_SECRET),
        ] {
            let token = fs::read_to_string(&path).expect("token");
            let trimmed = token.trim();
            assert_eq!(
                secure_token_ca_hash(trimmed),
                Some(expected_hash.as_str()),
                "{} hash",
                path.display()
            );
            assert!(
                trimmed.ends_with(&format!("::{secret}")),
                "{} preserves secret",
                path.display()
            );
            assert_mode_0600(&path);
        }
    }

    /// # Panics
    /// Panics when staged CA trust or unchanged leaves differ.
    fn assert_stage_state(fx: &Fixture, pki: &ClusterPki) {
        let bundle = parse_ca_bundle_pem(pki.ca_pem().as_bytes()).expect("bundle");
        assert_eq!(bundle.len(), 2, "stage bundle has both CAs");
        assert_eq!(
            pki.admin().certificate_pem(),
            fx.old_admin.certificate_pem(),
            "stage preserves admin leaf"
        );
        assert_eq!(pki.server().certificate_pem(), fx.old_server_pem);
        assert!(
            validate_node_client_identity(pki.ca_pem(), &fx.old_node, "ca1").is_ok(),
            "CA1 leaf trusted"
        );
        let (cert, key) = stored_pair(&fx.tls_dir, "/staged_ca");
        let ca2_node = sign_node_identity(&cert, &key, "ca2");
        assert!(
            validate_node_client_identity(pki.ca_pem(), &ca2_node, "ca2").is_ok(),
            "CA2 leaf trusted"
        );
    }

    /// # Panics
    /// Panics when staging does not update exports, tokens, and trust as required.
    fn stage_checks(fx: &Fixture) {
        run(rotate_args(fx, RotationPhase::Stage, false)).expect("stage");
        let pki = reload_pki(fx);
        assert_stage_state(fx, &pki);
        assert_exports_kubeconfig_restart(fx, &pki);
        assert_tokens(fx, pki.ca_pem());
    }

    /// # Panics
    /// Panics when CA2-only, CA1-only, dual, or retired-client trust differs at cutover.
    fn assert_cutover_handshakes(pki: &ClusterPki, fx: &Fixture, ca2_pem: &str) {
        let server = pki.server_config().expect("server");
        let dual = pki.client_config(None).expect("dual client");
        assert!(tls_handshake(server, dual), "dual client trusts CA2 server");
        let server = pki.server_config().expect("server");
        let ca2_only = client_trusting_only(ca2_pem);
        assert!(
            tls_handshake(server, ca2_only),
            "CA2-only client trusts CA2 server"
        );
        let server = pki.server_config().expect("server");
        let ca1_only = client_trusting_only(&fx.ca1_pem);
        assert!(
            !tls_handshake(server, ca1_only),
            "CA1-only client rejects CA2 server"
        );
        let server = pki.server_config().expect("server");
        let old_client = pki.client_config(Some(&fx.old_admin)).expect("old client");
        assert!(
            tls_handshake(server, old_client),
            "dual-trust client with old CA1 admin accepted"
        );
    }

    /// # Panics
    /// Panics when cutover does not switch signer, leaves, exports, and tokens.
    fn cutover_checks(fx: &Fixture, ca2_pem: &str) {
        run(rotate_args(fx, RotationPhase::Cutover, false)).expect("cutover");
        let pki = reload_pki(fx);
        let bundle = parse_ca_bundle_pem(pki.ca_pem().as_bytes()).expect("bundle");
        assert_eq!(bundle.len(), 2, "cutover bundle has both CAs");
        assert_ne!(
            pki.admin().certificate_pem(),
            fx.old_admin.certificate_pem()
        );
        assert_ne!(pki.server().certificate_pem(), fx.old_server_pem);
        assert!(
            validate_node_client_identity(pki.ca_pem(), &fx.old_node, "ca1").is_ok(),
            "old CA1 leaf still trusted during cutover"
        );
        let new_node = pki
            .issue_client("system:node:ca2", Some("system:nodes"))
            .expect("ca2 leaf");
        assert!(validate_node_client_identity(ca2_pem, &new_node, "ca2").is_ok());
        assert!(validate_node_client_identity(&fx.ca1_pem, &new_node, "ca2").is_err());
        assert_exports_kubeconfig_restart(fx, &pki);
        assert_tokens(fx, pki.ca_pem());
        assert_cutover_handshakes(&pki, fx, ca2_pem);
    }

    /// # Panics
    /// Panics when finalize without confirm mutates disk.
    fn finalize_without_confirm_checks(fx: &Fixture) {
        let paths = [
            fx.tls_dir.join("cluster-pki.json"),
            fx.server_dir.join("ca.crt"),
            fx.tls_dir.join("ca.crt"),
            fx.kubeconfig_path.clone(),
            fx.server_dir.join("node-token"),
            fx.server_dir.join("token"),
        ];
        let before: Vec<Vec<u8>> = paths
            .iter()
            .map(|path| fs::read(path).expect("read before"))
            .collect();
        let error = run(rotate_args(fx, RotationPhase::Finalize, false))
            .expect_err("finalize without confirm rejected");
        let text = error.to_string();
        assert!(text.contains("--confirm"), "{text}");
        assert!(text.contains("operator attestation"), "{text}");
        assert!(text.contains("previous root CA"), "{text}");
        let after: Vec<Vec<u8>> = paths
            .iter()
            .map(|path| fs::read(path).expect("read after"))
            .collect();
        assert_eq!(after, before, "rejected finalize must not mutate disk");
    }

    /// # Panics
    /// Panics when finalize leaves old CA trust active.
    fn finalize_with_confirm_checks(fx: &Fixture, ca2_pem: &str) {
        run(rotate_args(fx, RotationPhase::Finalize, true)).expect("finalize");
        let pki = reload_pki(fx);
        let bundle = parse_ca_bundle_pem(pki.ca_pem().as_bytes()).expect("bundle");
        assert_eq!(bundle.len(), 1, "final bundle has one CA");
        assert_eq!(pki.ca_pem(), ca2_pem, "final CA is staged CA");
        assert_exports_kubeconfig_restart(fx, &pki);
        assert_tokens(fx, pki.ca_pem());
        assert!(
            validate_node_client_identity(pki.ca_pem(), &fx.old_node, "ca1").is_err(),
            "old CA1 node leaf rejected"
        );
        let server = pki.server_config().expect("server");
        let old_client = pki.client_config(Some(&fx.old_admin)).expect("old client");
        assert!(
            !tls_handshake(server, old_client),
            "old CA1 client rejected"
        );
        let server = pki.server_config().expect("server");
        let admin = pki.client_config(Some(pki.admin())).expect("admin client");
        assert!(tls_handshake(server, admin), "final CA2 client accepted");
    }

    /// # Panics
    /// Panics when any CLI parsing expectation or finalize confirmation differs.
    #[test]
    fn rotate_ca_cli_parses_phases_defaults_and_finalize_confirmation() {
        for (value, expected) in [
            ("stage", RotationPhase::Stage),
            ("cutover", RotationPhase::Cutover),
            ("finalize", RotationPhase::Finalize),
        ] {
            let args = parse_rotate_args(&["--phase", value, "--confirm"]);
            assert_eq!(args.phase, expected);
            assert_eq!(args.data_dir, Path::new(DEFAULT_DATA_DIR));
        }
        let args = parse_rotate_args(&[
            "--phase",
            "stage",
            "--data-dir",
            "/tmp/h3s-data",
            "--write-kubeconfig",
            "/tmp/admin.yaml",
            "--tls-san",
            "a.example,10.0.0.2",
            "--tls-san",
            "b.example",
        ]);
        assert_eq!(args.data_dir, Path::new("/tmp/h3s-data"));
        assert_eq!(
            args.write_kubeconfig.as_deref(),
            Some(Path::new("/tmp/admin.yaml"))
        );
        assert_eq!(args.tls_san, vec!["a.example", "10.0.0.2", "b.example"]);
        let error = Multicall::try_parse_from(["h3s", "certs", "rotate-ca", "--phase", "finalize"])
            .expect_err("finalize without confirm rejected");
        assert!(error.to_string().contains("--confirm"), "{error}");
    }

    /// # Panics
    /// Panics when the parsed certs subcommand pattern is not returned.
    fn parse_rotate_args(extra: &[&str]) -> RotateCaArgs {
        let mut argv = vec!["h3s", "certs", "rotate-ca"];
        argv.extend_from_slice(extra);
        let parsed = Multicall::try_parse_from(argv).expect("parse rotate-ca");
        let args = match parsed {
            Multicall::H3s(H3sCli {
                command:
                    Command::Certs(CertsArgs {
                        command: CertsCommand::RotateCa(args),
                    }),
            }) => Some(args),
            _ => None,
        };
        args.expect("expected certs rotate-ca")
    }

    /// # Panics
    /// Panics when summary output omits fingerprints, counts, or guidance.
    #[test]
    fn rotation_output_reports_summary_and_phase_guidance() {
        let root = tempfile::tempdir().expect("tempdir");
        let dir = root.path().join("tls");
        let names = vec!["localhost".to_owned()];
        ClusterPki::open_or_create(&dir, &names).expect("pki");
        let (_, stage) =
            ClusterPki::rotate_ca(&dir, &names, h3s_certs::CaRotationPhase::Stage).expect("stage");
        let text = rotation_output(RotationPhase::Stage, &stage);
        assert!(text.contains("phase: stage"), "{text}");
        assert!(text.contains(&stage.active_ca_fingerprint), "{text}");
        assert!(text.contains("trusted CA count: 2"), "{text}");
        assert!(text.to_ascii_lowercase().contains("distribute"), "{text}");
        assert!(text.to_ascii_lowercase().contains("join tokens"), "{text}");
        let (_, cut) = ClusterPki::rotate_ca(&dir, &names, h3s_certs::CaRotationPhase::Cutover)
            .expect("cutover");
        let text = rotation_output(RotationPhase::Cutover, &cut);
        assert!(
            text.to_ascii_lowercase().contains("rolling-restart"),
            "{text}"
        );
        assert!(
            text.to_ascii_lowercase().contains("nodes are ready"),
            "{text}"
        );
        let (_, done) = ClusterPki::rotate_ca(&dir, &names, h3s_certs::CaRotationPhase::Finalize)
            .expect("finalize");
        let text = rotation_output(RotationPhase::Finalize, &done);
        assert!(text.contains("trusted CA count: 1"), "{text}");
        assert!(
            text.to_ascii_lowercase().contains("previous ca retired"),
            "{text}"
        );
    }

    /// # Panics
    /// Panics when the full three-phase offline rollover expectations differ.
    #[test]
    fn offline_rotate_ca_cli_end_to_end_three_phase_rollover() {
        let fx = fixture();
        stage_checks(&fx);
        let (ca2_cert, ca2_key) = stored_pair(&fx.tls_dir, "/staged_ca");
        let ca2_identity = Identity::from_pem(ca2_cert, ca2_key).expect("ca2");
        cutover_checks(&fx, ca2_identity.certificate_pem());
        finalize_without_confirm_checks(&fx);
        finalize_with_confirm_checks(&fx, ca2_identity.certificate_pem());
    }

    fn exchange_io(stream: &mut (impl std::io::Read + std::io::Write)) -> bool {
        stream
            .write_all(b"x")
            .and_then(|()| stream.flush())
            .and_then(|()| {
                let mut byte = [0u8; 1];
                stream.read_exact(&mut byte)
            })
            .is_ok()
    }

    /// # Panics
    /// Panics when TLS handshake helper setup fails or times out.
    fn tls_handshake(
        server_config: rustls::ServerConfig,
        client_config: rustls::ClientConfig,
    ) -> bool {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let server = std::thread::spawn(move || {
            let Ok((tcp, _)) = listener.accept() else {
                return false;
            };
            let connection =
                rustls::ServerConnection::new(Arc::new(server_config)).expect("server conn");
            let mut stream = rustls::StreamOwned::new(connection, tcp);
            let timeout = Some(std::time::Duration::from_secs(5));
            stream.sock.set_read_timeout(timeout).expect("timeout");
            stream.sock.set_write_timeout(timeout).expect("timeout");
            exchange_io(&mut stream)
        });
        let tcp = std::net::TcpStream::connect(address).expect("connect");
        let name = rustls::pki_types::ServerName::try_from("localhost".to_owned()).expect("name");
        let connection =
            rustls::ClientConnection::new(Arc::new(client_config), name).expect("client conn");
        let mut stream = rustls::StreamOwned::new(connection, tcp);
        let timeout = Some(std::time::Duration::from_secs(5));
        stream.sock.set_read_timeout(timeout).expect("timeout");
        stream.sock.set_write_timeout(timeout).expect("timeout");
        let client_ok = exchange_io(&mut stream);
        let server_ok = server.join().unwrap_or(false);
        client_ok && server_ok
    }

    /// # Panics
    /// Panics when a trust-only client config cannot be built.
    fn client_trusting_only(ca_pem: &str) -> rustls::ClientConfig {
        let roots = root_store_from_pem(ca_pem.as_bytes()).expect("roots");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(roots)
            .with_no_client_auth()
    }

    /// # Panics
    /// Panics when SAN parsing helpers disagree with expected IP, DNS, or PEM handling.
    #[test]
    fn server_san_helpers_parse_ips_dns_and_reject_bad_certificates() {
        assert_eq!(
            ip_bytes_string(&[127, 0, 0, 1]).as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(
            ip_bytes_string(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]).as_deref(),
            Some("::1")
        );
        assert_eq!(ip_bytes_string(&[1, 2, 3]), None);
        let dns = GeneralName::DNSName("node.example");
        assert_eq!(general_name_string(&dns).as_deref(), Some("node.example"));
        assert_eq!(general_name_string(&GeneralName::URI("https://x")), None);
        assert!(parse_server_sans("not pem").is_err());
        assert!(
            parse_server_sans("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----")
                .is_err()
        );
    }

    /// # Panics
    /// Panics when existing SAN fallback, explicit override, or bad JSON checks differ.
    #[test]
    fn server_names_uses_existing_sans_falls_back_and_honors_explicit_override() {
        let root = tempfile::tempdir().expect("tempdir");
        let dir = root.path().join("tls");
        h3s_certs::private::directory(&dir).expect("dir");
        let key = rcgen::KeyPair::generate().expect("key");
        let params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
        let cert = params.self_signed(&key).expect("cert");
        let body = serde_json::json!({"server": {"certificate_pem": cert.pem()}});
        h3s_certs::private::write(
            &dir.join("cluster-pki.json"),
            body.to_string().as_bytes(),
            false,
        )
        .expect("write");
        assert_eq!(
            existing_server_names(&dir).expect("fallback"),
            vec!["127.0.0.1".to_owned(), "localhost".to_owned()]
        );
        let explicit = vec!["override.example".to_owned()];
        assert_eq!(server_names(&dir, &explicit).expect("explicit"), explicit);
        let bad = root.path().join("bad");
        h3s_certs::private::directory(&bad).expect("bad dir");
        let missing = serde_json::json!({"server": {}});
        h3s_certs::private::write(
            &bad.join("cluster-pki.json"),
            missing.to_string().as_bytes(),
            false,
        )
        .expect("write bad");
        assert!(existing_server_names(&bad).is_err());
    }

    /// # Panics
    /// Panics when token rotation or kubeconfig target resolution differs.
    #[test]
    fn token_rotation_and_kubeconfig_target_cover_edge_cases() {
        let ca_new = "-----BEGIN CERTIFICATE-----\nnew\n-----END CERTIFICATE-----\n";
        let old = "old-ca";
        let secret = "0123456789abcdef0123456789abcdef";
        let old_token = secure_token(old, secret);
        let updated = rotated_token_text(&format!("{old_token}\n"), ca_new).expect("rotate");
        assert_eq!(updated, secure_token(ca_new, secret));
        assert!(rotated_token_text("plain-token", ca_new).is_err());
        assert!(rotated_token_text(&format!("K10{}::", hex_digest(old)), ca_new).is_err());
        let root = tempfile::tempdir().expect("tempdir");
        let data = root.path().join("data");
        fs::create_dir_all(&data).expect("data");
        assert_eq!(kubeconfig_target(None, &data), data.join("h3s.yaml"));
        fs::write(data.join("h3s.yaml"), "primary").expect("primary");
        let nested = data.join("server");
        fs::create_dir_all(&nested).expect("server");
        fs::write(nested.join("h3s.yaml"), "nested").expect("nested");
        assert_eq!(kubeconfig_target(None, &data), data.join("h3s.yaml"));
        fs::remove_file(data.join("h3s.yaml")).expect("remove primary");
        assert_eq!(kubeconfig_target(None, &data), nested.join("h3s.yaml"));
        let explicit = root.path().join("explicit.yaml");
        assert_eq!(kubeconfig_target(Some(&explicit), &data), explicit);
        assert_eq!(parent_directory(Path::new("file")), Path::new("."));
    }

    /// # Panics
    /// Panics when endpoint parsing or missing-file updates behave differently.
    #[test]
    fn kubeconfig_endpoint_and_missing_export_or_token_updates_are_errors_or_noops() {
        assert!(kubeconfig_endpoint("not json").is_err());
        assert!(kubeconfig_endpoint("{}").is_err());
        let endpoint =
            kubeconfig_endpoint(r#"{"clusters":[{"cluster":{"server":"https://x:6443"}}]}"#)
                .expect("endpoint");
        assert_eq!(endpoint, "https://x:6443");
        let root = tempfile::tempdir().expect("tempdir");
        let dir = root.path().join("server");
        h3s_certs::private::directory(&dir).expect("dir");
        let tls = dir.join("tls");
        h3s_certs::private::directory(&tls).expect("tls");
        update_ca_exports(&dir, &tls, "new-ca").expect("no exports ok");
        assert!(!dir.join("ca.crt").exists());
        update_token_if_present(&dir.join("node-token"), "new-ca").expect("no token ok");
        assert!(!dir.join("node-token").exists());
        let pki_root = tempfile::tempdir().expect("pki");
        let pki_dir = pki_root.path().join("tls");
        let pki = ClusterPki::open_or_create(&pki_dir, &["localhost".to_owned()]).expect("pki");
        let missing = dir.join("missing.yaml");
        update_existing_kubeconfig(&missing, &pki).expect("missing kubeconfig ok");
        assert!(!missing.exists());
    }

    /// # Panics
    /// Panics when kubeconfig replacement ignores mode or existence checks.
    #[test]
    fn replace_kubeconfig_requires_private_existing_file() {
        let root = tempfile::tempdir().expect("tempdir");
        let dir = root.path().join("private");
        h3s_certs::private::directory(&dir).expect("dir");
        let missing = dir.join("missing.yaml");
        assert!(kubeconfig::replace_kubeconfig(&missing, "x").is_err());
        let path = dir.join("kubeconfig");
        kubeconfig::write_kubeconfig(&path, "first").expect("write");
        kubeconfig::replace_kubeconfig(&path, "second").expect("replace");
        assert_eq!(fs::read_to_string(&path).expect("read"), "second");
        assert_eq!(
            fs::metadata(&path).expect("meta").permissions().mode() & 0o777,
            0o600
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
        assert!(kubeconfig::replace_kubeconfig(&path, "third").is_err());
        let bare = tempfile::Builder::new()
            .prefix("h3s-kubeconfig-relative-")
            .tempfile_in(".")
            .expect("bare temp");
        let name = bare.path().file_name().expect("file name").to_owned();
        drop(bare);
        let relative = Path::new(&name);
        kubeconfig::write_kubeconfig(relative, "first").expect("relative write");
        kubeconfig::replace_kubeconfig(relative, "second").expect("relative replace");
        assert_eq!(
            fs::read_to_string(relative).expect("read relative"),
            "second"
        );
        fs::remove_file(relative).expect("cleanup relative");
    }

    /// # Panics
    /// Panics when explicit kubeconfig or explicit TLS SAN flags are not honored.
    #[test]
    fn stage_updates_explicit_kubeconfig_path_and_uses_explicit_tls_sans() {
        let fx = fixture();
        let alt = fx.data_dir.join("alt.yaml");
        let pki = ClusterPki::open_or_create(&fx.tls_dir, &fx.names).expect("pki");
        let kubeconfig = pki.kubeconfig(ENDPOINT, pki.admin()).expect("kc");
        kubeconfig::write_kubeconfig(&alt, &kubeconfig).expect("alt kc");
        let args = CertsArgs {
            command: CertsCommand::RotateCa(RotateCaArgs {
                phase: RotationPhase::Stage,
                data_dir: fx.data_dir.clone(),
                write_kubeconfig: Some(alt.clone()),
                tls_san: fx.names.clone(),
                confirm: false,
            }),
        };
        run(args).expect("stage explicit");
        let staged = reload_pki(&fx);
        assert_eq!(
            fs::read_to_string(&alt).expect("alt"),
            staged
                .kubeconfig(ENDPOINT, staged.admin())
                .expect("expected")
        );
        assert_eq!(
            fs::read_to_string(&fx.kubeconfig_path).expect("default"),
            pki.kubeconfig(ENDPOINT, pki.admin()).expect("old")
        );
    }

    /// # Panics
    /// Panics when the parsed test command is not an h3s applet command.
    fn parse_multicall(argv: &[&str]) -> Multicall {
        Multicall::try_parse_from(argv).expect("parse command")
    }

    /// # Panics
    /// Panics when the parsed command is not an h3s applet command.
    fn command_from_owned(argv: Vec<String>) -> Command {
        let parsed = Multicall::try_parse_from(argv).expect("parse command");
        let command = match parsed {
            Multicall::H3s(H3sCli { command }) => Some(command),
            _ => None,
        };
        command.expect("expected h3s applet command")
    }

    /// # Panics
    /// Panics when a temporary path is not UTF-8.
    fn path_string(path: PathBuf) -> String {
        path.into_os_string().into_string().expect("utf8 path")
    }

    /// # Panics
    /// Panics when JSON log format classification differs for online commands.
    #[test]
    fn command_log_format_covers_json_arms() {
        for argv in [
            vec!["h3s", "server", "--log-format", "json"],
            vec![
                "h3s",
                "agent",
                "--kubeconfig",
                "/tmp/missing.yaml",
                "--node-name",
                "worker",
                "--node-ip",
                "192.0.2.2",
                "--log-format",
                "json",
            ],
            vec!["h3s", "runtime-info", "--log-format", "json"],
        ] {
            let parsed = parse_multicall(&argv);
            assert_eq!(crate::command_log_format(&parsed), crate::LogFormat::Json);
        }
    }

    /// # Panics
    /// Panics when text log format classification differs for offline commands.
    #[test]
    fn command_log_format_covers_text_arms() {
        for argv in [
            vec!["h3s", "token", "rotate", "--data-dir", "/tmp/data"],
            vec![
                "h3s",
                "backup",
                "--data-dir",
                "/tmp/data",
                "--output",
                "/tmp/out",
            ],
            vec![
                "h3s",
                "restore",
                "--data-dir",
                "/tmp/data",
                "--from",
                "/tmp/out",
            ],
            vec!["h3s", "certs", "rotate-ca", "--phase", "stage"],
        ] {
            let parsed = parse_multicall(&argv);
            assert_eq!(crate::command_log_format(&parsed), crate::LogFormat::Text);
        }
    }

    /// # Panics
    /// Panics when an online command fixture path is not UTF-8.
    fn online_dispatch_cases(root: &Path) -> Vec<(&'static str, Vec<String>)> {
        let data = path_string(root.join("srv"));
        let kubeconfig = path_string(root.join("missing.yaml"));
        vec![
            (
                "server",
                vec![
                    "h3s".into(),
                    "server".into(),
                    "--store=postgres".into(),
                    "--disable-agent".into(),
                    "--data-dir".into(),
                    data,
                ],
            ),
            (
                "agent",
                vec![
                    "h3s".into(),
                    "agent".into(),
                    "--kubeconfig".into(),
                    kubeconfig,
                    "--node-name".into(),
                    "worker".into(),
                    "--node-ip".into(),
                    "192.0.2.2".into(),
                ],
            ),
            (
                "runtime",
                vec![
                    "h3s".into(),
                    "runtime-info".into(),
                    "--container-runtime-endpoint".into(),
                    "unix:///nonexistent-h3s-cri.sock".into(),
                ],
            ),
        ]
    }

    /// # Panics
    /// Panics when online command dispatch does not return its expected error.
    #[tokio::test]
    async fn command_dispatch_online_arms_return_errors() {
        let root = tempfile::tempdir().expect("tempdir");
        for (label, argv) in online_dispatch_cases(root.path()) {
            let command = command_from_owned(argv);
            let result = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                crate::run_command(command),
            )
            .await;
            assert!(result.expect("dispatch completes").is_err(), "{label}");
        }
    }

    /// # Panics
    /// Panics when offline command dispatch or the unsupported wildcard differs.
    #[tokio::test]
    async fn command_dispatch_offline_arms_and_wildcard_return_errors() {
        let root = tempfile::tempdir().expect("tempdir");
        let missing = path_string(root.path().join("missing"));
        let output = path_string(root.path().join("out"));
        let cases = [
            vec!["h3s", "token", "rotate", "--data-dir", &missing],
            vec!["h3s", "backup", "--data-dir", &missing, "--output", &output],
            vec!["h3s", "restore", "--data-dir", &missing, "--from", &output],
            vec![
                "h3s",
                "certs",
                "rotate-ca",
                "--phase",
                "finalize",
                "--confirm",
                "--data-dir",
                &missing,
            ],
        ];
        for argv in cases {
            let argv: Vec<String> = argv.into_iter().map(str::to_owned).collect();
            let command = command_from_owned(argv);
            let result = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                crate::run_command(command),
            )
            .await;
            assert!(result.expect("dispatch completes").is_err());
        }
        let server = command_from_owned(vec!["h3s".into(), "server".into()]);
        assert!(
            crate::run_offline_tail(server).is_err(),
            "online command rejected by offline tail"
        );
    }

    /// # Panics
    /// Panics when certs dispatch does not run the rotate-ca command.
    #[tokio::test]
    async fn command_dispatch_certs_arm_runs_stage() {
        let fx = fixture();
        let argv = vec![
            "h3s".into(),
            "certs".into(),
            "rotate-ca".into(),
            "--phase".into(),
            "stage".into(),
            "--data-dir".into(),
            path_string(fx.data_dir.clone()),
        ];
        let command = command_from_owned(argv);
        let result = crate::run_command(command).await;
        assert!(result.is_ok(), "certs stage dispatch succeeds");
        assert_stage_state(&fx, &reload_pki(&fx));
    }
}
