//! Minimal kubeconfig loader for stock Kubernetes / GKE node join.
//!
//! Only the current context's cluster CA and node client certificate/key are
//! used. The file must be a private regular file; contents, keys and errors
//! never include credential material.

use crate::{endpoint, Error, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use h3s_certs::{private, Identity};
use reqwest::Url;
use serde::Deserialize;
use std::path::{Path, PathBuf};

const MAX_FILE: u64 = 1024 * 1024;

/// Resolved stock Kubernetes connection identity.
#[derive(Debug)]
pub(crate) struct LoadedKubeconfig {
    pub(crate) server: Url,
    pub(crate) ca_pem: String,
    pub(crate) tls: rustls::ClientConfig,
}

#[derive(Debug, Deserialize)]
struct Kubeconfig {
    #[serde(rename = "current-context")]
    current_context: Option<String>,
    #[serde(default)]
    contexts: Vec<NamedContext>,
    #[serde(default)]
    clusters: Vec<NamedCluster>,
    #[serde(default)]
    users: Vec<NamedUser>,
}

#[derive(Debug, Deserialize)]
struct NamedContext {
    name: String,
    #[serde(default)]
    context: Context,
}

#[derive(Debug, Default, Deserialize)]
struct Context {
    cluster: Option<String>,
    user: Option<String>,
}

#[derive(Debug, Deserialize)]
struct NamedCluster {
    name: String,
    #[serde(default)]
    cluster: Cluster,
}

#[derive(Debug, Default, Deserialize)]
struct Cluster {
    server: Option<String>,
    #[serde(rename = "certificate-authority-data")]
    ca_data: Option<String>,
    #[serde(rename = "certificate-authority")]
    ca_file: Option<String>,
}

#[derive(Debug, Deserialize)]
struct NamedUser {
    name: String,
    #[serde(default)]
    user: User,
}

#[derive(Debug, Default, Deserialize)]
struct User {
    #[serde(rename = "client-certificate-data")]
    cert_data: Option<String>,
    #[serde(rename = "client-certificate")]
    cert_file: Option<String>,
    #[serde(rename = "client-key-data")]
    key_data: Option<String>,
    #[serde(rename = "client-key")]
    key_file: Option<String>,
}

struct Selection<'a> {
    cluster: &'a Cluster,
    user: &'a User,
}

fn nonempty(value: &Option<String>) -> Option<&str> {
    value.as_deref().filter(|value| !value.is_empty())
}

/// Parse kubeconfig YAML without exposing its source text.
///
/// # Errors
/// Returns an error for malformed YAML.
fn parse(bytes: &[u8]) -> Result<Kubeconfig> {
    match serde_yaml::from_slice(bytes) {
        Ok(config) => Ok(config),
        Err(_) => Err(Error::Kubeconfig("malformed kubeconfig".into())),
    }
}

/// Require both cluster and user names in the selected context.
///
/// # Errors
/// Returns an error when either name is missing or empty.
fn context_names(context: &Context) -> Result<(&str, &str)> {
    let cluster = nonempty(&context.cluster)
        .ok_or_else(|| Error::Kubeconfig("kubeconfig context cluster is required".into()))?;
    let user = nonempty(&context.user)
        .ok_or_else(|| Error::Kubeconfig("kubeconfig context user is required".into()))?;
    Ok((cluster, user))
}

/// Resolve the current context's cluster and user entries.
///
/// # Errors
/// Returns an error when current-context, cluster or user is missing.
fn select(config: &Kubeconfig) -> Result<Selection<'_>> {
    let name = nonempty(&config.current_context)
        .ok_or_else(|| Error::Kubeconfig("kubeconfig current-context is required".into()))?;
    let context = config
        .contexts
        .iter()
        .find(|entry| entry.name == name)
        .map(|entry| &entry.context)
        .ok_or_else(|| Error::Kubeconfig("kubeconfig current-context not found".into()))?;
    let (cluster_name, user_name) = context_names(context)?;
    let cluster = config
        .clusters
        .iter()
        .find(|entry| entry.name == cluster_name)
        .map(|entry| &entry.cluster)
        .ok_or_else(|| Error::Kubeconfig("kubeconfig cluster not found".into()))?;
    let user = config
        .users
        .iter()
        .find(|entry| entry.name == user_name)
        .map(|entry| &entry.user)
        .ok_or_else(|| Error::Kubeconfig("kubeconfig user not found".into()))?;
    Ok(Selection { cluster, user })
}

fn resolve_path(base_dir: &Path, file: &str) -> PathBuf {
    let path = Path::new(file);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base_dir.join(path)
    }
}

/// Decode base64 PEM data into UTF-8 text.
///
/// # Errors
/// Returns an error for invalid base64 or non-UTF-8 decoded data.
fn decode_pem(data: &str, what: &str) -> Result<String> {
    let bytes = match STANDARD.decode(data) {
        Ok(bytes) => bytes,
        Err(error) => {
            return Err(Error::Kubeconfig(format!(
                "invalid kubeconfig {what} base64: {error}"
            )))
        }
    };
    match String::from_utf8(bytes) {
        Ok(text) => Ok(text),
        Err(_) => Err(Error::Kubeconfig(format!("kubeconfig {what} is not UTF-8"))),
    }
}

/// Read a private PEM file as UTF-8 text.
///
/// # Errors
/// Returns an error for unsafe/unreadable files or non-UTF-8 content.
fn read_pem(path: &Path, what: &str) -> Result<String> {
    let bytes = private::read(path, MAX_FILE)?;
    match String::from_utf8(bytes) {
        Ok(text) => Ok(text),
        Err(_) => Err(Error::Kubeconfig(format!("kubeconfig {what} is not UTF-8"))),
    }
}

/// Resolve inline base64 data or a relative/absolute PEM file path.
///
/// # Errors
/// Returns an error when neither source is present or the source is invalid.
fn resolve_pem(
    data: &Option<String>,
    file: &Option<String>,
    base_dir: &Path,
    what: &str,
) -> Result<String> {
    if let Some(data) = nonempty(data) {
        return decode_pem(data, what);
    }
    if let Some(file) = nonempty(file) {
        return read_pem(&resolve_path(base_dir, file), what);
    }
    Err(Error::Kubeconfig(format!("kubeconfig missing {what}")))
}

/// Load the CA and node identity and build the verified rustls client config.
///
/// # Errors
/// Returns an error for missing CA/client credentials, a mismatched key pair,
/// an untrusted chain or a certificate subject that does not match the node.
fn materials(
    cluster: &Cluster,
    user: &User,
    base_dir: &Path,
    node_name: &str,
) -> Result<(String, rustls::ClientConfig)> {
    let ca_pem = resolve_pem(
        &cluster.ca_data,
        &cluster.ca_file,
        base_dir,
        "certificate authority",
    )?;
    let cert_pem = resolve_pem(
        &user.cert_data,
        &user.cert_file,
        base_dir,
        "client certificate",
    )?;
    let key_pem = resolve_pem(&user.key_data, &user.key_file, base_dir, "client key")?;
    let identity = Identity::from_pem(cert_pem, key_pem)?;
    let tls = h3s_certs::node_client_config(&ca_pem, &identity, node_name)?;
    Ok((ca_pem, tls))
}

/// Validate the cluster server as an HTTPS origin without userinfo/path/query.
///
/// # Errors
/// Returns an error when the server is missing or not a valid HTTPS origin.
fn server_origin(cluster: &Cluster) -> Result<Url> {
    let server = nonempty(&cluster.server)
        .ok_or_else(|| Error::Kubeconfig("kubeconfig cluster server is required".into()))?;
    endpoint(server)
}

/// Load and validate a private kubeconfig for the exact node identity.
///
/// # Errors
/// Returns an error for missing, unreadable or non-private files, malformed
/// fields, non-HTTPS origins, missing client credentials, or a client
/// certificate that does not match `system:node:<node_name>` in `system:nodes`.
pub(crate) fn load(path: &Path, node_name: &str) -> Result<LoadedKubeconfig> {
    let bytes = private::read(path, MAX_FILE)?;
    let config = parse(&bytes)?;
    let selection = select(&config)?;
    let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let (ca_pem, tls) = materials(selection.cluster, selection.user, base_dir, node_name)?;
    let server = server_origin(selection.cluster)?;
    Ok(LoadedKubeconfig {
        server,
        ca_pem,
        tls,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use h3s_certs::ClusterPki;
    use std::os::unix::fs::PermissionsExt;

    struct Fixture {
        _dir: tempfile::TempDir,
        pki: ClusterPki,
        cert_pem: String,
        key_pem: String,
    }

    /// Create a 0700 temporary directory for private-file fixtures.
    ///
    /// # Panics
    /// Panics when the temporary directory or its mode cannot be created.
    fn tempdir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    /// Generate a test CA, node key and node certificate.
    ///
    /// # Errors
    /// Returns an error when the test PKI or node key/certificate cannot be generated.
    fn fixture() -> Result<Fixture> {
        let dir = tempdir();
        let pki = ClusterPki::open_or_create(
            &dir.path().join("tls"),
            &["localhost".into(), "127.0.0.1".into()],
        )?;
        let (key_pem, csr_pem) = h3s_certs::node_key_and_csr()?;
        let cert_pem = pki.sign_node_csr("worker", &csr_pem)?;
        Ok(Fixture {
            _dir: dir,
            pki,
            cert_pem,
            key_pem,
        })
    }

    fn yaml_data(server: &str, ca: &str, cert: &str, key: &str) -> String {
        let ca = STANDARD.encode(ca.as_bytes());
        let cert = STANDARD.encode(cert.as_bytes());
        let key = STANDARD.encode(key.as_bytes());
        format!(
            "apiVersion: v1\nkind: Config\ncurrent-context: ctx\ncontexts:\n- name: ctx\n  context:\n    cluster: stock\n    user: node\nclusters:\n- name: stock\n  cluster:\n    server: {server}\n    certificate-authority-data: {ca}\nusers:\n- name: node\n  user:\n    client-certificate-data: {cert}\n    client-key-data: {key}\n"
        )
    }

    fn yaml_files(server: &str, ca: &str, cert: &str, key: &str) -> String {
        format!(
            "apiVersion: v1\nkind: Config\ncurrent-context: ctx\ncontexts:\n- name: ctx\n  context:\n    cluster: stock\n    user: node\nclusters:\n- name: stock\n  cluster:\n    server: {server}\n    certificate-authority: {ca}\nusers:\n- name: node\n  user:\n    client-certificate: {cert}\n    client-key: {key}\n"
        )
    }

    /// Write a private 0600 test file.
    ///
    /// # Errors
    /// Returns an error when the private directory or file write fails.
    fn write_private(path: &Path, contents: &str) -> Result<()> {
        private::write(path, contents.as_bytes(), false)?;
        Ok(())
    }

    #[test]
    /// Load inline base64 CA and client certificate/key data.
    ///
    /// # Panics
    /// Panics when the generated fixture cannot be written or parsed.
    fn loads_inline_data_and_validates_node_identity() {
        let fixture = fixture().unwrap();
        let dir = tempdir();
        let path = dir.path().join("config");
        write_private(
            &path,
            &yaml_data(
                "https://api.example:6443",
                fixture.pki.ca_pem(),
                &fixture.cert_pem,
                &fixture.key_pem,
            ),
        )
        .unwrap();
        let loaded = load(&path, "worker").unwrap();
        assert_eq!(loaded.server.as_str(), "https://api.example:6443/");
        assert_eq!(loaded.ca_pem, fixture.pki.ca_pem());
    }

    #[test]
    /// Load external CA/certificate/key files resolved relative to the kubeconfig.
    ///
    /// # Panics
    /// Panics when the fixture cannot be written or parsed.
    fn loads_external_files_relative_to_kubeconfig() {
        let fixture = fixture().unwrap();
        let dir = tempdir();
        write_private(&dir.path().join("ca.crt"), fixture.pki.ca_pem()).unwrap();
        write_private(&dir.path().join("client.crt"), &fixture.cert_pem).unwrap();
        write_private(&dir.path().join("client.key"), &fixture.key_pem).unwrap();
        let path = dir.path().join("config");
        write_private(
            &path,
            &yaml_files(
                "https://api.example:6443",
                "ca.crt",
                "client.crt",
                "client.key",
            ),
        )
        .unwrap();
        let loaded = load(&path, "worker").unwrap();
        assert_eq!(loaded.server.as_str(), "https://api.example:6443/");
        assert_eq!(loaded.ca_pem, fixture.pki.ca_pem());
    }

    #[test]
    /// Reject missing context, cluster and user entries.
    ///
    /// # Panics
    /// Panics when a malformed kubeconfig is accepted.
    fn rejects_missing_context_cluster_and_user() {
        let fixture = fixture().unwrap();
        let dir = tempdir();
        let base = yaml_data(
            "https://api.example:6443",
            fixture.pki.ca_pem(),
            &fixture.cert_pem,
            &fixture.key_pem,
        );
        let cases = [
            base.replace("current-context: ctx", "current-context: missing"),
            base.replace("current-context: ctx", "current-context: ''"),
            base.replace("cluster: stock", "cluster: missing"),
            base.replace("user: node", "user: missing"),
            base.replace(
                "cluster: stock\n    user: node",
                "cluster: ''\n    user: node",
            ),
            base.replace(
                "cluster: stock\n    user: node",
                "cluster: stock\n    user: ''",
            ),
        ];
        for (index, contents) in cases.iter().enumerate() {
            let path = dir.path().join(format!("missing-{index}"));
            write_private(&path, contents).unwrap();
            assert!(load(&path, "worker").is_err(), "case {index} must fail");
        }
    }

    #[test]
    /// Reject kubeconfigs missing CA, client certificate or client key.
    ///
    /// # Panics
    /// Panics when a credential-less kubeconfig is accepted.
    fn rejects_missing_ca_or_client_credentials() {
        let fixture = fixture().unwrap();
        let dir = tempdir();
        let cases = [
            yaml_data(
                "https://api.example:6443",
                fixture.pki.ca_pem(),
                &fixture.cert_pem,
                "",
            ),
            yaml_data(
                "https://api.example:6443",
                fixture.pki.ca_pem(),
                "",
                &fixture.key_pem,
            ),
            yaml_data(
                "https://api.example:6443",
                "",
                &fixture.cert_pem,
                &fixture.key_pem,
            ),
        ];
        for (index, contents) in cases.iter().enumerate() {
            let path = dir.path().join(format!("credentials-{index}"));
            write_private(&path, contents).unwrap();
            assert!(load(&path, "worker").is_err(), "case {index} must fail");
        }
    }

    #[test]
    /// Reject non-HTTPS origins, malformed YAML and invalid base64.
    ///
    /// # Panics
    /// Panics when malformed kubeconfig content is accepted.
    fn rejects_bad_origins_and_malformed_content() {
        let fixture = fixture().unwrap();
        let dir = tempdir();
        let base = yaml_data(
            "https://api.example:6443",
            fixture.pki.ca_pem(),
            &fixture.cert_pem,
            &fixture.key_pem,
        );
        let cases = [
            base.replace("https://api.example:6443", "http://api.example:6443"),
            base.replace(
                "https://api.example:6443",
                "https://user:pass@api.example:6443",
            ),
            base.replace("https://api.example:6443", "https://api.example:6443/path"),
            base.replace("apiVersion: v1\n", "apiVersion: v1\n  bad"),
            base.replace(
                "certificate-authority-data: ",
                "certificate-authority-data: !!!\n    unused: ",
            ),
            base.replace(
                "client-certificate-data: ",
                "client-certificate-data: !!!\n    unused: ",
            ),
            base.replace("client-key-data: ", "client-key-data: !!!\n    unused: "),
        ];
        for (index, contents) in cases.iter().enumerate() {
            let path = dir.path().join(format!("bad-{index}"));
            write_private(&path, contents).unwrap();
            assert!(load(&path, "worker").is_err(), "case {index} must fail");
        }
    }

    #[test]
    /// Cover base64 decoding errors and valid decoded PEM text.
    ///
    /// # Panics
    /// Panics when base64 decoding differs from contract.
    fn decode_pem_rejects_bad_base64_and_non_utf8() {
        assert_eq!(decode_pem(&STANDARD.encode("pem"), "ca").unwrap(), "pem");
        assert!(decode_pem("!!!", "ca").is_err(), "invalid base64");
        let non_utf8 = STANDARD.encode([0xff, 0xfe]);
        let error = decode_pem(&non_utf8, "ca").unwrap_err().to_string();
        assert!(error.contains("not UTF-8"), "{error}");
    }

    #[test]
    /// Reject node-name mismatch, bad permissions, missing files and symlinks.
    ///
    /// # Panics
    /// Panics when a mismatched identity or unsafe file is accepted.
    fn rejects_node_mismatch_and_bad_file_permissions() {
        let fixture = fixture().unwrap();
        let dir = tempdir();
        let path = dir.path().join("config");
        write_private(
            &path,
            &yaml_data(
                "https://api.example:6443",
                fixture.pki.ca_pem(),
                &fixture.cert_pem,
                &fixture.key_pem,
            ),
        )
        .unwrap();
        let mismatch = load(&path, "other").unwrap_err().to_string();
        assert!(mismatch.contains("node certificate subject"), "{mismatch}");

        let loose = dir.path().join("loose");
        std::fs::write(
            &loose,
            yaml_data(
                "https://api.example:6443",
                fixture.pki.ca_pem(),
                &fixture.cert_pem,
                &fixture.key_pem,
            ),
        )
        .unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o644)).unwrap();
        let error = load(&loose, "worker").unwrap_err().to_string();
        assert!(error.contains("0600"), "{error}");

        let missing = load(&dir.path().join("missing"), "worker");
        assert!(missing.is_err(), "missing kubeconfig must fail");

        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(
            load(&link, "worker").is_err(),
            "symlink kubeconfig must fail"
        );
    }
}
