//! Atomic kubeconfig writing, typed client construction, and pinned CA bootstrap fetch.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::{config, hex_digest, input_error, secure_token_ca_hash, BootstrapVerifier, RunResult};

/// Build an authenticated `kube::Client` for an internal control-plane identity.
///
/// # Errors
/// Returns certificate issuance, kubeconfig serialization, or client construction errors.
pub(crate) async fn client_for(
    pki: &h3s_certs::ClusterPki,
    endpoint: &str,
    id: &str,
) -> Result<kube::Client, Box<dyn std::error::Error + Send + Sync>> {
    let identity = pki.issue_client(id, None)?;
    let config = pki.kubeconfig(endpoint, &identity)?;
    h3s_controllers::client_from_kubeconfig(&config).await
}

/// # Errors
fn check_regular_kubeconfig(path: &Path) -> RunResult {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_file() {
        return Err("kubeconfig must be a regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err("kubeconfig requires mode 0600".into());
        }
    }
    Ok(())
}

/// # Errors
fn check_existing_kubeconfig(path: &Path, contents: &str) -> RunResult {
    check_regular_kubeconfig(path)?;
    if std::fs::read_to_string(path)? == contents {
        return Ok(());
    }
    Err("refusing to overwrite a different kubeconfig; choose a project-owned --write-kubeconfig path".into())
}

/// # Errors
fn write_temp_synced(
    parent: &Path,
    contents: &str,
) -> Result<tempfile::NamedTempFile, std::io::Error> {
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(contents.as_bytes())?;
    temp.as_file().sync_all()?;
    Ok(temp)
}

/// # Errors
fn write_kubeconfig_atomic(path: &Path, contents: &str) -> RunResult {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent)?;
    let temp = write_temp_synced(parent, contents)?;
    temp.persist_noclobber(path)?;
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}

/// Write a kubeconfig atomically with no-clobber, refusing mismatched or non-0600 files.
///
/// # Errors
/// Returns filesystem, permission, or mismatch errors.
pub(crate) fn write_kubeconfig(path: &Path, contents: &str) -> RunResult {
    if path.try_exists()? {
        return check_existing_kubeconfig(path, contents);
    }
    write_kubeconfig_atomic(path, contents)
}

/// Atomically replace an existing private (mode `0600`) kubeconfig file.
///
/// # Errors
/// Returns filesystem, permission, or write errors.
pub(crate) fn replace_kubeconfig(path: &Path, contents: &str) -> RunResult {
    check_regular_kubeconfig(path)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let temp = write_temp_synced(parent, contents)?;
    temp.persist(path).map_err(|error| error.error)?;
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}

fn bootstrap_client_config() -> Arc<rustls::ClientConfig> {
    Arc::new(
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(BootstrapVerifier))
            .with_no_client_auth(),
    )
}

/// # Errors
fn connect_bootstrap_tls(
    host: &str,
    port: u16,
) -> Result<
    rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream>,
    Box<dyn std::error::Error + Send + Sync>,
> {
    let tcp = std::net::TcpStream::connect((host, port))?;
    tcp.set_read_timeout(Some(Duration::from_secs(10)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(10)))?;
    let server_name = rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|error| input_error(format!("invalid --server TLS name: {error}")))?;
    let connection = rustls::ClientConnection::new(bootstrap_client_config(), server_name)?;
    Ok(rustls::StreamOwned::new(connection, tcp))
}

/// # Errors
fn read_http_ca_response(
    tls: &mut (impl Read + Write),
    host: &str,
    port: u16,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    write!(
        tls,
        "GET /v1-h3s/server/cacerts HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\nAccept: application/x-pem-file\r\n\r\n"
    )?;
    tls.flush()?;
    let mut response = Vec::new();
    tls.take(1024 * 1024 + 8192).read_to_end(&mut response)?;
    Ok(response)
}

/// # Errors
fn split_http_response(response: &[u8]) -> Result<(&str, &[u8]), std::io::Error> {
    let header_end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| input_error("CA endpoint returned an invalid HTTP response"))?;
    let header_bytes = response
        .get(..header_end)
        .ok_or_else(|| input_error("CA endpoint returned an invalid HTTP response"))?;
    let body = response
        .get(header_end + 4..)
        .ok_or_else(|| input_error("CA endpoint returned an invalid HTTP response"))?;
    let headers = std::str::from_utf8(header_bytes)
        .map_err(|error| input_error(format!("CA headers are not UTF-8: {error}")))?;
    Ok((headers, body))
}

/// # Errors
fn check_ca_pem(ca: &str) -> Result<(), std::io::Error> {
    h3s_certs::parse_ca_bundle_pem(ca.as_bytes())
        .map(|_| ())
        .map_err(|error| input_error(format!("CA endpoint returned invalid PEM: {error}")))
}

/// # Errors
fn validate_ca_body(body: &[u8], expected: &str) -> Result<String, std::io::Error> {
    if body.is_empty() || body.len() > 1024 * 1024 {
        return Err(input_error(
            "CA endpoint returned an empty or oversized certificate",
        ));
    }
    let ca = std::str::from_utf8(body)
        .map_err(|error| input_error(format!("CA body is not UTF-8: {error}")))?
        .to_owned();
    if hex_digest(&ca) != expected {
        return Err(input_error(
            "fetched CA does not match the secure token-file hash",
        ));
    }
    check_ca_pem(&ca)?;
    Ok(ca)
}

/// # Errors
fn parse_ca_response(response: &[u8], expected: &str) -> Result<String, std::io::Error> {
    let (headers, body) = split_http_response(response)?;
    if !headers
        .lines()
        .next()
        .is_some_and(|line| line.contains(" 200 "))
    {
        return Err(input_error("CA endpoint did not return HTTP 200"));
    }
    validate_ca_body(body, expected)
}

/// # Errors
fn fetch_ca_from_server(
    server: &str,
    expected: &str,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let (host, port) = config::server_authority(server)?;
    let mut tls = connect_bootstrap_tls(&host, port)?;
    let response = read_http_ca_response(&mut tls, &host, port)?;
    Ok(parse_ca_response(&response, expected)?)
}

/// Fetch and verify the server CA certificate synchronously against the join token hash.
///
/// # Errors
/// Returns token, URL, TLS, HTTP status, digest-mismatch, or PEM errors.
pub(crate) fn fetch_server_ca_blocking(
    server: &str,
    token: &str,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let expected = secure_token_ca_hash(token).ok_or_else(|| {
        input_error("CA fetch requires a secure token-file generated by h3s server")
    })?;
    fetch_ca_from_server(server, expected)
}

/// # Errors
fn verify_or_write_ca(path: &Path, ca: &str) -> RunResult {
    if path.try_exists()? {
        if h3s_certs::private::read(path, 1024 * 1024)? != ca.as_bytes() {
            return Err(input_error("fetched CA differs from the persisted agent CA").into());
        }
        return Ok(());
    }
    h3s_certs::private::write(path, ca.as_bytes(), false)?;
    Ok(())
}

/// # Errors
fn persist_agent_ca(
    data_dir: &Path,
    ca: &str,
) -> Result<PathBuf, Box<dyn std::error::Error + Send + Sync>> {
    let directory = data_dir.join("agent");
    h3s_certs::private::directory(&directory)?;
    let path = directory.join("server-ca.crt");
    verify_or_write_ca(&path, ca)?;
    Ok(path)
}

/// Fetch the server CA on a blocking thread and persist it under `data_dir/agent`.
///
/// # Errors
/// Returns task, fetch, persistence, or mismatch errors.
pub(crate) async fn fetch_server_ca(
    server: &str,
    data_dir: &Path,
    token: &str,
) -> Result<PathBuf, Box<dyn std::error::Error + Send + Sync>> {
    let server = server.to_owned();
    let token = token.to_owned();
    let ca = tokio::task::spawn_blocking(move || fetch_server_ca_blocking(&server, &token))
        .await
        .map_err(|error| input_error(format!("CA fetch task failed: {error}")))??;
    persist_agent_ca(data_dir, &ca)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics when kubeconfig write or CA response checks differ from expectations.
    #[test]
    fn write_kubeconfig_enforces_mode_and_idempotency() {
        let Ok(dir) = tempfile::tempdir() else {
            return;
        };
        let path = dir.path().join("sub/kubeconfig");
        assert!(write_kubeconfig(&path, "apiVersion: v1\n").is_ok());
        assert!(write_kubeconfig(&path, "apiVersion: v1\n").is_ok());
        assert!(write_kubeconfig(&path, "different\n").is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::Permissions::from_mode(0o644);
            assert!(std::fs::set_permissions(&path, mode).is_ok());
            assert!(write_kubeconfig(&path, "apiVersion: v1\n").is_err());
        }
        let dir_path = dir.path().join("as-dir");
        assert!(std::fs::create_dir(&dir_path).is_ok());
        assert!(write_kubeconfig(&dir_path, "apiVersion: v1\n").is_err());
    }

    /// # Panics
    /// Panics when CA response parsing or persistence checks differ.
    #[test]
    fn ca_response_validation_and_persistence() {
        assert!(parse_ca_response(b"not http", "abc").is_err());
        assert!(parse_ca_response(b"HTTP/1.1 500 Err\r\n\r\nbody", "abc").is_err());
        assert!(parse_ca_response(b"HTTP/1.1 200 OK\r\n\r\n", "abc").is_err());
        assert!(parse_ca_response(b"HTTP/1.1 200 OK\r\n\r\nwrong", "abc").is_err());
        let bad_pem = "not-pem";
        assert!(validate_ca_body(bad_pem.as_bytes(), &hex_digest(bad_pem)).is_err());
        let exact = vec![b'x'; 1024 * 1024];
        let exact_err = validate_ca_body(&exact, "abc").err().map(|e| e.to_string());
        assert!(exact_err.is_some_and(|s| s.contains("hash")));
        let over = vec![b'x'; 1024 * 1024 + 1];
        let over_err = validate_ca_body(&over, "abc").err().map(|e| e.to_string());
        assert!(over_err.is_some_and(|s| s.contains("oversized")));
        assert_eq!(
            split_http_response(b"HTTP/1.1 200 OK\r\n\r\nbody").ok(),
            Some(("HTTP/1.1 200 OK", b"body".as_slice()))
        );
        let Ok(dir) = tempfile::tempdir() else {
            return;
        };
        let long_ca = "c".repeat(4096);
        assert!(persist_agent_ca(dir.path(), &long_ca).is_ok());
        assert!(persist_agent_ca(dir.path(), &long_ca).is_ok());
        assert!(persist_agent_ca(dir.path(), "ca-two").is_err());
    }

    /// # Panics
    /// Panics when the multi-PEM kubeconfig fixture or validation fails.
    fn multi_ca_kubeconfig_fixture(dir: &Path) -> (h3s_certs::ClusterPki, String) {
        use serde_json::{json, Value};
        let first =
            h3s_certs::ClusterPki::open_or_create(&dir.join("first"), &["localhost".into()])
                .expect("first pki");
        let second =
            h3s_certs::ClusterPki::open_or_create(&dir.join("second"), &["localhost".into()])
                .expect("second pki");
        let bundle = format!("{}{}", first.ca_pem(), second.ca_pem());
        assert!(validate_ca_body(bundle.as_bytes(), &hex_digest(&bundle)).is_ok());
        let raw = std::fs::read(dir.join("first").join("cluster-pki.json")).expect("bundle json");
        let mut document: Value = serde_json::from_slice(&raw).expect("parse bundle");
        if let Some(field) = document.pointer_mut("/ca/certificate_pem") {
            *field = json!(bundle);
        }
        let multi_dir = dir.join("multi");
        h3s_certs::private::directory(&multi_dir).expect("multi dir");
        h3s_certs::private::write(
            &multi_dir.join("cluster-pki.json"),
            &serde_json::to_vec(&document).expect("encode bundle"),
            false,
        )
        .expect("write multi bundle");
        let multi = h3s_certs::ClusterPki::open_or_create(&multi_dir, &["localhost".into()])
            .expect("multi pki");
        (multi, bundle)
    }

    /// # Panics
    /// Panics when multi-PEM CA validation or kubeconfig rendering differs.
    #[test]
    fn multi_pem_ca_bundle_validates_and_renders_kubeconfig() {
        use serde_json::Value;
        let Ok(dir) = tempfile::tempdir() else {
            return;
        };
        let (multi, bundle) = multi_ca_kubeconfig_fixture(dir.path());
        assert!(check_ca_pem(&bundle).is_ok());
        let rendered = multi
            .kubeconfig("https://127.0.0.1:6443", multi.admin())
            .expect("render kubeconfig");
        let config: Value = serde_json::from_str(&rendered).expect("parse kubeconfig");
        let encoded = config
            .pointer("/clusters/0/cluster/certificate-authority-data")
            .and_then(Value::as_str)
            .expect("ca data");
        assert!(!encoded.is_empty());
        assert_eq!(multi.ca_pem(), bundle);
        assert_eq!(
            h3s_certs::parse_ca_bundle_pem(multi.ca_pem().as_bytes())
                .expect("multi parses")
                .len(),
            2
        );
        assert!(check_ca_pem("not-pem").is_err());
        assert!(check_ca_pem("").is_err());
    }

    struct FakeTls {
        read: std::io::Cursor<Vec<u8>>,
        written: Vec<u8>,
    }
    impl Read for FakeTls {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.read.read(buf)
        }
    }
    impl Write for FakeTls {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// # Panics
    /// Panics when HTTP CA reading or valid PEM parsing differs.
    #[test]
    fn read_http_ca_response_caps_and_parse_accepts_valid_ca() {
        let mut fake = FakeTls {
            read: std::io::Cursor::new(vec![b'a'; 1024 * 1024 + 8192 + 5]),
            written: Vec::new(),
        };
        let got = read_http_ca_response(&mut fake, "127.0.0.1", 6443);
        assert_eq!(got.ok().map(|v| v.len()), Some(1024 * 1024 + 8192));
        assert!(fake.written.starts_with(b"GET /v1-h3s/server/cacerts"));
        let Ok(dir) = tempfile::tempdir() else {
            return;
        };
        let tls_dir = dir.path().join("tls");
        assert!(h3s_certs::private::directory(&tls_dir).is_ok());
        let pki = h3s_certs::ClusterPki::open_or_create(&tls_dir, &["localhost".into()]);
        assert!(pki.is_ok());
        let Ok(pki) = pki else {
            return;
        };
        let ca = pki.ca_pem().to_owned();
        let raw = format!("HTTP/1.1 200 OK\r\n\r\n{ca}");
        assert_eq!(
            parse_ca_response(raw.as_bytes(), &hex_digest(&ca)).ok(),
            Some(ca)
        );
    }
}
