//! CLI config-file loading, join-token resolution, and `--server` authority parsing.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

use crate::{input_error, secure_token, DEFAULT_CONFIG};

fn direct_command(args: &[OsString]) -> Option<String> {
    let direct = Path::new(args.first()?).file_name()?.to_str()?.to_owned();
    matches!(direct.as_str(), "server" | "agent").then_some(direct)
}

/// Locate the `server` or `agent` subcommand index and name in argv.
pub(crate) fn command_name(args: &[OsString]) -> Option<(usize, String)> {
    if let Some(direct) = direct_command(args) {
        return Some((0, direct));
    }
    let command = args.get(1)?.to_str()?;
    matches!(command, "server" | "agent").then(|| (1, command.to_owned()))
}

fn option_name(value: &str) -> Option<&str> {
    value
        .strip_prefix("--")
        .filter(|name| !name.is_empty())
        .and_then(|name| name.split('=').next())
}

/// # Errors
fn unquote_config(value: &str) -> Result<String, String> {
    let value = value.trim();
    if let Some(inner) = value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .or_else(|| {
            value
                .strip_prefix('\'')
                .and_then(|rest| rest.strip_suffix('\''))
        })
    {
        return Ok(inner.to_owned());
    }
    if value.contains(['"', '\'']) {
        return Err("config has unmatched quote".into());
    }
    Ok(value.to_owned())
}

/// # Errors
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
        "server" => "store bind-address https-listen-port observability-port tls-san pki-dir write-kubeconfig cluster-cidr node-cidr-mask-size disable-agent datastore-endpoint datastore-ca-file disable traefik-http-port max-nodes coredns-image",
        "agent" => "kubeconfig server server-ca-file node-labels token-audience",
        _ => "",
    };
    allowed.split_whitespace().any(|name| name == key)
}

fn strip_comment(line: &str) -> &str {
    line.split_once(" #")
        .map_or(line, |(value, _)| value.trim_end())
}

fn is_section_header(indent: usize, key: &str, value: &str) -> bool {
    indent == 0 && value.is_empty() && matches!(key, "server" | "agent")
}

/// # Errors
fn validate_allowed_key(command: &str, key: &str, index: usize) -> Result<(), String> {
    if !allowed_config(command, key) {
        return Err(format!(
            "config line {}: unsupported {command} key {key}",
            index + 1
        ));
    }
    Ok(())
}

/// # Errors
fn resolve_config_entry(
    raw_key: &str,
    raw_value: &str,
    index: usize,
    command: &str,
    indent: usize,
    selected: &mut Option<String>,
) -> Result<Option<(String, Vec<String>)>, String> {
    let key = raw_key.trim().replace('_', "-");
    let value = raw_value.trim();
    if is_section_header(indent, &key, value) {
        *selected = Some(key);
        return Ok(None);
    }
    if indent != 0 && selected.as_deref() != Some(command) {
        return Ok(None);
    }
    validate_allowed_key(command, &key, index)?;
    Ok(Some((key, config_values(value)?)))
}

/// # Errors
fn parse_config_line(
    raw: &str,
    index: usize,
    command: &str,
    selected: &mut Option<String>,
) -> Result<Option<(String, Vec<String>)>, String> {
    if raw.contains('\t') {
        return Err(format!("config line {}: tabs are not supported", index + 1));
    }
    let indent = raw.len() - raw.trim_start_matches(' ').len();
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Ok(None);
    }
    let (raw_key, raw_value) = strip_comment(trimmed)
        .split_once(':')
        .ok_or_else(|| format!("config line {}: expected key: value", index + 1))?;
    resolve_config_entry(raw_key, raw_value, index, command, indent, selected)
}

/// Read supported YAML key/value entries for `command` from `path`.
///
/// # Errors
/// Returns an error on read failure, invalid syntax, tabs, or unsupported keys.
pub(crate) fn read_config(
    path: &Path,
    command: &str,
) -> Result<Vec<(String, Vec<String>)>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("config {}: {error}", path.display()))?;
    let mut selected = None::<String>;
    let mut values = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        if let Some(entry) = parse_config_line(raw, index, command, &mut selected)? {
            values.push(entry);
        }
    }
    Ok(values)
}

fn scan_cli_options(
    args: &[OsString],
    command_index: usize,
) -> (Option<PathBuf>, BTreeSet<String>) {
    let mut explicit = None::<PathBuf>;
    let mut present = BTreeSet::new();
    let mut iter = args.iter().skip(command_index + 1);
    while let Some(value) = iter.next() {
        let value = value.to_string_lossy();
        let Some(name) = option_name(&value) else {
            continue;
        };
        present.insert(name.to_owned());
        if name == "config" {
            explicit = value
                .split_once('=')
                .map(|(_, path)| PathBuf::from(path))
                .or_else(|| iter.next().map(PathBuf::from));
        }
    }
    (explicit, present)
}

/// # Errors
fn expand_disable_agent(values: &[String]) -> Result<Vec<OsString>, String> {
    match values {
        [value] if value == "true" => Ok(vec!["--disable-agent".into()]),
        [value] if value == "false" => Ok(Vec::new()),
        _ => Err("config disable-agent must be true or false".into()),
    }
}

/// # Errors
fn expand_config_entry(key: &str, values: Vec<String>) -> Result<Vec<OsString>, String> {
    if key == "disable-agent" {
        return expand_disable_agent(&values);
    }
    let mut flags = Vec::with_capacity(values.len() * 2);
    for value in values {
        flags.push(format!("--{key}").into());
        flags.push(value.into());
    }
    Ok(flags)
}

fn should_skip_config_key(key: &str, present: &BTreeSet<String>) -> bool {
    key == "config" || present.contains(key)
}

/// # Errors
fn collect_config_flags(
    path: &Path,
    command: &str,
    present: &BTreeSet<String>,
) -> Result<Vec<OsString>, String> {
    let mut injected = Vec::new();
    for (key, values) in read_config(path, command)? {
        if should_skip_config_key(&key, present) {
            continue;
        }
        injected.extend(expand_config_entry(&key, values)?);
    }
    Ok(injected)
}

/// Inject YAML config defaults before CLI flags without overriding explicit options.
///
/// # Errors
/// Returns an error when the config file cannot be inspected, parsed, or validated.
pub(crate) fn configured_args<I, T>(args: I) -> Result<Vec<OsString>, String>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let mut args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let Some((command_index, command)) = command_name(&args) else {
        return Ok(args);
    };
    let (explicit, present) = scan_cli_options(&args, command_index);
    let path = explicit.unwrap_or_else(|| DEFAULT_CONFIG.into());
    if !path
        .try_exists()
        .map_err(|error| format!("config {}: {error}", path.display()))?
    {
        return Ok(args);
    }
    let injected = collect_config_flags(&path, &command, &present)?;
    args.splice(command_index + 1..command_index + 1, injected);
    Ok(args)
}

/// # Errors
fn parse_port(port: &str) -> Result<u16, io::Error> {
    port.parse()
        .map_err(|error| input_error(format!("invalid --server port: {error}")))
}

/// # Errors
fn parse_bracketed_authority(authority: &str) -> Result<(String, u16), io::Error> {
    let bracketed = authority
        .strip_prefix('[')
        .ok_or_else(|| input_error("IPv6 --server requires [address]:port"))?;
    let (host, port) = bracketed
        .split_once("]:")
        .ok_or_else(|| input_error("IPv6 --server requires [address]:port"))?;
    Ok((host.to_owned(), parse_port(port)?))
}

/// # Errors
fn parse_host_port(authority: &str) -> Result<(String, u16), io::Error> {
    let (host, port) = authority
        .rsplit_once(':')
        .ok_or_else(|| input_error("--server requires an explicit port"))?;
    if host.is_empty() || host.contains(':') {
        return Err(input_error("invalid --server host"));
    }
    Ok((host.to_owned(), parse_port(port)?))
}

/// Extract `(host, port)` from a strict `https://host:port` origin URL.
///
/// # Errors
/// Returns `InvalidInput` when the URL is not a clean HTTPS origin with an explicit port.
pub(crate) fn server_authority(server: &str) -> Result<(String, u16), io::Error> {
    let authority = server
        .strip_prefix("https://")
        .ok_or_else(|| input_error("--server must use https://"))?;
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    if authority.is_empty() || authority.contains(['/', '?', '#', '@']) {
        return Err(input_error(
            "--server must be an HTTPS origin without path, query, fragment or userinfo",
        ));
    }
    if authority.starts_with('[') {
        parse_bracketed_authority(authority)
    } else {
        parse_host_port(authority)
    }
}

/// # Errors
fn read_token_file(file: &Path) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let bytes = h3s_certs::private::read(file, 1024)?;
    let text =
        String::from_utf8(bytes).map_err(|error| format!("token file is not UTF-8: {error}"))?;
    Ok(text.trim().to_owned())
}

/// # Errors
fn create_server_token(
    path: &Path,
    ca_pem: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let secret = h3s_auth::bootstrap::random_secret()
        .map_err(|error| format!("secure random source unavailable: {error}"))?;
    let token = secure_token(ca_pem, &secret);
    h3s_certs::private::write(path, token.as_bytes(), false)?;
    Ok(())
}

/// # Errors
fn ensure_server_token(
    dir: &Path,
    ca_pem: &str,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let _lock = h3s_certs::private::exclusive_process_lock(&dir.join(".node-token.lock"))?;
    let path = dir.join("node-token");
    if !path.try_exists()? {
        create_server_token(&path, ca_pem)?;
    }
    read_token_file(&path)
}

/// # Errors
fn read_explicit_token(
    token: Option<&h3s_auth::bootstrap::Token>,
    file: Option<&Path>,
) -> Result<Option<String>, Box<dyn std::error::Error + Send + Sync>> {
    if let Some(token) = token {
        return Ok(Some(token.expose().to_owned()));
    }
    file.map(read_token_file).transpose()
}

/// # Errors
fn resolve_token_source(
    token: Option<&h3s_auth::bootstrap::Token>,
    file: Option<&Path>,
    server: Option<(&Path, &str)>,
) -> Result<Option<String>, Box<dyn std::error::Error + Send + Sync>> {
    if let Some(explicit) = read_explicit_token(token, file)? {
        return Ok(Some(explicit));
    }
    match server {
        Some((dir, ca_pem)) => Ok(Some(ensure_server_token(dir, ca_pem)?)),
        None => Ok(None),
    }
}

/// Resolve a join token from CLI flag, private file, or server state directory.
///
/// # Errors
/// Returns read, lock, UTF-8, entropy, or token-validation errors.
pub(crate) fn read_token(
    token: Option<&h3s_auth::bootstrap::Token>,
    file: Option<&Path>,
    server: Option<(&Path, &str)>,
) -> Result<Option<String>, Box<dyn std::error::Error + Send + Sync>> {
    let text = resolve_token_source(token, file, server)?;
    if text
        .as_deref()
        .is_some_and(|v| !h3s_auth::bootstrap::valid_token(v))
    {
        return Err("join token must be 32-256 printable ASCII bytes".into());
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics when server authority validation differs from expectations.
    #[test]
    fn server_authority_parses_ipv4_ipv6_and_rejects_bad_urls() {
        assert_eq!(
            server_authority("https://127.0.0.1:6443/").ok(),
            Some(("127.0.0.1".into(), 6443))
        );
        assert_eq!(
            server_authority("https://[::1]:6443").ok(),
            Some(("::1".into(), 6443))
        );
        for bad in [
            "https://",
            "https://user@example.com:6443",
            "http://127.0.0.1:6443",
            "https://127.0.0.1:6443/api",
            "https://127.0.0.1",
            "https://[::1]",
            "https://:6443",
            "https://127.0.0.1:notaport",
        ] {
            assert!(server_authority(bad).is_err(), "{bad}");
        }
    }

    /// # Panics
    /// Panics when config quoting, values, or token validation differs.
    #[test]
    fn config_parsing_and_token_validation_handle_edge_cases() {
        assert!(unquote_config("'hello'").is_ok());
        assert!(unquote_config("\"unmatched").is_err());
        assert_eq!(config_values("[]").ok(), Some(Vec::new()));
        assert_eq!(
            config_values("[a, b]").ok(),
            Some(vec!["a".into(), "b".into()])
        );
        assert!(
            expand_config_entry("disable-agent", vec!["false".into()]).is_ok_and(|v| v.is_empty())
        );
        assert!(expand_config_entry("disable-agent", vec!["maybe".into()]).is_err());
        assert_eq!(
            command_name(&["/usr/bin/server".into()]),
            Some((0, "server".into()))
        );
        assert_eq!(
            command_name(&["h3s".into(), "agent".into()]),
            Some((1, "agent".into()))
        );
    }

    /// # Panics
    /// Panics when config file errors or token validation differ.
    #[test]
    fn read_config_and_read_token_reject_invalid_inputs() {
        let dir = tempfile::tempdir().ok();
        let Some(dir) = dir else {
            return;
        };
        let cfg = dir.path().join("config.yaml");
        assert!(std::fs::write(&cfg, "\n# comment\n").is_ok());
        assert_eq!(read_config(&cfg, "server").ok(), Some(Vec::new()));
        let (_, present) = scan_cli_options(
            &[
                "--ignored".into(),
                "server".into(),
                "--data-dir".into(),
                "/x".into(),
            ],
            1,
        );
        assert!(present.contains("data-dir"));
        assert!(!present.contains("ignored"));
        assert!(std::fs::write(&cfg, "\tkey: val\n").is_ok());
        assert!(read_config(&cfg, "server").is_err());
        assert!(std::fs::write(&cfg, "badline\n").is_ok());
        assert!(read_config(&cfg, "server").is_err());
        assert!(std::fs::write(&cfg, "unknown-key: val\n").is_ok());
        assert!(read_config(&cfg, "server").is_err());
        let priv_dir = dir.path().join("priv");
        assert!(h3s_certs::private::directory(&priv_dir).is_ok());
        let bad_tok = priv_dir.join("tok");
        assert!(h3s_certs::private::write(&bad_tok, b"short", false).is_ok());
        assert!(read_token(None, Some(&bad_tok), None).is_err());
        assert!(read_token(None, None, None).is_ok_and(|v| v.is_none()));
    }

    /// # Panics
    /// Panics when `scan_cli_options` includes the command element at index 0.
    #[test]
    fn scan_cli_options_skips_command_index_zero() {
        let (_, present) = scan_cli_options(&["--ignored".into(), "--port".into()], 0);
        assert!(present.contains("port"));
        assert!(!present.contains("ignored"));
    }
}
