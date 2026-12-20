//! PostgreSQL TLS policy, DSN `sslmode` handling and certificate verifiers.
//!
//! The caller supplies an optional CA file. There is no ambient root store:
//! `verify-ca` and `verify-full` require the explicit CA file, `require` is
//! encryption-only (libpq semantics) and `disable` rejects a CA file.

use std::{fs, io::Read, path::Path, sync::Arc};

use rustls::{
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        WebPkiServerVerifier,
    },
    crypto::WebPkiSupportedAlgorithms,
    pki_types::{pem::PemObject, CertificateDer, ServerName, UnixTime},
    ClientConfig, RootCertStore, SignatureScheme,
};

const MAX_CA_BYTES: u64 = 1024 * 1024;
const ALLOWED_MODES: &str = "disable, require, verify-ca, verify-full";
const INVALID_DSN: &str = "invalid connection string";
const DUPLICATE_SSLMODE: &str =
    "duplicate sslmode parameter; allowed: disable, require, verify-ca, verify-full";

/// Supported PostgreSQL TLS modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SslMode {
    Disable,
    Require,
    VerifyCa,
    VerifyFull,
}

impl SslMode {
    fn dsn_value(self) -> &'static str {
        match self {
            Self::Disable => "disable",
            Self::Require | Self::VerifyCa | Self::VerifyFull => "require",
        }
    }
}

/// Prepared connection string and selected TLS mode.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PreparedDsn {
    pub(crate) dsn: String,
    pub(crate) mode: SslMode,
}

#[derive(Debug)]
enum DsnForm {
    Url { prefix: String, query: Vec<String> },
    KeyValue { tokens: Vec<String> },
}

#[derive(Debug)]
struct ParsedDsn {
    form: DsnForm,
    mode: Option<SslMode>,
}

const SSL_MODES: [(&str, SslMode); 4] = [
    ("disable", SslMode::Disable),
    ("require", SslMode::Require),
    ("verify-ca", SslMode::VerifyCa),
    ("verify-full", SslMode::VerifyFull),
];

/// Parse one `sslmode` value into a supported mode.
///
/// # Errors
/// Returns an error for `prefer`, unknown or empty values; the message lists
/// the allowed modes.
fn parse_ssl_mode(value: &str) -> Result<SslMode, String> {
    if let Some((_, mode)) = SSL_MODES.iter().find(|(name, _)| *name == value) {
        return Ok(*mode);
    }
    if value == "prefer" {
        return Err(format!(
            "sslmode=prefer is not supported; allowed: {ALLOWED_MODES}"
        ));
    }
    Err(format!(
        "invalid or empty sslmode; allowed: {ALLOWED_MODES}"
    ))
}

/// Reject mode/CA combinations that would ignore the CA or downgrade silently.
///
/// # Errors
/// Returns an error when `disable` or `require` is combined with a CA file, or
/// when `verify-ca`/`verify-full` has no CA file.
fn validate_mode_ca(mode: SslMode, has_ca: bool) -> Result<(), String> {
    match (mode, has_ca) {
        (SslMode::Disable, true) => {
            Err("sslmode=disable cannot be combined with --datastore-ca-file".into())
        }
        (SslMode::Require, true) => Err(
            "sslmode=require does not verify certificates; omit --datastore-ca-file or use verify-ca or verify-full"
                .into(),
        ),
        (SslMode::VerifyCa | SslMode::VerifyFull, false) => Err(
            "sslmode=verify-ca/verify-full requires --datastore-ca-file; ambient roots are not used"
                .into(),
        ),
        _ => Ok(()),
    }
}

/// Apply the default mode (verify-full with CA, disable without) and validate it.
///
/// # Errors
/// Returns an error when the resolved mode conflicts with CA file presence.
fn resolve_mode(explicit: Option<SslMode>, has_ca: bool) -> Result<SslMode, String> {
    let mode = explicit.unwrap_or(if has_ca {
        SslMode::VerifyFull
    } else {
        SslMode::Disable
    });
    validate_mode_ca(mode, has_ca)?;
    Ok(mode)
}

/// Store the parsed mode, rejecting a duplicate `sslmode` parameter.
///
/// # Errors
/// Returns an error when `slot` already holds a mode.
fn record_mode(slot: &mut Option<SslMode>, mode: SslMode) -> Result<(), String> {
    if slot.is_some() {
        return Err(DUPLICATE_SSLMODE.into());
    }
    *slot = Some(mode);
    Ok(())
}

fn is_url(dsn: &str) -> bool {
    dsn.starts_with("postgres://") || dsn.starts_with("postgresql://")
}

/// Extract the URL prefix, preserved query pairs and optional `sslmode`.
///
/// # Errors
/// Returns an error for invalid, duplicate or empty `sslmode` query values.
fn parse_url(dsn: &str) -> Result<ParsedDsn, String> {
    let (prefix, query) = dsn.split_once('?').unwrap_or((dsn, ""));
    let mut kept = Vec::new();
    let mut mode = None;
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        if let Some(value) = pair.strip_prefix("sslmode=") {
            record_mode(&mut mode, parse_ssl_mode(value)?)?;
        } else if pair == "sslmode" {
            return Err(format!(
                "invalid or empty sslmode; allowed: {ALLOWED_MODES}"
            ));
        } else {
            kept.push(pair.to_owned());
        }
    }
    Ok(ParsedDsn {
        form: DsnForm::Url {
            prefix: prefix.to_owned(),
            query: kept,
        },
        mode,
    })
}

fn skip_whitespace(bytes: &[u8], mut index: usize) -> usize {
    while bytes.get(index).is_some_and(u8::is_ascii_whitespace) {
        index += 1;
    }
    index
}

/// Scan a key-value DSN key and its `=` separator.
///
/// # Errors
/// Returns an error when the key is missing, empty or not followed by `=`.
fn scan_key(bytes: &[u8], mut index: usize) -> Result<usize, String> {
    let start = index;
    while let Some(byte) = bytes.get(index) {
        if *byte == b'=' || byte.is_ascii_whitespace() {
            break;
        }
        index += 1;
    }
    match bytes.get(index) {
        Some(b'=') if index > start => Ok(index + 1),
        _ => Err(INVALID_DSN.into()),
    }
}

/// Advance past one backslash escape, rejecting a trailing backslash.
///
/// # Errors
/// Returns an error when the backslash is the last byte.
fn skip_escape(bytes: &[u8], index: usize) -> Result<usize, String> {
    match bytes.get(index + 1) {
        Some(_) => Ok(index + 2),
        None => Err(INVALID_DSN.into()),
    }
}

/// Validate the byte after a closing quote and return the token end.
///
/// # Errors
/// Returns an error when a non-whitespace byte follows the closing quote.
fn quoted_end(bytes: &[u8], index: usize) -> Result<usize, String> {
    let end = index + 1;
    match bytes.get(end) {
        Some(next) if !next.is_ascii_whitespace() => Err(INVALID_DSN.into()),
        _ => Ok(end),
    }
}

/// Scan a single-quoted key-value DSN value with backslash escapes.
///
/// # Errors
/// Returns an error for a trailing backslash, missing closing quote or
/// trailing characters after the closing quote.
fn scan_quoted(bytes: &[u8], mut index: usize) -> Result<usize, String> {
    while let Some(byte) = bytes.get(index) {
        match *byte {
            b'\\' => index = skip_escape(bytes, index)?,
            b'\'' => return quoted_end(bytes, index),
            _ => index += 1,
        }
    }
    Err(INVALID_DSN.into())
}

/// Scan an unquoted key-value DSN value with backslash escapes.
///
/// # Errors
/// Returns an error for a trailing backslash.
fn scan_unquoted(bytes: &[u8], mut index: usize) -> Result<usize, String> {
    while let Some(byte) = bytes.get(index) {
        if byte.is_ascii_whitespace() {
            break;
        }
        if *byte == b'\\' {
            index = skip_escape(bytes, index)?;
        } else {
            index += 1;
        }
    }
    Ok(index)
}

/// Scan a key-value DSN value, quoted or unquoted.
///
/// # Errors
/// Returns an error when the value is malformed.
fn scan_value(bytes: &[u8], index: usize) -> Result<usize, String> {
    if bytes.get(index) == Some(&b'\'') {
        scan_quoted(bytes, index + 1)
    } else {
        scan_unquoted(bytes, index)
    }
}

/// Split a key-value DSN into raw `key=value` tokens, preserving quoting.
///
/// # Errors
/// Returns an error when any token is malformed.
fn kv_tokens(input: &str) -> Result<Vec<&str>, String> {
    let bytes = input.as_bytes();
    let mut tokens = Vec::new();
    let mut index = 0;
    loop {
        index = skip_whitespace(bytes, index);
        if index == bytes.len() {
            break;
        }
        let start = index;
        index = scan_key(bytes, index)?;
        index = scan_value(bytes, index)?;
        tokens.push(&input[start..index]);
    }
    Ok(tokens)
}

/// Strip one pair of single quotes from an `sslmode` value.
///
/// # Errors
/// Returns an error when a quoted value has no closing quote.
fn unquote_sslmode(value: &str) -> Result<&str, String> {
    if let Some(inner) = value.strip_prefix('\'') {
        return inner
            .strip_suffix('\'')
            .ok_or_else(|| INVALID_DSN.to_owned());
    }
    Ok(value)
}

/// Classify one key-value DSN token into `sslmode` or a preserved token.
///
/// # Errors
/// Returns an error for a malformed, duplicate or empty `sslmode` value.
fn parse_kv_token(
    token: &str,
    mode: &mut Option<SslMode>,
    kept: &mut Vec<String>,
) -> Result<(), String> {
    let (key, value) = token
        .split_once('=')
        .ok_or_else(|| INVALID_DSN.to_owned())?;
    if key != "sslmode" {
        kept.push(token.to_owned());
        return Ok(());
    }
    let parsed = parse_ssl_mode(unquote_sslmode(value)?)?;
    record_mode(mode, parsed)
}

/// Extract preserved key-value tokens and optional `sslmode`.
///
/// # Errors
/// Returns an error for malformed, duplicate or empty `sslmode` values.
fn parse_kv(input: &str) -> Result<ParsedDsn, String> {
    let mut kept = Vec::new();
    let mut mode = None;
    for token in kv_tokens(input)? {
        parse_kv_token(token, &mut mode, &mut kept)?;
    }
    Ok(ParsedDsn {
        form: DsnForm::KeyValue { tokens: kept },
        mode,
    })
}

fn render(form: &DsnForm, mode: SslMode) -> String {
    let sslmode = format!("sslmode={}", mode.dsn_value());
    match form {
        DsnForm::Url { prefix, query } => {
            let mut parts = query.clone();
            parts.push(sslmode);
            format!("{prefix}?{}", parts.join("&"))
        }
        DsnForm::KeyValue { tokens } => {
            let mut parts = tokens.clone();
            parts.push(sslmode);
            parts.join(" ")
        }
    }
}

/// Parse and normalize the `sslmode` parameter while preserving other DSN fields.
///
/// # Errors
/// Returns a static validation error for unsupported, duplicate or empty
/// `sslmode`, or for an incompatible combination of mode and CA file. The
/// original DSN and any password are never included in an error.
pub(crate) fn prepare(dsn: &str, ca_file: Option<&Path>) -> Result<PreparedDsn, String> {
    let parsed = if is_url(dsn) {
        parse_url(dsn)?
    } else {
        parse_kv(dsn)?
    };
    let mode = resolve_mode(parsed.mode, ca_file.is_some())?;
    Ok(PreparedDsn {
        dsn: render(&parsed.form, mode),
        mode,
    })
}

/// Validate CA file metadata: regular non-empty file.
///
/// # Errors
/// Returns an error for a directory or empty file.
fn validate_ca_metadata(meta: &fs::Metadata) -> Result<(), String> {
    if !meta.file_type().is_file() {
        return Err("datastore CA must be a regular file".into());
    }
    if meta.len() == 0 {
        return Err("datastore CA file is empty".into());
    }
    Ok(())
}

/// Read a bounded CA file after validating its opened metadata.
///
/// # Errors
/// Returns an error when the file is unreadable, not a regular non-empty file
/// or exceeds the size bound.
fn read_bounded(path: &Path) -> Result<Vec<u8>, String> {
    let file =
        fs::File::open(path).map_err(|e| format!("datastore CA file could not be read: {e}"))?;
    let opened = file
        .metadata()
        .map_err(|e| format!("datastore CA file could not be read: {e}"))?;
    validate_ca_metadata(&opened)?;
    let mut bytes = Vec::new();
    file.take(MAX_CA_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("datastore CA file could not be read: {e}"))?;
    if bytes.len() as u64 > MAX_CA_BYTES {
        return Err("datastore CA file exceeds 1 MiB".into());
    }
    Ok(bytes)
}

/// Read a regular non-symlink CA file within the size bound.
///
/// # Errors
/// Returns an error when the path is a symlink, missing or unreadable, empty
/// or too large.
fn read_ca_file(path: &Path) -> Result<Vec<u8>, String> {
    let link = fs::symlink_metadata(path)
        .map_err(|e| format!("datastore CA file could not be read: {e}"))?;
    if link.file_type().is_symlink() {
        return Err("datastore CA must not be a symlink".into());
    }
    read_bounded(path)
}

/// Parse one or more PEM certificates into a root store without ambient roots.
///
/// # Errors
/// Returns an error for invalid PEM, invalid certificates or an empty set.
fn parse_ca_pem(bytes: &[u8]) -> Result<RootCertStore, String> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(bytes) {
        let cert = cert.map_err(|e| format!("datastore CA contains invalid PEM: {e}"))?;
        roots
            .add(cert)
            .map_err(|e| format!("datastore CA contains an invalid certificate: {e}"))?;
    }
    if roots.is_empty() {
        return Err("datastore CA file contains no certificates".into());
    }
    Ok(roots)
}

/// Read and parse a CA file into a root store.
///
/// # Errors
/// Returns an error when reading or parsing the CA file fails.
fn load_ca_pem(path: &Path) -> Result<RootCertStore, String> {
    parse_ca_pem(&read_ca_file(path)?)
}

/// Require an explicit CA path and load its certificates.
///
/// # Errors
/// Returns an error when no CA path is given or the CA file is invalid.
fn load_ca(ca_file: Option<&Path>) -> Result<RootCertStore, String> {
    let path = ca_file.ok_or_else(|| {
        "sslmode=verify-ca/verify-full requires --datastore-ca-file; ambient roots are not used"
            .to_owned()
    })?;
    load_ca_pem(path)
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn webpki_error(error: &webpki::Error) -> rustls::Error {
    rustls::Error::General(format!(
        "postgres TLS certificate verification failed: {error:?}"
    ))
}

#[derive(Debug)]
struct VerifyCa {
    roots: Arc<RootCertStore>,
    supported: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for VerifyCa {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let cert = webpki::EndEntityCert::try_from(end_entity).map_err(|e| webpki_error(&e))?;
        cert.verify_for_usage(
            self.supported.all,
            &self.roots.roots,
            intermediates,
            now,
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(|e| webpki_error(&e))?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

#[derive(Debug)]
struct NoCertVerification {
    supported: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for NoCertVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

/// Build the `verify-full` WebPKI verifier for the given roots.
///
/// # Errors
/// Returns an error when the root store is empty or the verifier cannot be built.
fn verify_full_verifier(roots: RootCertStore) -> Result<Arc<dyn ServerCertVerifier>, String> {
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider())
        .build()
        .map_err(|e| format!("failed to build verify-full TLS verifier: {e}"))?;
    let verifier: Arc<dyn ServerCertVerifier> = verifier;
    Ok(verifier)
}

fn verify_ca_verifier(roots: RootCertStore) -> Arc<dyn ServerCertVerifier> {
    Arc::new(VerifyCa {
        roots: Arc::new(roots),
        supported: provider().signature_verification_algorithms,
    })
}

fn require_verifier() -> Arc<dyn ServerCertVerifier> {
    Arc::new(NoCertVerification {
        supported: provider().signature_verification_algorithms,
    })
}

/// Load the CA and build the `verify-ca` verifier.
///
/// # Errors
/// Returns an error when the CA path is missing or invalid.
fn verify_ca_from(ca_file: Option<&Path>) -> Result<Arc<dyn ServerCertVerifier>, String> {
    let roots = load_ca(ca_file)?;
    Ok(verify_ca_verifier(roots))
}

/// Load the CA and build the `verify-full` verifier.
///
/// # Errors
/// Returns an error when the CA path is missing or invalid, or the verifier
/// cannot be built.
fn verify_full_from(ca_file: Option<&Path>) -> Result<Arc<dyn ServerCertVerifier>, String> {
    let roots = load_ca(ca_file)?;
    verify_full_verifier(roots)
}

/// Build the certificate verifier for a mode and CA path.
///
/// # Errors
/// Returns an error for invalid CA material.
fn tls_verifier(
    mode: SslMode,
    ca_file: Option<&Path>,
) -> Result<Option<Arc<dyn ServerCertVerifier>>, String> {
    match mode {
        SslMode::Disable => Ok(None),
        SslMode::Require => Ok(Some(require_verifier())),
        SslMode::VerifyCa => verify_ca_from(ca_file).map(Some),
        SslMode::VerifyFull => verify_full_from(ca_file).map(Some),
    }
}

/// Build a rustls client config using the given certificate verifier.
///
/// # Errors
/// Returns an error when safe protocol versions cannot be configured.
fn client_config(verifier: Arc<dyn ServerCertVerifier>) -> Result<ClientConfig, String> {
    let builder = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("failed to configure PostgreSQL TLS protocol versions: {e}"))?;
    Ok(builder
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}

/// Build the rustls client configuration for the selected mode.
///
/// # Errors
/// Returns a validation error for incompatible CA/mode combinations or invalid
/// CA material, or a TLS configuration error.
pub(crate) fn build_client_config(
    mode: SslMode,
    ca_file: Option<&Path>,
) -> Result<Option<ClientConfig>, String> {
    validate_mode_ca(mode, ca_file.is_some())?;
    let verifier = tls_verifier(mode, ca_file)?;
    match verifier {
        None => Ok(None),
        Some(verifier) => Ok(Some(client_config(verifier)?)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose,
    };
    use rustls::pki_types::{PrivateKeyDer, ServerName};

    fn expect_err<T>(result: Result<T, String>) -> String {
        match result {
            Ok(_) => String::new(),
            Err(error) => error,
        }
    }

    /// Generate a test CA and a server certificate for the given SANs.
    ///
    /// # Errors
    /// Returns an error when certificate generation fails.
    fn test_certs(sans: &[&str]) -> Result<(String, String, String), Box<dyn std::error::Error>> {
        let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "h3s-test-ca");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_key = KeyPair::generate()?;
        let ca_cert = ca_params.self_signed(&ca_key)?;
        let issuer = Issuer::from_params(&ca_params, &ca_key);

        let mut server_params =
            CertificateParams::new(sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())?;
        server_params
            .distinguished_name
            .push(DnType::CommonName, "postgres");
        server_params.is_ca = IsCa::NoCa;
        server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let server_key = KeyPair::generate()?;
        let server_cert = server_params.signed_by(&server_key, &issuer)?;
        Ok((ca_cert.pem(), server_cert.pem(), server_key.serialize_pem()))
    }

    /// Decode a PEM certificate into DER.
    ///
    /// # Errors
    /// Returns an error when the PEM is invalid.
    fn server_der(pem: &str) -> Result<CertificateDer<'static>, Box<dyn std::error::Error>> {
        Ok(CertificateDer::from_pem_slice(pem.as_bytes())?)
    }

    /// Run a verifier against a certificate and server name.
    ///
    /// # Errors
    /// Returns a rustls error when the verifier rejects the certificate or name.
    fn verify_with(
        verifier: &Arc<dyn ServerCertVerifier>,
        cert: &CertificateDer<'static>,
        name: &str,
    ) -> Result<(), rustls::Error> {
        let server_name = ServerName::try_from(name.to_owned())
            .map_err(|e| rustls::Error::General(format!("invalid test server name: {e}")))?;
        verifier
            .verify_server_cert(cert, &[], &server_name, &[], UnixTime::now())
            .map(|_| ())
    }

    /// Build a rustls server config with the test certificate and key.
    ///
    /// # Errors
    /// Returns an error when the certificate or key is rejected.
    fn test_server_config(
        server_pem: &str,
        server_key_pem: &str,
    ) -> Result<Arc<rustls::ServerConfig>, Box<dyn std::error::Error>> {
        let server_cert = CertificateDer::from_pem_slice(server_pem.as_bytes())?;
        let server_key = PrivateKeyDer::from_pem_slice(server_key_pem.as_bytes())?;
        let config = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![server_cert], server_key)?;
        Ok(Arc::new(config))
    }

    #[test]
    /// Cover absent sslmode defaults for URL DSNs with and without a CA.
    ///
    /// # Panics
    /// Panics when the default mode or rewritten DSN differs.
    fn url_absent_mode_defaults_to_disable_or_verify_full() {
        let password = "sup3rsecret";
        let base = format!("postgres://user:{password}@localhost:5432/h3s");
        let prepared = prepare(&base, None).unwrap();
        assert_eq!(
            prepared.mode,
            SslMode::Disable,
            "absent CA defaults disable"
        );
        assert_eq!(prepared.dsn, format!("{base}?sslmode=disable"));
        assert!(prepared.dsn.contains(password), "other fields preserved");

        let ca = Path::new("/tmp/test-ca.pem");
        let prepared = prepare(&base, Some(ca)).unwrap();
        assert_eq!(
            prepared.mode,
            SslMode::VerifyFull,
            "CA defaults verify-full"
        );
        assert_eq!(prepared.dsn, format!("{base}?sslmode=require"));

        let prepared = prepare("postgresql://user@localhost:5432/h3s", None).unwrap();
        assert_eq!(prepared.mode, SslMode::Disable, "postgresql URL recognized");
        assert_eq!(
            prepared.dsn,
            "postgresql://user@localhost:5432/h3s?sslmode=disable"
        );
    }

    #[test]
    /// Cover explicit URL modes, query preservation and driver rewriting.
    ///
    /// # Panics
    /// Panics when a mode or rewritten DSN differs.
    fn url_explicit_modes_rewrite_and_preserve_parameters() {
        let password = "sup3rsecret";
        let base = format!("postgres://user:{password}@localhost:5432/h3s");
        let ca = Path::new("/tmp/test-ca.pem");

        let query = format!("{base}?application_name=h3s&sslmode=verify-ca&connect_timeout=5");
        let prepared = prepare(&query, Some(ca)).unwrap();
        assert_eq!(prepared.mode, SslMode::VerifyCa, "explicit verify-ca");
        assert_eq!(
            prepared.dsn,
            format!("{base}?application_name=h3s&connect_timeout=5&sslmode=require"),
            "query order and other parameters preserved"
        );

        let prepared = prepare(&format!("{base}?sslmode=require"), None).unwrap();
        assert_eq!(prepared.mode, SslMode::Require, "explicit require");
        assert_eq!(prepared.dsn, format!("{base}?sslmode=require"));

        let prepared = prepare(&format!("{base}?sslmode=verify-full"), Some(ca)).unwrap();
        assert_eq!(prepared.mode, SslMode::VerifyFull, "explicit verify-full");

        let prepared = prepare(&format!("{base}?sslmode=disable"), None).unwrap();
        assert_eq!(prepared.mode, SslMode::Disable, "explicit disable");
    }

    #[test]
    /// Reject bad URL sslmode values without echoing the password.
    ///
    /// # Panics
    /// Panics when a bad value is accepted or the password appears in an error.
    fn url_rejects_bad_modes_without_echoing_password() {
        let password = "never-print-this-password";
        let base = format!("postgres://user:{password}@localhost:5432/h3s");
        let ca = Path::new("/tmp/test-ca.pem");

        for suffix in [
            "?sslmode=prefer",
            "?sslmode=bogus",
            "?sslmode=",
            "?sslmode",
            "?sslmode=require&sslmode=verify-full",
            "?sslmode=disable",
        ] {
            let result = prepare(&format!("{base}{suffix}"), Some(ca));
            let error = expect_err(result);
            assert!(!error.is_empty(), "expected error for {suffix}");
            assert!(
                !error.contains(password),
                "password leaked for {suffix}: {error}"
            );
        }
        let error = expect_err(prepare(&format!("{base}?sslmode=verify-full"), None));
        assert!(error.contains("requires --datastore-ca-file"), "{error}");
        let error = expect_err(prepare(&format!("{base}?sslmode=require"), Some(ca)));
        assert!(error.contains("does not verify certificates"), "{error}");
        let error = expect_err(prepare(&format!("{base}?sslmode=prefer"), None));
        assert!(
            error.contains("sslmode=prefer is not supported") && error.contains("allowed:"),
            "{error}"
        );
        let error = expect_err(prepare(&format!("{base}?sslmode=bogus"), None));
        assert!(
            error.contains("invalid or empty sslmode") && !error.contains("prefer"),
            "{error}"
        );
    }

    #[test]
    /// Cover key-value sslmode rewriting and preserved quoted tokens.
    ///
    /// # Panics
    /// Panics when a mode or rewritten DSN differs.
    fn key_value_modes_rewrite_and_preserve_tokens() {
        let ca = Path::new("/tmp/test-ca.pem");
        let password = "never-print-this-password";
        let dsn = format!("host=localhost user=h3s password='{password} with spaces' dbname=h3s");
        let prepared = prepare(&dsn, None).unwrap();
        assert_eq!(
            prepared.mode,
            SslMode::Disable,
            "kv absent CA defaults disable"
        );
        assert_eq!(prepared.dsn, format!("{dsn} sslmode=disable"));
        assert!(
            prepared
                .dsn
                .contains(&format!("password='{password} with spaces'")),
            "quoted password preserved"
        );

        let dsn = format!("host=localhost sslmode='verify-ca' password={password}");
        let prepared = prepare(&dsn, Some(ca)).unwrap();
        assert_eq!(prepared.mode, SslMode::VerifyCa, "quoted kv verify-ca");
        assert_eq!(
            prepared.dsn,
            format!("host=localhost password={password} sslmode=require")
        );

        let dsn = format!("host=localhost sslmode=verify-full password={password}");
        let prepared = prepare(&dsn, Some(ca)).unwrap();
        assert_eq!(prepared.mode, SslMode::VerifyFull, "kv verify-full");
    }

    #[test]
    /// Reject malformed key-value DSNs without echoing the password.
    ///
    /// # Panics
    /// Panics when a bad DSN is accepted or the password appears in an error.
    fn key_value_modes_reject_bad_modes() {
        let ca = Path::new("/tmp/test-ca.pem");
        let password = "never-print-this-password";
        for dsn in [
            format!("host=localhost sslmode=prefer password={password}"),
            format!("host=localhost sslmode=bogus password={password}"),
            format!("host=localhost sslmode='' password={password}"),
            format!("host=localhost sslmode=require sslmode=disable password={password}"),
            format!("host=localhost sslmode password={password}"),
            format!("host=localhost password='{password}"),
            format!("host=localhost password='{password}\\"),
            format!("host=localhost password='{password}'tail"),
            format!("host=localhost password='{password}'host=localhost"),
            format!("=value password={password}"),
            "host=localhost password=trailing\\".to_owned(),
        ] {
            let error = expect_err(prepare(&dsn, Some(ca)));
            assert!(!error.is_empty(), "expected kv error for {dsn}");
            assert!(
                !error.contains(password),
                "password leaked for {dsn}: {error}"
            );
        }
    }

    #[test]
    /// Cover key-value escapes and quoted value preservation.
    ///
    /// # Panics
    /// Panics when the parsed mode or preserved token differs.
    fn key_value_escapes_and_unquoted_values_are_preserved() {
        let dsn = "host=localhost password=pa\\ ss sslmode=require";
        let prepared = prepare(dsn, None).unwrap();
        assert_eq!(prepared.mode, SslMode::Require, "escaped value parsed");
        assert_eq!(prepared.dsn, dsn, "escaped token preserved");

        let dsn = "host=localhost password='a\\'b' sslmode=disable";
        let prepared = prepare(dsn, None).unwrap();
        assert_eq!(prepared.mode, SslMode::Disable, "quoted escape parsed");
        assert!(prepared.dsn.contains("password='a\\'b'"));
    }

    #[test]
    /// Cover CA file validation for valid, missing, empty, directory and symlink paths.
    ///
    /// # Panics
    /// Panics when a valid file fails or an invalid path is accepted.
    fn ca_loading_validates_valid_and_bad_files() {
        let dir = tempfile::tempdir().unwrap();
        let (ca_pem, _, _) = test_certs(&["localhost"]).unwrap();
        let valid = dir.path().join("ca.pem");
        fs::write(&valid, &ca_pem).unwrap();
        assert_eq!(load_ca_pem(&valid).unwrap().len(), 1, "one CA loaded");

        let missing = dir.path().join("missing.pem");
        assert!(load_ca_pem(&missing).is_err(), "missing file fails");

        let empty = dir.path().join("empty.pem");
        fs::write(&empty, "").unwrap();
        let error = load_ca_pem(&empty).unwrap_err();
        assert!(error.contains("is empty"), "empty file error: {error}");

        let oversized = dir.path().join("oversized.pem");
        let oversized_len = usize::try_from(MAX_CA_BYTES + 1).unwrap();
        fs::write(&oversized, vec![b'a'; oversized_len]).unwrap();
        assert!(load_ca_pem(&oversized).is_err(), "oversized file fails");

        let directory = dir.path().join("directory");
        fs::create_dir(&directory).unwrap();
        let error = load_ca_pem(&directory).unwrap_err();
        assert!(error.contains("regular file"), "directory error: {error}");

        #[cfg(unix)]
        {
            let link = dir.path().join("link.pem");
            std::os::unix::fs::symlink(&valid, &link).unwrap();
            assert!(load_ca_pem(&link).is_err(), "symlink fails");
        }
    }

    #[test]
    /// Enforce the CA file size bound exactly.
    ///
    /// # Panics
    /// Panics when the bound is off by one or too small.
    fn ca_loading_enforces_size_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let mid = dir.path().join("mid.pem");
        fs::write(&mid, vec![b'a'; 4096]).unwrap();
        assert_eq!(read_bounded(&mid).unwrap().len(), 4096, "4 KiB accepted");

        let exact_len = usize::try_from(MAX_CA_BYTES).unwrap();
        let exact = dir.path().join("exact.pem");
        fs::write(&exact, vec![b'a'; exact_len]).unwrap();
        assert_eq!(
            read_bounded(&exact).unwrap().len(),
            exact_len,
            "exact bound accepted"
        );

        let over_len = usize::try_from(MAX_CA_BYTES + 1).unwrap();
        let over = dir.path().join("over.pem");
        fs::write(&over, vec![b'a'; over_len]).unwrap();
        let error = read_bounded(&over).unwrap_err();
        assert!(error.contains("exceeds 1 MiB"), "oversized error: {error}");
    }

    #[test]
    /// Reject non-PEM and corrupt PEM CA files.
    ///
    /// # Panics
    /// Panics when invalid PEM content is accepted.
    fn ca_loading_rejects_invalid_pem() {
        let dir = tempfile::tempdir().unwrap();
        let text = dir.path().join("text.pem");
        fs::write(&text, "not a certificate").unwrap();
        assert!(load_ca_pem(&text).is_err(), "non-PEM file fails");

        let corrupt = dir.path().join("corrupt.pem");
        fs::write(
            &corrupt,
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert!(load_ca_pem(&corrupt).is_err(), "invalid certificate fails");
    }

    #[test]
    /// Cover verify-full chain and hostname verification.
    ///
    /// # Panics
    /// Panics when verify-full accepts a wrong host or empty roots.
    fn verify_full_enforces_chain_and_hostname() {
        let (ca_pem, server_pem, _) = test_certs(&["localhost"]).unwrap();
        let cert = server_der(&server_pem).unwrap();
        let roots = parse_ca_pem(ca_pem.as_bytes()).unwrap();
        let full = verify_full_verifier(roots).unwrap();
        assert!(verify_with(&full, &cert, "localhost").is_ok());
        assert!(verify_with(&full, &cert, "other.invalid").is_err());
        assert!(verify_full_verifier(RootCertStore::empty()).is_err());
    }

    #[test]
    /// Cover verify-ca chain verification without hostname checks.
    ///
    /// # Panics
    /// Panics when verify-ca accepts a wrong CA or rejects a valid chain.
    fn verify_ca_enforces_chain_without_hostname() {
        let (ca_pem, server_pem, _) = test_certs(&["localhost"]).unwrap();
        let (other_ca_pem, _, _) = test_certs(&["localhost"]).unwrap();
        let cert = server_der(&server_pem).unwrap();
        let roots = parse_ca_pem(ca_pem.as_bytes()).unwrap();
        let other_roots = parse_ca_pem(other_ca_pem.as_bytes()).unwrap();
        let ca_only = verify_ca_verifier(roots);
        assert!(verify_with(&ca_only, &cert, "localhost").is_ok());
        assert!(verify_with(&ca_only, &cert, "other.invalid").is_ok());
        assert!(!ca_only.supported_verify_schemes().is_empty());
        let wrong_ca = verify_ca_verifier(other_roots);
        assert!(verify_with(&wrong_ca, &cert, "localhost").is_err());
    }

    #[test]
    /// Cover require mode skipping certificate verification.
    ///
    /// # Panics
    /// Panics when require rejects an untrusted certificate.
    fn require_skips_certificate_verification() {
        let (_, server_pem, _) = test_certs(&["localhost"]).unwrap();
        let cert = server_der(&server_pem).unwrap();
        let require = require_verifier();
        assert!(verify_with(&require, &cert, "anything.invalid").is_ok());
        assert!(!require.supported_verify_schemes().is_empty());
    }

    #[test]
    /// Cover client config construction for every mode.
    ///
    /// # Panics
    /// Panics when a valid mode fails to build a config.
    fn build_client_config_builds_each_mode() {
        let dir = tempfile::tempdir().unwrap();
        let (ca_pem, _, _) = test_certs(&["localhost"]).unwrap();
        let ca = dir.path().join("ca.pem");
        fs::write(&ca, &ca_pem).unwrap();
        assert!(build_client_config(SslMode::Disable, None)
            .unwrap()
            .is_none());
        assert!(build_client_config(SslMode::Require, None)
            .unwrap()
            .is_some());
        assert!(build_client_config(SslMode::VerifyCa, Some(&ca))
            .unwrap()
            .is_some());
        assert!(build_client_config(SslMode::VerifyFull, Some(&ca))
            .unwrap()
            .is_some());
    }

    #[test]
    /// Reject incompatible client config modes and CA paths.
    ///
    /// # Panics
    /// Panics when an invalid combination is accepted.
    fn build_client_config_rejects_bad_modes() {
        let dir = tempfile::tempdir().unwrap();
        let (ca_pem, _, _) = test_certs(&["localhost"]).unwrap();
        let ca = dir.path().join("ca.pem");
        fs::write(&ca, &ca_pem).unwrap();
        assert!(build_client_config(SslMode::Disable, Some(&ca)).is_err());
        assert!(build_client_config(SslMode::Require, Some(&ca)).is_err());
        assert!(build_client_config(SslMode::VerifyFull, None).is_err());
        assert!(build_client_config(SslMode::VerifyCa, Some(Path::new("/nonexistent"))).is_err());
    }

    #[test]
    /// Drive real rustls handshakes for all TLS modes.
    ///
    /// # Panics
    /// Panics when a handshake fails.
    fn client_config_and_verifier_handshake_paths_work() {
        let dir = tempfile::tempdir().unwrap();
        let (ca_pem, server_pem, server_key_pem) = test_certs(&["localhost"]).unwrap();
        let ca = dir.path().join("ca.pem");
        fs::write(&ca, &ca_pem).unwrap();
        let server_config = test_server_config(&server_pem, &server_key_pem).unwrap();
        for (mode, ca_file) in [
            (SslMode::Require, None),
            (SslMode::VerifyCa, Some(ca.as_path())),
            (SslMode::VerifyFull, Some(ca.as_path())),
        ] {
            let client = build_client_config(mode, ca_file).unwrap().unwrap();
            handshake(client, Arc::clone(&server_config), "localhost").unwrap();
        }
    }

    /// Drive a client and server handshake to completion.
    ///
    /// # Errors
    /// Returns an error when the handshake fails or does not complete in 32 rounds.
    fn handshake(
        client_config: ClientConfig,
        server_config: Arc<rustls::ServerConfig>,
        name: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let server_name = ServerName::try_from(name.to_owned())?;
        let mut client = rustls::ClientConnection::new(Arc::new(client_config), server_name)?;
        let mut server = rustls::ServerConnection::new(server_config)?;
        let mut buf = Vec::new();
        for _ in 0..32 {
            client.write_tls(&mut buf)?;
            if !buf.is_empty() {
                server.read_tls(&mut &buf[..])?;
                server.process_new_packets()?;
                buf.clear();
            }
            server.write_tls(&mut buf)?;
            if !buf.is_empty() {
                client.read_tls(&mut &buf[..])?;
                client.process_new_packets()?;
                buf.clear();
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(());
            }
        }
        Err("handshake did not finish".into())
    }
}
