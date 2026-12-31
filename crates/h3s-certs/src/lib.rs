#![expect(
    clippy::expect_used,
    reason = "certificate generation unwraps values built by the same function"
)]
//! Persistent cluster PKI. TLS validates certificate chains before the HTTP
//! layer extracts identities. Issuance is an administrative operation.
use base64::{engine::general_purpose::STANDARD, Engine};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    server::WebPkiClientVerifier,
    RootCertStore,
};
use serde::{Deserialize, Serialize};
use std::{fs, io::Write, path::Path, sync::Arc};
use time::{Duration, OffsetDateTime};
use x509_parser::prelude::{FromDer, X509Certificate};

pub mod private;
pub mod resolver;

pub use resolver::{ReloadableClientCert, ReloadableServerCert};

pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");
/// The persisted cluster bundle inside the PKI directory.
const BUNDLE: &str = "cluster-pki.json";
/// A serving certificate is replaced this long before it expires.
pub const SERVING_RENEWAL_WINDOW: Duration = Duration::days(30);
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("PKI I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid PKI bundle: {0}")]
    Invalid(String),
    #[error("certificate generation: {0}")]
    Generate(#[from] rcgen::Error),
    #[error("TLS configuration: {0}")]
    Tls(#[from] rustls::Error),
    #[error("PKI serialization: {0}")]
    Json(#[from] serde_json::Error),
}

/// Contains a private key; deliberately does not implement Debug.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    certificate_pem: String,
    private_key_pem: String,
}
impl Identity {
    /// Parse a client-held key/certificate pair; callers must separately verify
    /// its CA chain and expected subject before using it as a node identity.
    pub fn from_pem(certificate_pem: String, private_key_pem: String) -> Result<Self> {
        let identity = Self {
            certificate_pem,
            private_key_pem,
        };
        identity.validate_key_pair()?;
        Ok(identity)
    }

    pub fn certificate_pem(&self) -> &str {
        &self.certificate_pem
    }
    pub fn certificate_der(&self) -> Result<CertificateDer<'static>> {
        CertificateDer::from_pem_slice(self.certificate_pem.as_bytes())
            .map_err(|_| Error::Invalid("certificate PEM".into()))
    }
    /// Wall-clock notAfter from the leaf. Used to replace three-day operator certs.
    pub fn not_after(&self) -> Result<OffsetDateTime> {
        let der = self.certificate_der()?;
        let not_after = {
            let (_, cert) = X509Certificate::from_der(der.as_ref())
                .map_err(|error| Error::Invalid(error.to_string()))?;
            cert.validity().not_after.to_datetime()
        };
        Ok(not_after)
    }
    pub fn common_name(&self) -> Result<String> {
        let der = self.certificate_der()?;
        let (_, cert) = X509Certificate::from_der(der.as_ref())
            .map_err(|error| Error::Invalid(error.to_string()))?;
        let mut names = cert.subject().iter_common_name();
        let attr = names
            .next()
            .ok_or_else(|| Error::Invalid("common name".into()))?;
        let value = attr
            .as_str()
            .map_err(|_| Error::Invalid("common name".into()))?
            .to_owned();
        drop(names);
        Ok(value)
    }
    /// Raw X.509 serial number bytes from the leaf certificate.
    ///
    /// # Errors
    /// Returns an error when the certificate PEM or DER cannot be parsed.
    pub fn serial_number(&self) -> Result<Vec<u8>> {
        let der = self.certificate_der()?;
        let (_, cert) = X509Certificate::from_der(der.as_ref())
            .map_err(|error| Error::Invalid(error.to_string()))?;
        Ok(cert.raw_serial().to_vec())
    }
    fn private_key_der(&self) -> Result<PrivateKeyDer<'static>> {
        PrivateKeyDer::from_pem_slice(self.private_key_pem.as_bytes())
            .map_err(|_| Error::Invalid("private key PEM".into()))
    }
    fn validate_key_pair(&self) -> Result<()> {
        rustls::sign::CertifiedKey::from_der(
            vec![self.certificate_der()?],
            self.private_key_der()?,
            &provider(),
        )?;
        Ok(())
    }
}

/// Atomically persisted in the runtime data directory, never in the Nix store.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterPki {
    version: u32,
    ca: Identity,
    server: Identity,
    admin: Identity,
}
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}
impl ClusterPki {
    /// Replace the serving certificate when it expires inside
    /// [`SERVING_RENEWAL_WINDOW`], keeping the CA certificate byte for byte.
    ///
    /// Called by the server entry point before the listener is built. The
    /// replacement carries the caller's current serving names and a fresh key;
    /// an administrator, node or client certificate is never touched.
    /// # Errors
    pub fn renew_serving_certificate_if_expiring(
        directory: &Path,
        server_names: &[String],
    ) -> Result<bool> {
        Self::renew_serving_certificate_within(directory, server_names, SERVING_RENEWAL_WINDOW)
    }

    /// Replace the serving certificate when it expires within `window`, keeping
    /// the CA certificate and admin/client identities untouched.
    ///
    /// # Errors
    /// Returns an error when the bundle is invalid, unreadable, or cannot be persisted.
    pub fn renew_serving_certificate_within(
        directory: &Path,
        server_names: &[String],
        window: Duration,
    ) -> Result<bool> {
        let Some((_lock, mut pki)) = Self::load_for_renewal(directory, Some(server_names))? else {
            return Ok(false);
        };
        pki.rotate_serving_if_due(directory, server_names, window)
    }

    /// # Errors
    fn rotate_serving_if_due(
        &mut self,
        directory: &Path,
        server_names: &[String],
        window: Duration,
    ) -> Result<bool> {
        if !needs_renewal(&self.server, window)? {
            return Ok(false);
        }
        self.reissue_and_persist_server(directory, server_names)
    }

    /// # Errors
    fn reissue_and_persist_server(
        &mut self,
        directory: &Path,
        server_names: &[String],
    ) -> Result<bool> {
        let issuer = self.issuer()?;
        self.server = issue(
            &issuer,
            "h3s-apiserver",
            None,
            server_names,
            ExtendedKeyUsagePurpose::ServerAuth,
        )?;
        self.validate(server_names)?;
        self.persist(directory)?;
        Ok(true)
    }

    /// Replace the administrator client certificate when it expires inside
    /// [`SERVING_RENEWAL_WINDOW`], keeping the CA and serving certificates untouched.
    ///
    /// # Errors
    /// Returns an error when the bundle is invalid, unreadable, or cannot be persisted.
    pub fn renew_admin_certificate_if_expiring(directory: &Path) -> Result<bool> {
        Self::renew_admin_certificate_within(directory, SERVING_RENEWAL_WINDOW)
    }

    /// Replace the administrator client certificate when it expires within `window`,
    /// keeping the CA and serving certificates untouched.
    ///
    /// # Errors
    /// Returns an error when the bundle is invalid, unreadable, or cannot be persisted.
    pub fn renew_admin_certificate_within(directory: &Path, window: Duration) -> Result<bool> {
        let Some((_lock, mut pki)) = Self::load_for_renewal(directory, None)? else {
            return Ok(false);
        };
        pki.rotate_admin_if_due(directory, window)
    }

    /// # Errors
    fn rotate_admin_if_due(&mut self, directory: &Path, window: Duration) -> Result<bool> {
        if !needs_renewal(&self.admin, window)? {
            return Ok(false);
        }
        self.reissue_and_persist_admin(directory)
    }

    /// # Errors
    fn reissue_and_persist_admin(&mut self, directory: &Path) -> Result<bool> {
        let issuer = self.issuer()?;
        self.admin = issue(
            &issuer,
            "h3s-admin",
            Some("system:masters"),
            &[],
            ExtendedKeyUsagePurpose::ClientAuth,
        )?;
        self.verify_and_persist_admin(directory)
    }

    /// # Errors
    fn verify_and_persist_admin(&self, directory: &Path) -> Result<bool> {
        self.validate_ca()?;
        let roots = Arc::new(self.roots()?);
        self.validate_admin(&roots)?;
        self.persist(directory)?;
        Ok(true)
    }

    /// # Errors
    fn load_for_renewal(
        directory: &Path,
        server_names: Option<&[String]>,
    ) -> Result<Option<(fs::File, Self)>> {
        private_directory(directory)?;
        let lock = bundle_lock(directory)?;
        let path = directory.join(BUNDLE);
        let pki = Self::load_if_exists(&path, server_names)?;
        Ok(pki.map(|bundle| (lock, bundle)))
    }

    /// # Errors
    fn load_if_exists(path: &Path, server_names: Option<&[String]>) -> Result<Option<Self>> {
        if !path.try_exists()? {
            return Ok(None);
        }
        Self::load_with_optional_names(path, server_names).map(Some)
    }

    /// # Errors
    fn load_with_optional_names(path: &Path, server_names: Option<&[String]>) -> Result<Self> {
        match server_names {
            Some(names) => Self::load(path, names),
            None => Self::load_unverified_server(path),
        }
    }

    /// Corrupt, expired, insecure or incompatible existing material fails closed.
    /// A valid legacy serving leaf missing AKI is reissued atomically under a
    /// bundle lock, preserving CA, private key, subject, SANs and expiry. Other
    /// material is retained. Concurrent bootstrap uses create-if-absent.
    pub fn open_or_create(directory: &Path, server_names: &[String]) -> Result<Self> {
        private_directory(directory)?;
        // Serialize creation and the narrowly scoped legacy serving-cert repair.
        // The separate lock inode is stable across atomic bundle replacement.
        let _lock = bundle_lock(directory)?;
        let path = directory.join(BUNDLE);
        if path.try_exists()? {
            return Self::open_existing(&path, directory, server_names);
        }
        Self::create_bundle(&path, directory, server_names)
    }

    /// # Errors
    fn open_existing(path: &Path, directory: &Path, server_names: &[String]) -> Result<Self> {
        let mut pki = Self::load(path, server_names)?;
        pki.apply_legacy_repair(directory, server_names)?;
        Ok(pki)
    }

    /// # Errors
    fn apply_legacy_repair(&mut self, directory: &Path, server_names: &[String]) -> Result<()> {
        if self.repair_legacy_serving_certificate()? {
            self.validate(server_names)?;
            self.persist(directory)?;
        }
        Ok(())
    }

    /// # Errors
    fn write_bundle_temp(directory: &Path, pki: &Self) -> Result<tempfile::NamedTempFile> {
        let mut tmp = tempfile::NamedTempFile::new_in(directory)?;
        serde_json::to_writer(tmp.as_file_mut(), pki)?;
        tmp.as_file_mut().write_all(b"\n")?;
        tmp.as_file().sync_all()?;
        Ok(tmp)
    }

    /// # Errors
    fn create_bundle(path: &Path, directory: &Path, server_names: &[String]) -> Result<Self> {
        let pki = Self::generate(server_names)?;
        let tmp = Self::write_bundle_temp(directory, &pki)?;
        Self::persist_new_bundle(tmp, path, directory, server_names, pki)
    }

    /// # Errors
    fn persist_new_bundle(
        tmp: tempfile::NamedTempFile,
        path: &Path,
        directory: &Path,
        server_names: &[String],
        pki: Self,
    ) -> Result<Self> {
        match tmp.persist_noclobber(path) {
            Ok(_) => sync_and_return(directory, pki),
            Err(e) => handle_bundle_persist_err(e.error, path, server_names),
        }
    }

    /// # Errors
    fn load_unverified_server(path: &Path) -> Result<Self> {
        let file = open_bundle_file(path)?;
        check_bundle_metadata(&file)?;
        let pki: Self = serde_json::from_reader(file)?;
        if pki.version != 1 {
            return Err(Error::Invalid("unsupported bundle version".into()));
        }
        Ok(pki)
    }

    /// # Errors
    fn load(path: &Path, server_names: &[String]) -> Result<Self> {
        let pki = Self::load_unverified_server(path)?;
        pki.validate(server_names)?;
        Ok(pki)
    }
    fn generate(server_names: &[String]) -> Result<Self> {
        if server_names.is_empty() {
            return Err(Error::Invalid("serving SAN required".into()));
        }
        let mut params = parameters("h3s-cluster-ca", None, &[], Duration::days(3650))?;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let key = KeyPair::generate()?;
        let cert = params.self_signed(&key)?;
        let issuer = Issuer::from_params(&params, &key);
        let server = issue(
            &issuer,
            "h3s-apiserver",
            None,
            server_names,
            ExtendedKeyUsagePurpose::ServerAuth,
        )?;
        let admin = issue(
            &issuer,
            "h3s-admin",
            Some("system:masters"),
            &[],
            ExtendedKeyUsagePurpose::ClientAuth,
        )?;
        let pki = Self {
            version: 1,
            ca: Identity {
                certificate_pem: cert.pem(),
                private_key_pem: key.serialize_pem(),
            },
            server,
            admin,
        };
        pki.validate(server_names)?;
        Ok(pki)
    }
    fn repair_legacy_serving_certificate(&mut self) -> Result<bool> {
        let der = self.server.certificate_der()?;
        let (_, cert) = X509Certificate::from_der(der.as_ref())
            .map_err(|_| Error::Invalid("serving DER".into()))?;
        if has_authority_key_id(&cert) {
            return Ok(false);
        }
        self.resign_legacy_serving(&cert)
    }

    /// # Errors
    fn resign_legacy_serving(&mut self, cert: &X509Certificate<'_>) -> Result<bool> {
        verify_legacy_subject(cert)?;
        let params = legacy_serving_params(cert)?;
        let key = KeyPair::from_pem(&self.server.private_key_pem)?;
        self.server.certificate_pem = params.signed_by(&key, &self.issuer()?)?.pem();
        Ok(true)
    }
    /// Write the bundle atomically under the caller's bundle lock.
    fn persist(&self, directory: &Path) -> Result<()> {
        let path = directory.join(BUNDLE);
        let mut tmp = tempfile::NamedTempFile::new_in(directory)?;
        serde_json::to_writer(tmp.as_file_mut(), self)?;
        tmp.as_file_mut().write_all(b"\n")?;
        tmp.as_file().sync_all()?;
        tmp.persist(&path).map_err(|e| Error::Io(e.error))?;
        fs::File::open(directory)?.sync_all()?;
        Ok(())
    }
    /// # Errors
    /// Returns an error when the CA bundle is malformed or has no certificate.
    fn ca_primary_der(&self) -> Result<CertificateDer<'static>> {
        let certificates = parse_ca_bundle_pem(self.ca.certificate_pem.as_bytes())?;
        certificates
            .into_iter()
            .next()
            .ok_or_else(|| Error::Invalid("cluster CA bundle is empty".into()))
    }

    /// # Errors
    /// Returns an error when the CA key or primary CA certificate is invalid.
    fn issuer(&self) -> Result<Issuer<'static, KeyPair>> {
        let key = KeyPair::from_pem(&self.ca.private_key_pem)?;
        Ok(Issuer::from_ca_cert_der(&self.ca_primary_der()?, key)?)
    }
    fn validate(&self, server_names: &[String]) -> Result<()> {
        self.server.validate_key_pair()?;
        self.validate_ca()?;
        let roots = Arc::new(self.roots()?);
        self.validate_admin(&roots)?;
        self.validate_server_names(&roots, server_names)
    }

    /// # Errors
    fn validate_primary_key(&self, primary: &CertificateDer<'static>) -> Result<()> {
        let key = PrivateKeyDer::from_pem_slice(self.ca.private_key_pem.as_bytes())
            .map_err(|error| Error::Invalid(format!("private key PEM: {error}")))?;
        rustls::sign::CertifiedKey::from_der(vec![primary.clone()], key, &provider())?;
        Ok(())
    }

    /// # Errors
    fn validate_ca(&self) -> Result<()> {
        let certificates = parse_ca_bundle_pem(self.ca.certificate_pem.as_bytes())?;
        for certificate in &certificates {
            verify_ca_constraints(certificate)?;
        }
        let primary = certificates
            .first()
            .ok_or_else(|| Error::Invalid("cluster CA bundle is empty".into()))?;
        self.validate_primary_key(primary)
    }

    /// # Errors
    fn validate_admin(&self, roots: &Arc<RootCertStore>) -> Result<()> {
        self.admin.validate_key_pair()?;
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::clone(roots), provider())
            .build()
            .map_err(|e| Error::Invalid(e.to_string()))?;
        verifier.verify_client_cert(&self.admin.certificate_der()?, &[], UnixTime::now())?;
        Ok(())
    }

    /// # Errors
    fn validate_server_names(
        &self,
        roots: &Arc<RootCertStore>,
        server_names: &[String],
    ) -> Result<()> {
        if server_names.is_empty() {
            return Err(Error::Invalid("serving SAN required".into()));
        }
        let verifier = build_server_verifier(roots)?;
        let der = self.server.certificate_der()?;
        verify_all_server_names(verifier.as_ref(), &der, server_names)
    }
    pub fn ca_pem(&self) -> &str {
        self.ca.certificate_pem()
    }
    pub fn admin(&self) -> &Identity {
        &self.admin
    }
    pub fn roots(&self) -> Result<RootCertStore> {
        root_store_from_pem(self.ca.certificate_pem.as_bytes())
    }
    /// The authorized join handler chooses node subjects; joining clients cannot
    /// supply arbitrary usernames/groups.
    pub fn issue_client(&self, username: &str, group: Option<&str>) -> Result<Identity> {
        self.issue_client_with_lifetime(username, group, Duration::days(365))
    }
    /// CoreDNS Kubernetes plugin client. Durable default is 365 days, replacing
    /// the three-day operator-issued checkpoint certificate.
    pub const COREDNS_CLIENT_NAME: &'static str = "system:coredns";
    pub fn issue_client_with_lifetime(
        &self,
        username: &str,
        group: Option<&str>,
        lifetime: Duration,
    ) -> Result<Identity> {
        issue_with_lifetime(
            &self.issuer()?,
            username,
            group,
            &[],
            ExtendedKeyUsagePurpose::ClientAuth,
            lifetime,
        )
    }
    pub fn issue_coredns_client(&self) -> Result<Identity> {
        self.issue_client_with_lifetime(Self::COREDNS_CLIENT_NAME, None, Duration::days(365))
    }
    /// Reissue a client leaf with a new lifetime, keeping the common name.
    pub fn renew_client(&self, existing: &Identity, lifetime: Duration) -> Result<Identity> {
        self.issue_client_with_lifetime(&existing.common_name()?, None, lifetime)
    }
    /// Verify CSR possession, then replace every requested certificate parameter
    /// with the server's node policy. CSR subjects, CA bits, SANs and usages
    /// never select privileges. Private keys remain on the worker.
    pub fn sign_node_csr(&self, node: &str, csr_pem: &str) -> Result<String> {
        if !h3s_api::valid_node_name(node) || csr_pem.len() > 8192 {
            return Err(Error::Invalid("invalid node name or CSR length".into()));
        }
        let mut csr = rcgen::CertificateSigningRequestParams::from_pem(csr_pem)?;
        let mut params = parameters(
            &format!("system:node:{node}"),
            Some("system:nodes"),
            &[],
            Duration::days(365),
        )?;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.use_authority_key_identifier_extension = true;
        params.serial_number = Some(uuid::Uuid::new_v4().as_bytes().to_vec().into());
        csr.params = params;
        Ok(csr.signed_by(&self.issuer()?)?.pem())
    }
    /// Kubelet leaves use a dedicated name space, never a submitted node/IP SAN.
    pub fn sign_kubelet_csr(&self, node: &str, csr_pem: &str) -> Result<String> {
        if !h3s_api::valid_node_name(node) || csr_pem.len() > 8192 {
            return Err(Error::Invalid("invalid kubelet CSR/name".into()));
        }
        let mut csr = rcgen::CertificateSigningRequestParams::from_pem(csr_pem)?;
        let mut params = parameters(
            &format!("system:node:{node}"),
            None,
            &[kubelet_dns_name(node)],
            Duration::days(365),
        )?;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        params.serial_number = Some(uuid::Uuid::new_v4().as_bytes().to_vec().into());
        csr.params = params;
        Ok(csr.signed_by(&self.issuer()?)?.pem())
    }
    pub fn issue_serving(&self, name: &str, sans: &[String]) -> Result<Identity> {
        if sans.is_empty() {
            return Err(Error::Invalid("serving SAN required".into()));
        }
        issue(
            &self.issuer()?,
            name,
            None,
            sans,
            ExtendedKeyUsagePurpose::ServerAuth,
        )
    }
    /// Return the currently loaded serving identity.
    pub fn server(&self) -> &Identity {
        &self.server
    }
    /// Missing certificates are allowed for health/version and bearer auth.
    /// Invalid presented certificates still fail TLS. HTTP must authorize requests.
    /// # Errors
    pub fn server_config(&self) -> Result<rustls::ServerConfig> {
        Ok(self.server_config_with_resolver()?.0)
    }
    /// Build a server TLS config backed by a live-swappable serving certificate resolver.
    ///
    /// # Errors
    /// Returns an error when client verifier construction or leaf parsing fails.
    pub fn server_config_with_resolver(
        &self,
    ) -> Result<(rustls::ServerConfig, ReloadableServerCert)> {
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(self.roots()?), provider())
                .allow_unauthenticated()
                .build()
                .map_err(|e| Error::Invalid(e.to_string()))?;
        let resolver = ReloadableServerCert::from_identity(&self.server)?;
        let mut config = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()?
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(Arc::new(resolver.clone()));
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok((config, resolver))
    }
    pub fn client_config(&self, identity: Option<&Identity>) -> Result<rustls::ClientConfig> {
        let builder = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(self.roots()?);
        Ok(match identity {
            Some(id) => {
                builder.with_client_auth_cert(vec![id.certificate_der()?], id.private_key_der()?)?
            }
            None => builder.with_no_client_auth(),
        })
    }
    /// JSON is valid kubeconfig YAML. Caller must install this secret with 0600.
    pub fn kubeconfig(&self, endpoint: &str, identity: &Identity) -> Result<String> {
        if !endpoint.starts_with("https://") || endpoint.contains(['\n', '\r', '#', '@']) {
            return Err(Error::Invalid(
                "kubeconfig requires HTTPS without userinfo/fragment".into(),
            ));
        }
        Ok(serde_json::to_string_pretty(&serde_json::json!({
            "apiVersion":"v1", "kind":"Config",
            "clusters":[{"name":"h3s","cluster":{"server":endpoint,"certificate-authority-data":STANDARD.encode(self.ca_pem())}}],
            "users":[{"name":"h3s-user","user":{"client-certificate-data":STANDARD.encode(identity.certificate_pem()),"client-key-data":STANDARD.encode(&identity.private_key_pem)}}],
            "contexts":[{"name":"h3s","context":{"cluster":"h3s","user":"h3s-user","namespace":"default"}}],
            "current-context":"h3s"
        }))?)
    }
}
fn parameters(
    name: &str,
    group: Option<&str>,
    sans: &[String],
    lifetime: Duration,
) -> Result<CertificateParams> {
    if name.is_empty()
        || name.len() > 1024
        || name.chars().any(char::is_control)
        || group.is_some_and(|g| g.is_empty() || g.len() > 253 || g.chars().any(char::is_control))
    {
        return Err(Error::Invalid("certificate subject".into()));
    }
    let mut p = CertificateParams::new(sans.to_vec())?;
    p.distinguished_name = rcgen::DistinguishedName::new();
    p.distinguished_name.push(DnType::CommonName, name);
    if let Some(group) = group {
        p.distinguished_name.push(DnType::OrganizationName, group);
    }
    p.not_before = OffsetDateTime::now_utc() - Duration::minutes(5);
    p.not_after = OffsetDateTime::now_utc() + lifetime;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    Ok(p)
}
fn issue(
    issuer: &Issuer<impl rcgen::SigningKey>,
    name: &str,
    group: Option<&str>,
    sans: &[String],
    usage: ExtendedKeyUsagePurpose,
) -> Result<Identity> {
    issue_with_lifetime(issuer, name, group, sans, usage, Duration::days(365))
}
fn issue_with_lifetime(
    issuer: &Issuer<impl rcgen::SigningKey>,
    name: &str,
    group: Option<&str>,
    sans: &[String],
    usage: ExtendedKeyUsagePurpose,
    lifetime: Duration,
) -> Result<Identity> {
    let mut params = parameters(name, group, sans, lifetime)?;
    params.extended_key_usages = vec![usage];
    params.use_authority_key_identifier_extension = true;
    let key = KeyPair::generate()?;
    let cert = params.signed_by(&key, issuer)?;
    Ok(Identity {
        certificate_pem: cert.pem(),
        private_key_pem: key.serialize_pem(),
    })
}
/// # Errors
fn sync_and_return(directory: &Path, pki: ClusterPki) -> Result<ClusterPki> {
    fs::File::open(directory)?.sync_all()?;
    Ok(pki)
}

/// # Errors
fn handle_bundle_persist_err(
    error: std::io::Error,
    path: &Path,
    server_names: &[String],
) -> Result<ClusterPki> {
    if error.kind() == std::io::ErrorKind::AlreadyExists {
        return ClusterPki::load(path, server_names);
    }
    Err(Error::Io(error))
}

/// # Errors
fn build_server_verifier(
    roots: &Arc<RootCertStore>,
) -> Result<Arc<rustls::client::WebPkiServerVerifier>> {
    rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::clone(roots), provider())
        .build()
        .map_err(|e| Error::Invalid(e.to_string()))
}

/// # Errors
fn verify_all_server_names(
    verifier: &rustls::client::WebPkiServerVerifier,
    der: &CertificateDer<'_>,
    server_names: &[String],
) -> Result<()> {
    use rustls::client::danger::ServerCertVerifier;
    for name in server_names {
        let name = ServerName::try_from(name.as_str())
            .map_err(|error| Error::Invalid(format!("serving SAN: {error}")))?;
        verifier.verify_server_cert(der, &[], &name, &[], UnixTime::now())?;
    }
    Ok(())
}

/// # Errors
fn check_private_mode(metadata: &fs::Metadata, label: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(Error::Invalid(label.to_owned()));
        }
    }
    #[cfg(not(unix))]
    let _ = (metadata, label);
    Ok(())
}

fn private_directory(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    let m = fs::symlink_metadata(path)?;
    if !m.is_dir() || m.file_type().is_symlink() {
        return Err(Error::Invalid("PKI directory must not be a symlink".into()));
    }
    check_private_mode(&m, "PKI directory requires mode 0700")
}

/// # Errors
fn open_lock_file(path: &Path) -> Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    Ok(options.open(path)?)
}

/// # Errors
fn bundle_lock(directory: &Path) -> Result<fs::File> {
    let file = open_lock_file(&directory.join(".pki.lock"))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(Error::Invalid("PKI lock must be a regular file".into()));
    }
    check_private_mode(&metadata, "PKI lock requires mode 0600")?;
    fs2::FileExt::lock_exclusive(&file)?;
    Ok(file)
}

/// Generate a worker private key and signed CSR. Never log the returned key.
pub fn node_key_and_csr() -> Result<(String, String)> {
    let key = KeyPair::generate()?;
    let params = CertificateParams::new(Vec::<String>::new())?;
    Ok((key.serialize_pem(), params.serialize_request(&key)?.pem()?))
}

/// # Errors
fn needs_renewal(identity: &Identity, window: Duration) -> Result<bool> {
    Ok(identity.not_after()? <= OffsetDateTime::now_utc() + window)
}

/// # Errors
fn open_bundle_file(path: &Path) -> Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    Ok(opts.open(path)?)
}

/// # Errors
fn check_bundle_metadata(file: &fs::File) -> Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > 1024 * 1024 {
        return Err(Error::Invalid(
            "bundle must be a regular file under 1 MiB".into(),
        ));
    }
    check_private_mode(&metadata, "bundle requires mode 0600")
}

fn has_authority_key_id(cert: &X509Certificate<'_>) -> bool {
    use x509_parser::extensions::ParsedExtension;
    cert.extensions().iter().any(|e| {
        matches!(
            e.parsed_extension(),
            ParsedExtension::AuthorityKeyIdentifier(_)
        )
    })
}

/// # Errors
fn verify_legacy_subject(cert: &X509Certificate<'_>) -> Result<()> {
    let names: Vec<_> = cert.subject().iter_common_name().collect();
    if names.len() != 1
        || names.first().and_then(|n| n.as_str().ok()) != Some("h3s-apiserver")
        || cert.subject().iter_organization().next().is_some()
    {
        return Err(Error::Invalid(
            "legacy serving subject cannot be repaired automatically".into(),
        ));
    }
    Ok(())
}

/// # Errors
fn san_from_general_name(name: &x509_parser::extensions::GeneralName<'_>) -> Result<String> {
    use x509_parser::extensions::GeneralName;
    match name {
        GeneralName::DNSName(dns) => Ok((*dns).to_owned()),
        GeneralName::IPAddress(bytes) => ip_from_san_bytes(bytes),
        _ => Err(Error::Invalid(
            "legacy serving SAN cannot be repaired automatically".into(),
        )),
    }
}

/// # Errors
fn ip_from_san_bytes(bytes: &[u8]) -> Result<String> {
    if let Ok(octets) = <[u8; 4]>::try_from(bytes) {
        return Ok(std::net::Ipv4Addr::from(octets).to_string());
    }
    if let Ok(octets) = <[u8; 16]>::try_from(bytes) {
        return Ok(std::net::Ipv6Addr::from(octets).to_string());
    }
    Err(Error::Invalid(
        "legacy serving SAN cannot be repaired automatically".into(),
    ))
}

/// # Errors
fn legacy_serving_params(cert: &X509Certificate<'_>) -> Result<CertificateParams> {
    let sans = extract_legacy_sans(cert)?;
    let mut params = parameters("h3s-apiserver", None, &sans, Duration::days(365))?;
    params.not_before = cert.validity().not_before.to_datetime();
    params.not_after = cert.validity().not_after.to_datetime();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;
    params.serial_number = Some(uuid::Uuid::new_v4().as_bytes().to_vec().into());
    Ok(params)
}

/// # Errors
fn extract_legacy_sans(cert: &X509Certificate<'_>) -> Result<Vec<String>> {
    let san = cert
        .subject_alternative_name()
        .map_err(|error| Error::Invalid(format!("legacy serving SAN: {error}")))?
        .ok_or_else(|| Error::Invalid("legacy serving SAN absent".into()))?;
    san.value
        .general_names
        .iter()
        .map(san_from_general_name)
        .collect()
}

#[derive(Default)]
struct PemState {
    inside: bool,
    blocks: usize,
}

fn is_pem_marker(text: &str) -> bool {
    text.starts_with("-----BEGIN ") || text.starts_with("-----END ")
}

/// # Errors
/// Returns an error when non-certificate content appears outside a block.
fn validate_outside_pem(text: &str, state: &mut PemState) -> Result<()> {
    if text == "-----BEGIN CERTIFICATE-----" {
        state.inside = true;
        state.blocks += 1;
        return Ok(());
    }
    if text.is_empty() {
        return Ok(());
    }
    Err(Error::Invalid(
        "CA PEM bundle contains non-certificate data".into(),
    ))
}

/// # Errors
/// Returns an error when a nested or mismatched marker appears inside a block.
fn validate_inside_pem(text: &str, state: &mut PemState) -> Result<()> {
    if text == "-----END CERTIFICATE-----" {
        state.inside = false;
        return Ok(());
    }
    if is_pem_marker(text) {
        return Err(Error::Invalid(
            "CA PEM bundle has malformed certificate framing".into(),
        ));
    }
    Ok(())
}

/// # Errors
/// Returns an error when a PEM line violates certificate framing.
fn validate_pem_line(line: &str, state: &mut PemState) -> Result<()> {
    let text = line.trim();
    if state.inside {
        validate_inside_pem(text, state)
    } else {
        validate_outside_pem(text, state)
    }
}

/// # Errors
/// Returns an error when the certificate bundle is unterminated or empty.
fn finish_pem_state(state: &PemState) -> Result<()> {
    if state.inside {
        return Err(Error::Invalid(
            "CA PEM bundle has an unterminated certificate".into(),
        ));
    }
    if state.blocks == 0 {
        return Err(Error::Invalid(
            "CA PEM bundle contains no certificates".into(),
        ));
    }
    Ok(())
}

/// # Errors
/// Returns an error when non-certificate content or malformed framing is present.
fn validate_pem_framing(text: &str) -> Result<()> {
    let mut state = PemState::default();
    for line in text.lines() {
        validate_pem_line(line, &mut state)?;
    }
    finish_pem_state(&state)
}

/// # Errors
/// Returns an error when the PEM bytes are empty or not UTF-8.
fn pem_text(pem: &[u8]) -> Result<&str> {
    if pem.is_empty() {
        return Err(Error::Invalid("CA PEM bundle is empty".into()));
    }
    std::str::from_utf8(pem)
        .map_err(|error| Error::Invalid(format!("CA PEM bundle is not UTF-8: {error}")))
}

/// # Errors
/// Returns an error when one PEM certificate item cannot be decoded or parsed.
fn decode_pem_certificate(
    item: std::result::Result<CertificateDer<'static>, rustls::pki_types::pem::Error>,
) -> Result<CertificateDer<'static>> {
    let certificate =
        item.map_err(|error| Error::Invalid(format!("CA PEM certificate: {error}")))?;
    X509Certificate::from_der(certificate.as_ref())
        .map_err(|error| Error::Invalid(format!("CA PEM X.509 certificate: {error}")))?;
    Ok(certificate)
}

/// Parse one or more X.509 certificates from a PEM bundle.
///
/// # Errors
/// Returns an error for empty input, malformed or non-certificate PEM,
/// trailing garbage, or a bundle with no valid certificate.
pub fn parse_ca_bundle_pem(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    let text = pem_text(pem)?;
    validate_pem_framing(text)?;
    let certificates = CertificateDer::pem_slice_iter(pem)
        .map(decode_pem_certificate)
        .collect::<Result<Vec<_>>>()?;
    if certificates.is_empty() {
        return Err(Error::Invalid(
            "CA PEM bundle contains no certificates".into(),
        ));
    }
    Ok(certificates)
}

/// Build a rustls root store from a one- or multi-certificate CA PEM bundle.
///
/// # Errors
/// Returns an error when the bundle is invalid or any certificate is rejected.
pub fn root_store_from_pem(pem: &[u8]) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for certificate in parse_ca_bundle_pem(pem)? {
        roots.add(certificate).map_err(|error| {
            Error::Invalid(format!("CA certificate rejected by trust store: {error}"))
        })?;
    }
    Ok(roots)
}

/// # Errors
fn parse_ca_roots(ca_pem: &str, label: &str) -> Result<RootCertStore> {
    root_store_from_pem(ca_pem.as_bytes())
        .map_err(|error| Error::Invalid(format!("{label}: {error}")))
}

/// # Errors
fn verify_ca_constraints(ca_der: &CertificateDer<'_>) -> Result<()> {
    let (_, ca) = X509Certificate::from_der(ca_der.as_ref())
        .map_err(|error| Error::Invalid(format!("CA DER: {error}")))?;
    if !ca.is_ca() || !ca.validity().is_valid() {
        return Err(Error::Invalid("CA constraint or validity".into()));
    }
    ca.verify_signature(None)
        .map_err(|error| Error::Invalid(format!("CA self-signature: {error}")))
}

/// # Errors
fn verify_node_subject(cert: &X509Certificate<'_>, node: &str) -> Result<()> {
    let expected = format!("system:node:{node}");
    let cn: Vec<_> = cert.subject().iter_common_name().collect();
    let groups: Vec<_> = cert.subject().iter_organization().collect();
    if cn.len() != 1
        || cn.first().and_then(|n| n.as_str().ok()) != Some(expected.as_str())
        || groups.len() != 1
        || groups.first().and_then(|g| g.as_str().ok()) != Some("system:nodes")
    {
        return Err(Error::Invalid("unexpected node certificate subject".into()));
    }
    Ok(())
}

/// # Errors
fn verify_node_client_chain(roots: &RootCertStore, der: &CertificateDer<'_>) -> Result<()> {
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots.clone()), provider())
        .build()
        .map_err(|error| Error::Invalid(format!("node CA: {error}")))?;
    verifier.verify_client_cert(der, &[], UnixTime::now())?;
    Ok(())
}

/// Validate a worker client identity against `ca_pem` and exact `system:node:<node>` subject.
///
/// # Errors
/// Returns an error when the CA, chain, expiry, or node subject is invalid.
pub fn validate_node_client_identity(
    ca_pem: &str,
    identity: &Identity,
    node: &str,
) -> Result<RootCertStore> {
    let roots = parse_ca_roots(ca_pem, "node CA PEM")?;
    let der = identity.certificate_der()?;
    verify_node_client_chain(&roots, &der)?;
    let (_, cert) = X509Certificate::from_der(der.as_ref())
        .map_err(|error| Error::Invalid(format!("node certificate DER: {error}")))?;
    verify_node_subject(&cert, node)?;
    Ok(roots)
}

/// Validate a worker identity against the configured CA and exact node subject.
/// # Errors
pub fn node_client_config(
    ca_pem: &str,
    identity: &Identity,
    node: &str,
) -> Result<rustls::ClientConfig> {
    Ok(node_client_config_with_resolver(ca_pem, identity, node)?.0)
}

/// Build a node client TLS config backed by a live-swappable client certificate resolver.
///
/// # Errors
/// Returns an error when the CA, chain, expiry, subject, or key pair is invalid.
pub fn node_client_config_with_resolver(
    ca_pem: &str,
    identity: &Identity,
    expected_node: &str,
) -> Result<(rustls::ClientConfig, ReloadableClientCert)> {
    let roots = validate_node_client_identity(ca_pem, identity, expected_node)?;
    let resolver = ReloadableClientCert::from_identity(identity)?;
    let config = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_client_cert_resolver(Arc::new(resolver.clone()));
    Ok((config, resolver))
}

/// Stable, non-resolving private TLS name. Hash labels fit DNS limits even for a
/// maximum-length Node name and cannot collide with ordinary control-plane SANs.
pub fn kubelet_dns_name(node: &str) -> String {
    use sha2::{Digest, Sha256};
    let hex: String = Sha256::digest(node.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("node-{}.{}.h3s.invalid", &hex[..32], &hex[32..])
}
pub fn kubelet_server_name(node: &str) -> ServerName<'static> {
    ServerName::try_from(kubelet_dns_name(node)).expect("fixed hashed DNS name")
}

/// Validate a worker serving identity against `ca_pem` and the hashed node TLS name.
///
/// # Errors
/// Returns an error when the CA, chain, expiry, or expected node DNS SAN is invalid.
pub fn validate_kubelet_server_identity(
    ca_pem: &str,
    identity: &Identity,
    node: &str,
) -> Result<RootCertStore> {
    use rustls::client::danger::ServerCertVerifier;
    let roots = parse_ca_roots(ca_pem, "kubelet CA PEM")?;
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots.clone()),
        provider(),
    )
    .build()
    .map_err(|_| Error::Invalid("kubelet CA".into()))?;
    let der = identity.certificate_der()?;
    verifier.verify_server_cert(&der, &[], &kubelet_server_name(node), &[], UnixTime::now())?;
    Ok(roots)
}

/// Validate the worker-held serving key/leaf against cluster trust and the
/// expected node-specific TLS name before starting its localhost listener.
/// # Errors
pub fn kubelet_server_config(
    ca_pem: &str,
    identity: &Identity,
    node: &str,
) -> Result<rustls::ServerConfig> {
    Ok(kubelet_server_config_with_resolver(ca_pem, identity, node)?.0)
}

/// Build a kubelet server TLS config backed by a live-swappable serving certificate resolver.
///
/// # Errors
/// Returns an error when the CA, chain, expiry, expected node SAN, or key pair is invalid.
pub fn kubelet_server_config_with_resolver(
    ca_pem: &str,
    identity: &Identity,
    node: &str,
) -> Result<(rustls::ServerConfig, ReloadableServerCert)> {
    let roots = validate_kubelet_server_identity(ca_pem, identity, node)?;
    let client_verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
        .build()
        .map_err(|_| Error::Invalid("kubelet client trust".into()))?;
    let resolver = ReloadableServerCert::from_identity(identity)?;
    let config = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(client_verifier)
        .with_cert_resolver(Arc::new(resolver.clone()));
    Ok((config, resolver))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    /// # Panics
    /// Panics when admin renewal or serial inspection fails.
    #[test]
    fn admin_renewal_rotates_only_admin_leaf() {
        let dir = tempfile::tempdir().expect("tempdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
        }
        let sans = vec!["localhost".to_owned()];
        assert!(
            !ClusterPki::renew_admin_certificate_if_expiring(dir.path()).expect("absent admin"),
            "missing bundle is a no-op"
        );
        let original = ClusterPki::open_or_create(dir.path(), &sans).expect("create");
        let ca_before = fingerprint(&original);
        let admin_serial = original.admin().serial_number().expect("admin serial");
        let server_serial = original.server().serial_number().expect("server serial");
        assert!(
            !ClusterPki::renew_admin_certificate_if_expiring(dir.path()).expect("fresh admin"),
            "fresh admin not rotated"
        );
        assert!(
            ClusterPki::renew_admin_certificate_within(dir.path(), Duration::days(400))
                .expect("rotate admin"),
            "admin rotated inside wide window"
        );
        let after = ClusterPki::open_or_create(dir.path(), &sans).expect("reload");
        assert_eq!(fingerprint(&after), ca_before, "CA preserved");
        assert_ne!(
            after.admin().serial_number().expect("new admin serial"),
            admin_serial,
            "admin serial changed"
        );
        assert_eq!(
            after.server().serial_number().expect("server serial"),
            server_serial,
            "server serial preserved"
        );
    }

    /// # Panics
    /// Panics when serving renewal inside window fails to rotate the serving leaf.
    #[test]
    fn serving_renewal_within_window_rotates_server_leaf() {
        let dir = tempfile::tempdir().expect("tempdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
        }
        let sans = vec!["localhost".to_owned()];
        let original = ClusterPki::open_or_create(dir.path(), &sans).expect("create");
        let server_serial = original.server().serial_number().expect("server serial");
        assert!(
            ClusterPki::renew_serving_certificate_within(dir.path(), &sans, Duration::days(400))
                .expect("rotate server"),
            "server rotated inside wide window"
        );
        let after = ClusterPki::open_or_create(dir.path(), &sans).expect("reload");
        assert_ne!(
            after.server().serial_number().expect("new server serial"),
            server_serial,
            "server serial changed"
        );
    }

    /// # Panics
    /// Panics when legacy SAN IP parsing accepts malformed byte lengths.
    #[test]
    fn san_ip_bytes_handle_v4_v6_and_reject_invalid_length() {
        assert_eq!(
            ip_from_san_bytes(&[127, 0, 0, 1]).expect("ipv4"),
            "127.0.0.1"
        );
        assert_eq!(
            ip_from_san_bytes(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]).expect("ipv6"),
            "::1"
        );
        assert!(
            ip_from_san_bytes(&[1, 2, 3]).is_err(),
            "bad IP length rejected"
        );
        assert!(
            san_from_general_name(&x509_parser::extensions::GeneralName::URI("https://x")).is_err(),
            "URI SAN rejected"
        );
    }

    /// # Panics
    /// Panics when node/kubelet CSR signing or resolver config helpers fail.
    #[test]
    fn csr_signing_and_resolver_configs_validate_subjects() {
        let sans = vec!["localhost".to_owned()];
        let pki = ClusterPki::generate(&sans).expect("pki");
        let (node_key, node_csr) = node_key_and_csr().expect("node csr");
        let node_cert = pki.sign_node_csr("w1", &node_csr).expect("sign node");
        let node_id = Identity::from_pem(node_cert, node_key).expect("node id");
        assert!(
            node_client_config_with_resolver(pki.ca_pem(), &node_id, "w1").is_ok(),
            "node ok"
        );
        assert!(
            node_client_config_with_resolver(pki.ca_pem(), &node_id, "w2").is_err(),
            "mismatch"
        );
        let (kub_key, kub_csr) = node_key_and_csr().expect("kubelet csr");
        let kub_cert = pki.sign_kubelet_csr("w1", &kub_csr).expect("sign kubelet");
        let kub_id = Identity::from_pem(kub_cert, kub_key).expect("kub id");
        assert!(
            kubelet_server_config_with_resolver(pki.ca_pem(), &kub_id, "w1").is_ok(),
            "kubelet server ok"
        );
        assert!(
            kubelet_server_config(pki.ca_pem(), &kub_id, "w1").is_ok(),
            "kubelet server delegate ok"
        );
        assert!(
            pki.sign_node_csr("BAD", &node_csr).is_err(),
            "bad node name"
        );
        assert!(
            pki.sign_kubelet_csr("BAD", &kub_csr).is_err(),
            "bad kubelet name"
        );
    }

    /// # Panics
    /// Panics when bundle persist error handling ignores non-AlreadyExists errors.
    #[test]
    fn handle_bundle_persist_err_reloads_on_race_and_propagates_other() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pki_dir = dir.path().join("pki");
        let sans = vec!["localhost".to_owned()];
        let _ = ClusterPki::open_or_create(&pki_dir, &sans).expect("create");
        let path = pki_dir.join(BUNDLE);
        let race = std::io::Error::new(std::io::ErrorKind::AlreadyExists, "exists");
        assert!(
            handle_bundle_persist_err(race, &path, &sans).is_ok(),
            "AlreadyExists reloads existing bundle"
        );
        let other = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
        assert!(
            handle_bundle_persist_err(other, &path, &sans).is_err(),
            "other errors propagate"
        );
    }

    /// # Panics
    /// Panics when admin renewal ignores a corrupt bundle.
    #[test]
    fn renew_admin_if_expiring_fails_on_corrupt_bundle() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pki_dir = dir.path().join("pki");
        private_directory(&pki_dir).expect("dir");
        let bundle = pki_dir.join(BUNDLE);
        private::write(&bundle, b"not-json", false).expect("write corrupt");
        assert!(
            ClusterPki::renew_admin_certificate_if_expiring(&pki_dir).is_err(),
            "corrupt bundle fails renewal"
        );
    }

    /// # Panics
    /// Panics when CA, legacy subject, node subject, or client chain checks pass invalid certs.
    #[test]
    fn certificate_validators_reject_invalid_ca_subjects_and_chains() {
        let sans = vec!["localhost".to_owned()];
        let pki = ClusterPki::generate(&sans).expect("pki");
        let other = ClusterPki::generate(&sans).expect("other pki");
        let bad_ca = ClusterPki {
            version: 1,
            ca: Identity {
                certificate_pem: pki.server.certificate_pem.clone(),
                private_key_pem: pki.server.private_key_pem.clone(),
            },
            server: Identity {
                certificate_pem: pki.server.certificate_pem.clone(),
                private_key_pem: pki.server.private_key_pem.clone(),
            },
            admin: Identity {
                certificate_pem: pki.admin.certificate_pem.clone(),
                private_key_pem: pki.admin.private_key_pem.clone(),
            },
        };
        assert!(bad_ca.validate_ca().is_err(), "non-CA leaf rejected");
        let mut exp_params = CertificateParams::new(vec![]).expect("exp params");
        exp_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        exp_params.not_before = OffsetDateTime::now_utc() - Duration::days(10);
        exp_params.not_after = OffsetDateTime::now_utc() - Duration::days(1);
        let exp_key = KeyPair::generate().expect("exp key");
        let exp_pem = exp_params.self_signed(&exp_key).expect("exp ca").pem();
        let exp_der = CertificateDer::from_pem_slice(exp_pem.as_bytes()).expect("exp der");
        assert!(
            verify_ca_constraints(&exp_der).is_err(),
            "expired CA rejected"
        );
        let admin_der = pki.admin.certificate_der().expect("admin der");
        let (_, admin_cert) = X509Certificate::from_der(admin_der.as_ref()).expect("parse");
        assert!(
            verify_legacy_subject(&admin_cert).is_err(),
            "wrong CN rejected"
        );
        let org_leaf = pki
            .issue_client("h3s-apiserver", Some("system:masters"))
            .expect("org leaf");
        let org_der = org_leaf.certificate_der().expect("org der");
        let (_, org_cert) = X509Certificate::from_der(org_der.as_ref()).expect("parse");
        assert!(verify_legacy_subject(&org_cert).is_err(), "org rejected");
        let mut two_cn = CertificateParams::new(vec!["localhost".to_owned()]).expect("params");
        two_cn.distinguished_name = rcgen::DistinguishedName::new();
        two_cn
            .distinguished_name
            .push(DnType::CommonName, "h3s-apiserver");
        two_cn.distinguished_name.push(DnType::CommonName, "extra");
        let two_key = KeyPair::generate().expect("two key");
        let two_pem = two_cn.self_signed(&two_key).expect("two cert").pem();
        let two_der = CertificateDer::from_pem_slice(two_pem.as_bytes()).expect("two der");
        let (_, two_cert) = X509Certificate::from_der(two_der.as_ref()).expect("parse two");
        assert!(
            verify_legacy_subject(&two_cert).is_err(),
            "two CNs rejected"
        );
        let bad_node = pki
            .issue_client("system:node:w1", Some("system:masters"))
            .expect("bad node");
        let bn_der = bad_node.certificate_der().expect("bn der");
        let (_, bn_cert) = X509Certificate::from_der(bn_der.as_ref()).expect("parse");
        assert!(
            verify_node_subject(&bn_cert, "w1").is_err(),
            "wrong org rejected"
        );
        let foreign_node = other
            .issue_client("system:node:w1", Some("system:nodes"))
            .expect("foreign node");
        assert!(
            validate_node_client_identity(pki.ca_pem(), &foreign_node, "w1").is_err(),
            "foreign CA chain rejected"
        );
    }

    /// # Panics
    /// Panics when bundle metadata rejects exact 1 MiB or accepts oversized/directory inputs.
    #[test]
    fn check_bundle_metadata_enforces_regular_file_and_1mib_limit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pki_dir = dir.path().join("pki");
        private_directory(&pki_dir).expect("dir");
        let dir_file = fs::File::open(&pki_dir).expect("open dir");
        assert!(check_bundle_metadata(&dir_file).is_err(), "dir rejected");
        let exact_path = pki_dir.join("exact.json");
        private::write(&exact_path, &vec![b'a'; 1024 * 1024], false).expect("exact");
        let exact_file = fs::File::open(&exact_path).expect("open exact");
        assert!(check_bundle_metadata(&exact_file).is_ok(), "exact 1 MiB ok");
        let over_path = pki_dir.join("over.json");
        private::write(&over_path, &vec![b'a'; 1024 * 1024 + 1], false).expect("over");
        let over_file = fs::File::open(&over_path).expect("open over");
        assert!(
            check_bundle_metadata(&over_file).is_err(),
            "1 MiB + 1 rejected"
        );
    }

    /// # Panics
    /// Panics when single-CA backward compatibility or malformed bundle rejection differs.
    #[test]
    fn ca_bundle_parser_accepts_single_and_dual_and_rejects_invalid() {
        let sans = vec!["localhost".to_owned()];
        let first = ClusterPki::generate(&sans).expect("first");
        let second = ClusterPki::generate(&sans).expect("second");
        assert_eq!(
            parse_ca_bundle_pem(first.ca_pem().as_bytes())
                .expect("single parses")
                .len(),
            1
        );
        let dual = format!("{}{}", first.ca_pem(), second.ca_pem());
        assert_eq!(
            parse_ca_bundle_pem(dual.as_bytes())
                .expect("dual parses")
                .len(),
            2
        );
        assert!(root_store_from_pem(dual.as_bytes()).is_ok());
        let padded = format!("\n{}\n\n", first.ca_pem());
        assert_eq!(
            parse_ca_bundle_pem(padded.as_bytes())
                .expect("blank lines parse")
                .len(),
            1
        );
    }

    /// # Panics
    /// Panics when malformed or non-certificate bundles are accepted.
    #[test]
    fn ca_bundle_parser_rejects_invalid_bundles() {
        let sans = vec!["localhost".to_owned()];
        let first = ClusterPki::generate(&sans).expect("first");
        for invalid in [
            String::new(),
            "not pem".into(),
            format!("{}\ntrailing\n", first.ca_pem()),
            "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----".into(),
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----".into(),
            "-----BEGIN CERTIFICATE-----\nAAAA".into(),
            "-----END CERTIFICATE-----".into(),
            "-----BEGIN CERTIFICATE-----\n-----BEGIN CERTIFICATE-----".into(),
        ] {
            assert!(
                parse_ca_bundle_pem(invalid.as_bytes()).is_err(),
                "{invalid:?}"
            );
        }
    }

    /// # Panics
    /// Panics when dual CA fixture generation or validation fails.
    fn dual_ca_pki(server_names: &[String]) -> (ClusterPki, ClusterPki) {
        let primary = ClusterPki::generate(server_names).expect("primary");
        let staged = ClusterPki::generate(server_names).expect("staged");
        let bundle = format!("{}{}", primary.ca_pem(), staged.ca_pem());
        let ClusterPki {
            mut ca,
            server,
            admin,
            ..
        } = primary;
        ca.certificate_pem = bundle;
        let dual = ClusterPki {
            version: 1,
            ca,
            server,
            admin,
        };
        dual.validate(server_names).expect("dual validates");
        assert!(
            dual.issue_client("system:coredns", None).is_ok(),
            "primary issuer signs"
        );
        (dual, staged)
    }

    /// # Panics
    /// Panics when the loopback listener or client connection cannot be created.
    async fn tls_handshake(server: rustls::ServerConfig, client: rustls::ClientConfig) -> bool {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let address = listener.local_addr().expect("address");
        let task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            tokio_rustls::TlsAcceptor::from(Arc::new(server))
                .accept(tcp)
                .await
                .is_ok()
        });
        let tcp = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect");
        let name = ServerName::try_from("localhost").expect("name");
        let client_ok = tokio_rustls::TlsConnector::from(Arc::new(client))
            .connect(name, tcp)
            .await
            .is_ok();
        client_ok && task.await.unwrap_or(false)
    }

    /// # Panics
    /// Panics when single or dual CA TLS handshakes reject a trusted signer.
    #[tokio::test]
    async fn multi_pem_ca_bundle_trusts_leaves_from_either_ca_in_handshakes() {
        let sans = vec!["localhost".to_owned()];
        let single = ClusterPki::generate(&sans).expect("single");
        assert!(
            tls_handshake(
                single.server_config().expect("single server"),
                single
                    .client_config(Some(single.admin()))
                    .expect("single client"),
            )
            .await,
            "single CA handshake"
        );
        let (dual, staged) = dual_ca_pki(&sans);
        assert!(
            tls_handshake(
                staged.server_config().expect("ca2 server"),
                dual.client_config(None).expect("dual client"),
            )
            .await,
            "dual client trusts CA2 server"
        );
        assert!(
            tls_handshake(
                dual.server_config().expect("dual server"),
                dual.client_config(Some(staged.admin()))
                    .expect("ca2 client"),
            )
            .await,
            "dual server trusts CA2 client"
        );
    }

    fn fingerprint(pki: &ClusterPki) -> String {
        format!("{:x}", Sha256::digest(pki.ca.certificate_pem.as_bytes()))
    }

    /// KP-34: a serving leaf inside the renewal window is replaced with a fresh
    /// one, and the CA certificate and its key stay byte for byte the same.
    #[test]
    fn serving_certificate_is_renewed_inside_the_window_and_only_then() {
        let directory = tempfile::tempdir().unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let names = vec!["localhost".to_string(), "192.168.104.4".to_string()];
        let mut pki = ClusterPki::open_or_create(directory.path(), &names).unwrap();
        let ca = fingerprint(&pki);
        let ca_key = pki.ca.private_key_pem.clone();
        // Age the serving certificate: the same CA, a leaf that lapses in ten
        // days. Nothing else about the bundle changes.
        let issuer = pki.issuer().unwrap();
        pki.server = issue_with_lifetime(
            &issuer,
            "h3s-apiserver",
            None,
            &names,
            ExtendedKeyUsagePurpose::ServerAuth,
            Duration::days(10),
        )
        .unwrap();
        pki.persist(directory.path()).unwrap();
        let aged_pem = pki.server.certificate_pem().to_owned();
        let aged_not_after = pki.server.not_after().unwrap();

        assert!(
            ClusterPki::renew_serving_certificate_if_expiring(directory.path(), &names).unwrap()
        );
        let renewed = ClusterPki::open_or_create(directory.path(), &names).unwrap();
        assert_ne!(renewed.server.certificate_pem(), aged_pem, "leaf replaced");
        let moved = renewed.server.not_after().unwrap();
        assert!(
            moved > aged_not_after + Duration::days(300),
            "leaf must gain a full lifetime: {moved} after {aged_not_after}"
        );
        assert_eq!(fingerprint(&renewed), ca, "CA certificate unchanged");
        assert_eq!(renewed.ca.private_key_pem, ca_key, "CA key unchanged");
        renewed.validate(&names).unwrap();

        // A certificate outside the window is left exactly as it is.
        assert!(
            !ClusterPki::renew_serving_certificate_if_expiring(directory.path(), &names).unwrap()
        );
        let again = ClusterPki::open_or_create(directory.path(), &names).unwrap();
        assert_eq!(
            again.server.certificate_pem(),
            renewed.server.certificate_pem()
        );
        assert_eq!(fingerprint(&again), ca);
    }
}
