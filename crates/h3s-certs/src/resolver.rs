//! Live-swappable rustls certificate resolvers for server and client identities.
use crate::{provider, Identity, Result};
use rustls::{
    client::ResolvesClientCert,
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
    SignatureScheme,
};
use std::{
    fmt,
    sync::{Arc, PoisonError, RwLock},
};

/// # Errors
fn certified_key(identity: &Identity) -> Result<Arc<CertifiedKey>> {
    let key = CertifiedKey::from_der(
        vec![identity.certificate_der()?],
        identity.private_key_der()?,
        &provider(),
    )?;
    Ok(Arc::new(key))
}

fn read_key(slot: &RwLock<Arc<CertifiedKey>>) -> Arc<CertifiedKey> {
    let guard = slot.read().unwrap_or_else(PoisonError::into_inner);
    Arc::clone(&guard)
}

fn write_key(slot: &RwLock<Arc<CertifiedKey>>, key: Arc<CertifiedKey>) {
    let mut guard = slot.write().unwrap_or_else(PoisonError::into_inner);
    *guard = key;
}

/// Server certificate resolver whose active leaf and key swap atomically.
#[derive(Clone)]
pub struct ReloadableServerCert {
    inner: Arc<RwLock<Arc<CertifiedKey>>>,
}

impl fmt::Debug for ReloadableServerCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReloadableServerCert")
            .finish_non_exhaustive()
    }
}

impl ReloadableServerCert {
    /// Build a resolver seeded with the validated identity certificate and key.
    ///
    /// # Errors
    /// Returns an error when the certificate or private key cannot be parsed or matched.
    pub fn from_identity(identity: &Identity) -> Result<Self> {
        Ok(Self {
            inner: Arc::new(RwLock::new(certified_key(identity)?)),
        })
    }

    /// Atomically replace the active leaf and key for subsequent TLS handshakes.
    ///
    /// # Errors
    /// Returns an error when the replacement certificate or key is invalid; the
    /// previously active key remains installed.
    pub fn update(&self, identity: &Identity) -> Result<()> {
        let key = certified_key(identity)?;
        write_key(&self.inner, key);
        Ok(())
    }

    /// Return the currently installed certified key.
    pub fn current(&self) -> Arc<CertifiedKey> {
        read_key(&self.inner)
    }
}

impl ResolvesServerCert for ReloadableServerCert {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current())
    }
}

/// Client certificate resolver whose active leaf and key swap atomically.
#[derive(Clone)]
pub struct ReloadableClientCert {
    inner: Arc<RwLock<Arc<CertifiedKey>>>,
}

impl fmt::Debug for ReloadableClientCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReloadableClientCert")
            .finish_non_exhaustive()
    }
}

impl ReloadableClientCert {
    /// Build a resolver seeded with the validated identity certificate and key.
    ///
    /// # Errors
    /// Returns an error when the certificate or private key cannot be parsed or matched.
    pub fn from_identity(identity: &Identity) -> Result<Self> {
        Ok(Self {
            inner: Arc::new(RwLock::new(certified_key(identity)?)),
        })
    }

    /// Atomically replace the active client leaf and key for subsequent handshakes.
    ///
    /// # Errors
    /// Returns an error when the replacement certificate or key is invalid; the
    /// previously active key remains installed.
    pub fn update(&self, identity: &Identity) -> Result<()> {
        let key = certified_key(identity)?;
        write_key(&self.inner, key);
        Ok(())
    }

    /// Return the currently installed certified key.
    pub fn current(&self) -> Arc<CertifiedKey> {
        read_key(&self.inner)
    }
}

impl ResolvesClientCert for ReloadableClientCert {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(self.current())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ClusterPki;

    /// # Panics
    /// Panics when server resolver construction, update, or rejection fails.
    #[test]
    fn server_resolver_swaps_and_preserves_on_error() {
        let sans = vec!["localhost".to_owned()];
        let pki = ClusterPki::generate(&sans).expect("generate pki");
        let second = pki
            .issue_serving("h3s-apiserver", &sans)
            .expect("second server");
        let server = ReloadableServerCert::from_identity(&pki.server).expect("server resolver");
        let first_der = server
            .current()
            .cert
            .first()
            .expect("leaf")
            .as_ref()
            .to_vec();
        let dbg = format!("{server:?}");
        assert!(dbg.contains("ReloadableServerCert"), "debug names type");
        assert!(!dbg.contains("BEGIN"), "debug omits key");
        server.update(&second).expect("update server");
        let second_der = server
            .current()
            .cert
            .first()
            .expect("leaf")
            .as_ref()
            .to_vec();
        assert_ne!(first_der, second_der, "server leaf swapped");
        let bad = Identity {
            certificate_pem: "not-pem".to_owned(),
            private_key_pem: "not-key".to_owned(),
        };
        assert!(server.update(&bad).is_err(), "invalid update rejected");
        assert_eq!(
            server.current().cert.first().expect("leaf").as_ref(),
            second_der.as_slice(),
            "previous key preserved"
        );
    }

    /// # Panics
    /// Panics when client resolver construction, update, or resolve fails.
    #[test]
    fn client_resolver_swaps_and_advertises_certs() {
        let sans = vec!["localhost".to_owned()];
        let pki = ClusterPki::generate(&sans).expect("generate pki");
        let client = ReloadableClientCert::from_identity(pki.admin()).expect("client resolver");
        assert!(client.has_certs(), "client advertises certs");
        let dbg = format!("{client:?}");
        assert!(dbg.contains("ReloadableClientCert"), "debug names type");
        assert!(!dbg.contains("BEGIN"), "debug omits key");
        let rotated = pki
            .issue_client("system:node:w1", Some("system:nodes"))
            .expect("node client");
        let client_before = client
            .current()
            .cert
            .first()
            .expect("leaf")
            .as_ref()
            .to_vec();
        assert!(client.resolve(&[], &[]).is_some(), "resolve returns key");
        client.update(&rotated).expect("update client");
        let client_after = client
            .current()
            .cert
            .first()
            .expect("leaf")
            .as_ref()
            .to_vec();
        assert_ne!(client_before, client_after, "client leaf swapped");
    }

    /// # Panics
    /// Panics when a poisoned resolver lock fails to recover cleanly.
    #[test]
    fn resolvers_recover_from_poisoned_locks() {
        let sans = vec!["localhost".to_owned()];
        let pki = ClusterPki::generate(&sans).expect("generate pki");
        let server = ReloadableServerCert::from_identity(&pki.server).expect("server");
        let clone = server.clone();
        // Intentionally poison the RwLock to verify read/write recovery without crashing.
        let result = std::panic::catch_unwind(move || {
            let guard = clone.inner.write().expect("write lock");
            assert_eq!(guard.cert.len(), usize::MAX, "intentional poison");
        });
        assert!(result.is_err(), "poison task panicked");
        assert!(!server.current().cert.is_empty(), "server read recovers");
        server.update(&pki.server).expect("server write recovers");
        let client = ReloadableClientCert::from_identity(pki.admin()).expect("client");
        let clone = client.clone();
        // Intentionally poison the RwLock to verify read/write recovery without crashing.
        let result = std::panic::catch_unwind(move || {
            let guard = clone.inner.write().expect("write lock");
            assert_eq!(guard.cert.len(), usize::MAX, "intentional poison");
        });
        assert!(result.is_err(), "poison task panicked");
        assert!(!client.current().cert.is_empty(), "client read recovers");
        client.update(pki.admin()).expect("client write recovers");
    }
}
