//! Durable Kubernetes registry storage. Object payloads are opaque to the store.
//!
//! SQLite keeps an MVCC version log: a LIST page reads a fixed revision and WATCH
//! resumes after that revision. Slow watchers read bounded batches from disk; they
//! fail explicitly after compaction rather than silently losing events.

use std::{pin::Pin, time::Duration};

use async_trait::async_trait;
use futures_core::Stream;

pub mod backup;
pub mod watch_hub;

mod geode;

mod postgres;
mod postgres_tls;
mod rows;
mod sqlite;
pub use geode::GeodeSealer;
pub use postgres::PostgresStore;
pub use sqlite::SqliteStore;
pub use watch_hub::{RingRead, WatchHub};

pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");
pub type ResourceVersion = u64;
pub type LeaseId = u64;
pub type Result<T> = std::result::Result<T, Error>;
pub type WatchStream = Pin<Box<dyn Stream<Item = Result<WatchEvent>> + Send>>;

/// Payload custody hook for Secrets at rest. h3s does not carry a cipher:
/// implementations delegate to Geode (`geode seal` / `geode open`).
pub trait SecretsSealer: Send + Sync + 'static {
    /// # Errors
    /// Returns an error when the storage operation or validation fails.
    /// Wrap the plaintext payload; the result never contains it.
    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>>;
    /// # Errors
    /// Returns an error when the storage operation or validation fails.
    /// Undo [`SecretsSealer::seal`]; errors on foreign envelopes.
    fn open(&self, sealed: &[u8]) -> Result<Vec<u8>>;
}

/// No custody: Secret payloads stay as written.
#[derive(Clone, Copy, Debug, Default)]
pub struct Unsealed;

impl SecretsSealer for Unsealed {
    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        Ok(plaintext.to_vec())
    }
    fn open(&self, sealed: &[u8]) -> Result<Vec<u8>> {
        Ok(sealed.to_vec())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid registry key or selection: {0}")]
    Invalid(String),
    #[error("object already exists: {0}")]
    AlreadyExists(StoreKey),
    #[error("object not found: {0}")]
    NotFound(StoreKey),
    #[error("resource version conflict: expected {expected}, current {actual}")]
    Conflict {
        expected: ResourceVersion,
        actual: ResourceVersion,
    },
    #[error("revision {requested} is older than compaction floor {floor}")]
    Compacted {
        requested: ResourceVersion,
        floor: ResourceVersion,
    },
    #[error("revision {requested} is newer than current revision {current}")]
    FutureRevision {
        requested: ResourceVersion,
        current: ResourceVersion,
    },
    #[error("lease {0} is missing or expired")]
    LeaseExpired(LeaseId),
    #[error("database is not an h3s registry; refusing to initialize or modify it")]
    ForeignDatabase,
    #[error("unsupported registry schema version {0}")]
    SchemaVersion(i64),
    #[error("registry database: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("registry worker: {0}")]
    Worker(String),
    #[error("secrets custody: {0}")]
    Custody(String),
}

/// `/registry/{resource}/{name}` or `/registry/{resource}/{namespace}/{name}`.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct StoreKey(String);

impl StoreKey {
    /// # Errors
    /// Returns an error when the storage operation or validation fails.
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        let parts: Vec<_> = value.split('/').collect();
        let grouped = parts
            .get(2)
            .filter(|_| parts.len() == 6)
            .is_some_and(|group| group.contains('.'));
        let valid_len = grouped || parts.len() == 4 || parts.len() == 5;
        let valid_prefix = parts.starts_with(&["", "registry"]);
        let valid_segments = parts
            .get(2..)
            .is_some_and(|tail| tail.iter().all(|part| valid_segment(part)));
        if valid_len && valid_prefix && valid_segments {
            Ok(Self(value))
        } else {
            Err(Error::Invalid(value))
        }
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for StoreKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

fn valid_segment(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._:".contains(&b))
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn validate_prefix(prefix: &str) -> Result<()> {
    let Some(tail) = prefix.strip_prefix("/registry/") else {
        return Err(Error::Invalid(prefix.into()));
    };
    if tail.is_empty() {
        return Ok(());
    }
    let Some(tail) = tail.strip_suffix('/') else {
        return Err(Error::Invalid(prefix.into()));
    };
    let segments: Vec<_> = tail.split('/').collect();
    let grouped = segments.len() == 3 && segments.first().is_some_and(|group| group.contains('.'));
    if !(grouped || segments.len() <= 2) || segments.iter().any(|s| !valid_segment(s)) {
        return Err(Error::Invalid(prefix.into()));
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredObject {
    pub key: StoreKey,
    pub value: Vec<u8>,
    /// Assigned by storage on mutation; an input object's revision is not trusted.
    pub revision: ResourceVersion,
}

#[derive(Clone, Debug)]
pub struct ListSelect {
    /// A whole registry/resource/namespace prefix, ending in `/`.
    pub prefix: String,
    /// None or zero selects the current snapshot. Subsequent pages reuse the RV.
    pub at_revision: Option<ResourceVersion>,
    pub start_after: Option<StoreKey>,
    pub limit: usize,
}

impl ListSelect {
    pub fn new(prefix: impl Into<String>) -> Self {
        Self {
            prefix: prefix.into(),
            at_revision: None,
            start_after: None,
            limit: 256,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ObjectList {
    pub items: Vec<StoredObject>,
    pub revision: ResourceVersion,
    /// Opaque API continuation tokens can carry this key and the snapshot RV.
    pub next_after: Option<StoreKey>,
}

#[derive(Clone, Debug)]
pub struct WatchSelect {
    pub prefix: String,
    /// Resume strictly after this revision. None/zero emits a consistent initial
    /// snapshot followed by changes. API adapters choose their wire semantics.
    pub after_revision: Option<ResourceVersion>,
    pub bookmark_interval: Duration,
}

impl WatchSelect {
    pub fn new(prefix: impl Into<String>, after_revision: Option<ResourceVersion>) -> Self {
        Self {
            prefix: prefix.into(),
            after_revision,
            bookmark_interval: Duration::from_secs(10),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventKind {
    Added,
    Modified,
    Deleted,
    Bookmark,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WatchEvent {
    /// Previous live version, read in the same MVCC snapshot as this event.
    /// Selector watches use it to report objects leaving the watched view.
    pub previous: Option<StoredObject>,
    pub kind: EventKind,
    pub revision: ResourceVersion,
    pub object: Option<StoredObject>,
}

#[derive(Clone, Debug)]
pub struct Lease {
    pub id: LeaseId,
    pub ttl: Duration,
}

/// Revision `compact` should apply during maintenance.
///
/// `current - window` has to sit strictly above the compacted floor and
/// strictly behind the head. A window that does not clear the floor leaves
/// the floor where it is. Compacting to the head is forbidden.
pub(crate) fn maintenance_revision(
    current: ResourceVersion,
    floor: ResourceVersion,
    window: ResourceVersion,
) -> Option<ResourceVersion> {
    let target = current.checked_sub(window)?;
    (target > floor && target < current).then_some(target)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
/// Reject a revision below the compaction floor or above the current head.
pub(crate) fn validate_revision(
    rev: ResourceVersion,
    current: ResourceVersion,
    floor: ResourceVersion,
) -> Result<()> {
    if rev < floor {
        return Err(Error::Compacted {
            requested: rev,
            floor,
        });
    }
    if rev > current {
        return Err(Error::FutureRevision {
            requested: rev,
            current,
        });
    }
    Ok(())
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
/// Compare an expected CAS revision with the stored object.
pub(crate) fn validate_expected(
    expected: Option<ResourceVersion>,
    previous: Option<&StoredObject>,
    key: &StoreKey,
) -> Result<()> {
    match (expected, previous) {
        (None, Some(_)) => Err(Error::AlreadyExists(key.clone())),
        (Some(_), None) => Err(Error::NotFound(key.clone())),
        (Some(expected), Some(previous)) if previous.revision != expected => Err(Error::Conflict {
            expected,
            actual: previous.revision,
        }),
        _ => Ok(()),
    }
}

#[async_trait]
pub trait Storage: Send + Sync + 'static {
    async fn get(&self, key: &StoreKey) -> Result<Option<StoredObject>>;
    async fn list(&self, sel: ListSelect) -> Result<ObjectList>;
    async fn create(&self, obj: StoredObject) -> Result<StoredObject>;
    async fn update(&self, obj: StoredObject, rv: ResourceVersion) -> Result<StoredObject>;
    async fn delete(&self, key: &StoreKey, rv: ResourceVersion) -> Result<()>;
    async fn watch(&self, sel: WatchSelect) -> Result<WatchStream>;
    async fn compact(&self, rev: ResourceVersion) -> Result<()>;
    /// Compact to `current - window` when that revision is above the floor,
    /// then delete expired `registry_leases` rows. Returns how many lease rows
    /// were deleted. Registry objects stay.
    async fn maintain(&self, window: ResourceVersion) -> Result<u64>;
    async fn lease_grant(&self, ttl: Duration) -> Result<Lease>;
    async fn lease_keepalive(&self, id: LeaseId) -> Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics when group-scoped registry keys are rejected or invalid paths accepted.
    #[test]
    fn store_key_supports_group_prefixed_namespaced_resources() {
        assert!(
            StoreKey::new("/registry/events.k8s.io/events/team-a/name").is_ok(),
            "group-prefixed namespaced key accepted"
        );
        assert!(
            StoreKey::new("/registry/events.k8s.io/events/name").is_ok(),
            "group-prefixed cluster key accepted"
        );
        assert!(
            StoreKey::new("/registry/pods/test/bad/name").is_err(),
            "ungrouped deep key rejected"
        );
        assert!(
            validate_prefix("/registry/events.k8s.io/events/team-a/").is_ok(),
            "group-prefixed namespaced prefix accepted"
        );
        assert!(
            validate_prefix("/registry/events.k8s.io/events/").is_ok(),
            "group-prefixed cluster prefix accepted"
        );
        assert!(
            validate_prefix("/registry/pods/test/bad/").is_err(),
            "ungrouped deep prefix rejected"
        );
    }
}
