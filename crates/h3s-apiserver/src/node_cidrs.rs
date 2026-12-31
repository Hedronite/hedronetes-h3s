#![expect(
    clippy::expect_used,
    reason = "API object lookups are validated by the request path before this module unwraps them"
)]
//! API-owned durable reservations. Every caller holds admission_writes.
//! Reserve before publishing Node spec; failed writes may leave safe reservations.
use super::{key, object, stored, Failure, Result};
use h3s_api::network::NodeCidrAllocations;
use h3s_storage::{ListSelect, Storage, StoredObject};
use serde_json::Value;
use std::sync::Arc;

const KEY: &str = "/registry/h3s-node-cidrs/allocations";
const ALLOCATION_RETRIES: usize = 32;
fn invalid(message: &str) -> Failure {
    Failure::new(422, "Invalid", message)
}
fn corrupt(message: &str) -> Failure {
    Failure::new(500, "InternalError", message)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn node_cidr(node: &Value) -> Result<Option<&str>> {
    let cidr = node["spec"]["podCIDR"].as_str().filter(|v| !v.is_empty());
    if let Some(list) = node["spec"].get("podCIDRs").filter(|v| !v.is_null()) {
        let list = list
            .as_array()
            .ok_or_else(|| invalid("podCIDRs must be an array"))?;
        if match cidr {
            Some(cidr) => list.len() != 1 || list[0].as_str() != Some(cidr),
            None => !list.is_empty(),
        } {
            return Err(invalid("podCIDRs must contain exactly podCIDR; only IPv4 single-stack allocation is supported"));
        }
    }
    Ok(cidr)
}
/// # Errors
/// Returns an error when the operation or validation fails.
async fn load(
    store: &Arc<dyn Storage>,
    configured: &NodeCidrAllocations,
) -> Result<(StoredObject, NodeCidrAllocations)> {
    let saved = store
        .get(&key(KEY.into())?)
        .await?
        .ok_or_else(|| corrupt("node CIDR ledger is missing"))?;
    let state: NodeCidrAllocations =
        serde_json::from_slice(&saved.value).map_err(|_| corrupt("invalid node CIDR ledger"))?;
    state.validate().map_err(corrupt)?;
    if state.cluster_cidr != configured.cluster_cidr || state.node_prefix != configured.node_prefix
    {
        return Err(corrupt(
            "configured node CIDR pool differs from durable ledger",
        ));
    }
    Ok((saved, state))
}
/// # Errors
/// Returns an error when the operation or validation fails.
pub(crate) async fn snapshot(
    store: &Arc<dyn Storage>,
    configured: &NodeCidrAllocations,
) -> Result<NodeCidrAllocations> {
    Ok(load(store, configured).await?.1)
}
/// # Errors
/// Returns a corrupt error when a stored Node lacks `metadata.name`.
fn stored_node_name(node: &Value) -> Result<&str> {
    node.get("metadata")
        .and_then(|m| m.get("name"))
        .and_then(Value::as_str)
        .ok_or_else(|| corrupt("stored Node name missing"))
}

/// # Errors
/// Returns validation or storage errors when importing one stored Node record.
/// # Errors
/// Returns validation errors if the node CIDR reservation fails.
fn reserve_node_if_allocated(node: &Value, state: &mut NodeCidrAllocations) -> Result<()> {
    if let Some(cidr) = node_cidr(node)? {
        let name = stored_node_name(node)?;
        state.reserve(name, cidr).map_err(invalid)?;
    }
    Ok(())
}

/// # Errors
/// Returns decode or reservation errors for one stored Node.
fn reserve_stored_node(saved: StoredObject, state: &mut NodeCidrAllocations) -> Result<()> {
    let node = object(saved)?;
    reserve_node_if_allocated(&node, state)
}

/// # Errors
/// Returns validation or storage errors while scanning the Node registry snapshot.
async fn import_stored_nodes(
    store: &Arc<dyn Storage>,
    state: &mut NodeCidrAllocations,
) -> Result<()> {
    let mut selection = ListSelect::new("/registry/nodes/");
    loop {
        let page = store.list(selection.clone()).await?;
        selection.at_revision = Some(page.revision);
        for saved in page.items {
            reserve_stored_node(saved, state)?;
        }
        let Some(cursor) = page.next_after else {
            return Ok(());
        };
        selection.start_after = Some(cursor);
    }
}

/// # Errors
/// Returns serialization or key errors when encoding the ledger object.
fn encode_ledger(state: &NodeCidrAllocations) -> Result<StoredObject> {
    let value = serde_json::to_value(state)?;
    stored(key(KEY.into())?, &value)
}

/// # Errors
/// Returns storage errors when creating or updating the initial ledger object.
async fn write_initial_ledger(
    store: &Arc<dyn Storage>,
    existing: Option<StoredObject>,
    obj: StoredObject,
) -> Result<()> {
    let Some(old) = existing else {
        store.create(obj).await?;
        return Ok(());
    };
    if old.value != obj.value {
        store.update(obj, old.revision).await?;
    }
    Ok(())
}

/// # Errors
/// Returns serialization or storage errors when persisting the initial ledger.
async fn persist_initial_ledger(
    store: &Arc<dyn Storage>,
    existing: Option<StoredObject>,
    state: &NodeCidrAllocations,
) -> Result<()> {
    let obj = encode_ledger(state)?;
    write_initial_ledger(store, existing, obj).await
}

/// # Errors
/// Returns storage or validation errors when loading an existing ledger.
async fn load_or_clone_ledger(
    store: &Arc<dyn Storage>,
    existing: &Option<StoredObject>,
    configured: &NodeCidrAllocations,
) -> Result<NodeCidrAllocations> {
    if existing.is_some() {
        return Ok(load(store, configured).await?.1);
    }
    Ok(configured.clone())
}

/// # Errors
/// Returns an error when the operation or validation fails.
pub(crate) async fn initialize(
    store: &Arc<dyn Storage>,
    configured: &NodeCidrAllocations,
) -> Result<()> {
    configured.validate().map_err(invalid)?;
    let existing = store.get(&key(KEY.into())?).await?;
    let mut state = load_or_clone_ledger(store, &existing, configured).await?;
    import_stored_nodes(store, &mut state).await?;
    persist_initial_ledger(store, existing, &state).await
}
/// Return a requested pod CIDR while enforcing immutability against the stored Node.
///
/// # Errors
/// Returns a validation failure for malformed podCIDR fields or an immutable CIDR change.
fn requested_cidr<'a>(value: &'a Value, old: Option<&Value>) -> Result<Option<&'a str>> {
    let cidr = node_cidr(value)?;
    if let Some(old) = old {
        if let Some(previous) = node_cidr(old)? {
            if cidr != Some(previous) {
                return Err(invalid("allocated node CIDR is immutable"));
            }
        }
    }
    Ok(cidr)
}

/// # Errors
/// Returns a validation failure without writing the CIDR ledger.
pub(crate) fn validate_dry_run(value: &Value, old: Option<&Value>) -> Result<()> {
    requested_cidr(value, old).map(drop)
}

/// Commit one ledger update, reporting a CAS conflict as retryable.
///
/// # Errors
/// Returns serialization or non-conflict storage failures from the update.
async fn update_ledger(
    store: &Arc<dyn Storage>,
    saved: &StoredObject,
    state: NodeCidrAllocations,
) -> Result<bool> {
    let object = stored(saved.key.clone(), &serde_json::to_value(state)?)?;
    match store.update(object, saved.revision).await {
        Ok(_) => Ok(true),
        Err(h3s_storage::Error::Conflict { .. }) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Record a Node pod CIDR in the durable ledger with bounded CAS retry.
///
/// # Errors
/// Returns validation, contended-retry or storage failures.
///
/// # Panics
/// Panics only when a Node request lacks the metadata name already validated by the request path.
pub(crate) async fn admit(
    store: &Arc<dyn Storage>,
    configured: &NodeCidrAllocations,
    value: &Value,
    old: Option<&Value>,
) -> Result<()> {
    let Some(cidr) = requested_cidr(value, old)? else {
        return Ok(());
    };
    let name = value["metadata"]["name"]
        .as_str()
        .expect("validated Node name");
    for _ in 0..ALLOCATION_RETRIES {
        let (saved, mut state) = load(store, configured).await?;
        if !state.reserve(name, cidr).map_err(invalid)?
            || update_ledger(store, &saved, state).await?
        {
            return Ok(());
        }
    }
    Err(Failure::new(
        409,
        "Conflict",
        "node CIDR allocation contended; retry",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use h3s_storage::{
        Error, Lease, LeaseId, ObjectList, SqliteStore, StoreKey, WatchSelect, WatchStream,
    };
    use serde_json::json;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    struct ConflictOnUpdate {
        inner: SqliteStore,
        updates: AtomicUsize,
    }

    impl ConflictOnUpdate {
        fn new(inner: SqliteStore) -> Self {
            Self {
                inner,
                updates: AtomicUsize::new(0),
            }
        }
    }

    impl Storage for ConflictOnUpdate {
        fn get<'life0, 'life1, 'async_trait>(
            &'life0 self,
            key: &'life1 StoreKey,
        ) -> Pin<
            Box<
                dyn Future<Output = h3s_storage::Result<Option<StoredObject>>>
                    + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { self.inner.get(key).await })
        }

        fn list<'life0, 'async_trait>(
            &'life0 self,
            sel: ListSelect,
        ) -> Pin<Box<dyn Future<Output = h3s_storage::Result<ObjectList>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { self.inner.list(sel).await })
        }

        fn create<'life0, 'async_trait>(
            &'life0 self,
            obj: StoredObject,
        ) -> Pin<Box<dyn Future<Output = h3s_storage::Result<StoredObject>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { self.inner.create(obj).await })
        }

        fn update<'life0, 'async_trait>(
            &'life0 self,
            _obj: StoredObject,
            rv: h3s_storage::ResourceVersion,
        ) -> Pin<Box<dyn Future<Output = h3s_storage::Result<StoredObject>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                self.updates.fetch_add(1, Ordering::SeqCst);
                Err(Error::Conflict {
                    expected: rv,
                    actual: rv.saturating_add(1),
                })
            })
        }

        fn delete<'life0, 'life1, 'async_trait>(
            &'life0 self,
            key: &'life1 StoreKey,
            rv: h3s_storage::ResourceVersion,
        ) -> Pin<Box<dyn Future<Output = h3s_storage::Result<()>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { self.inner.delete(key, rv).await })
        }

        fn watch<'life0, 'async_trait>(
            &'life0 self,
            sel: WatchSelect,
        ) -> Pin<Box<dyn Future<Output = h3s_storage::Result<WatchStream>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { self.inner.watch(sel).await })
        }

        fn compact<'life0, 'async_trait>(
            &'life0 self,
            rev: h3s_storage::ResourceVersion,
        ) -> Pin<Box<dyn Future<Output = h3s_storage::Result<()>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { self.inner.compact(rev).await })
        }

        fn maintain<'life0, 'async_trait>(
            &'life0 self,
            window: h3s_storage::ResourceVersion,
        ) -> Pin<Box<dyn Future<Output = h3s_storage::Result<u64>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { self.inner.maintain(window).await })
        }

        fn lease_grant<'life0, 'async_trait>(
            &'life0 self,
            ttl: Duration,
        ) -> Pin<Box<dyn Future<Output = h3s_storage::Result<Lease>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { self.inner.lease_grant(ttl).await })
        }

        fn lease_keepalive<'life0, 'async_trait>(
            &'life0 self,
            id: LeaseId,
        ) -> Pin<Box<dyn Future<Output = h3s_storage::Result<()>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { self.inner.lease_keepalive(id).await })
        }
    }

    /// # Panics
    /// Panics when a precondition or fixture check fails.
    #[tokio::test]
    async fn reserved_before_node_write_survives_reopen_and_rejects_pool_drift() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.db");
        let store: Arc<dyn Storage> = Arc::new(SqliteStore::open(&path).await.unwrap());
        let config = NodeCidrAllocations::new("10.42.0.0/16", 24).unwrap();
        initialize(&store, &config).await.unwrap();
        // Simulate interruption after reservation commit but before Node commit.
        let value = json!({"metadata":{"name":"a"},"spec":{"podCIDR":"10.42.2.0/24","podCIDRs":["10.42.2.0/24"]}});
        admit(&store, &config, &value, None).await.unwrap();
        assert!(store
            .get(&key("/registry/nodes/a".into()).unwrap())
            .await
            .unwrap()
            .is_none());
        drop(store);
        let store: Arc<dyn Storage> = Arc::new(SqliteStore::open(&path).await.unwrap());
        initialize(&store, &config).await.unwrap();
        let state = snapshot(&store, &config).await.unwrap();
        assert_eq!(state.next("a").unwrap(), "10.42.2.0/24");
        let mut other = value.clone();
        other["metadata"]["name"] = "b".into();
        assert_eq!(
            admit(&store, &config, &other, None).await.unwrap_err().code,
            422
        );
        let changed = NodeCidrAllocations::new("10.44.0.0/16", 24).unwrap();
        assert!(initialize(&store, &changed).await.is_err());
        assert_eq!(snapshot(&store, &config).await.unwrap(), state);
        let saved = store.get(&key(KEY.into()).unwrap()).await.unwrap().unwrap();
        let mut malformed = serde_json::to_value(&state).unwrap();
        malformed["reservations"]["b"] = "10.42.2.0/24".into();
        store
            .update(stored(saved.key, &malformed).unwrap(), saved.revision)
            .await
            .unwrap();
        assert!(initialize(&store, &config).await.is_err());
        assert!(snapshot(&store, &config).await.is_err());
    }

    /// # Panics
    /// Panics when a precondition or fixture check fails.
    #[tokio::test]
    async fn imports_all_pages_and_rejects_ambiguous_registry_without_partial_commit() {
        let dir = tempfile::tempdir().unwrap();
        let store: Arc<dyn Storage> = Arc::new(
            SqliteStore::open(dir.path().join("registry.db"))
                .await
                .unwrap(),
        );
        let config = NodeCidrAllocations::new("172.16.0.0/12", 24).unwrap();
        for index in 0..257 {
            let name = format!("node-{index:04}");
            let cidr = format!("172.{}.{}.0/24", 16 + index / 256, index % 256);
            let value = json!({"metadata":{"name":name},"spec":{"podCIDR":cidr}});
            store
                .create(stored(key(format!("/registry/nodes/{name}")).unwrap(), &value).unwrap())
                .await
                .unwrap();
        }
        let duplicate =
            json!({"metadata":{"name":"zz-collision"},"spec":{"podCIDR":"172.17.0.0/24"}});
        let saved = store
            .create(
                stored(
                    key("/registry/nodes/zz-collision".into()).unwrap(),
                    &duplicate,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        assert!(initialize(&store, &config).await.is_err());
        assert!(store
            .get(&key(KEY.into()).unwrap())
            .await
            .unwrap()
            .is_none());
        store.delete(&saved.key, saved.revision).await.unwrap();
        initialize(&store, &config).await.unwrap();
        let state = snapshot(&store, &config).await.unwrap();
        assert_eq!(state.reservations.len(), 257);
        assert_eq!(state.next("node-0256").unwrap(), "172.17.0.0/24");
        assert_eq!(state.next("fresh").unwrap(), "172.17.1.0/24");
    }

    fn ledger_fixture(configured: &NodeCidrAllocations) -> Option<StoredObject> {
        let ledger_key = key(KEY.into()).ok()?;
        let value = serde_json::to_value(configured).ok()?;
        stored(ledger_key, &value).ok()
    }

    /// Return non-conflict ledger storage failures to the caller.
    ///
    /// # Panics
    ///
    /// Panics when the fixture store or ledger key cannot be created.
    #[tokio::test]
    async fn update_ledger_reports_non_conflict_storage_failures() {
        let store: Arc<dyn Storage> = Arc::new(SqliteStore::open(":memory:").await.unwrap());
        let configured = NodeCidrAllocations::new("10.42.0.0/16", 24).unwrap();
        let missing = StoredObject {
            key: key(KEY.into()).unwrap(),
            value: Vec::new(),
            revision: 0,
        };
        let outcome = update_ledger(&store, &missing, configured.clone()).await;
        assert!(outcome.is_err(), "missing ledger update must fail");
        let created = ledger_fixture(&configured);
        assert!(created.is_some(), "ledger fixture must build");
        let Some(created) = created else {
            return;
        };
        let saved = store.create(created).await;
        assert!(saved.is_ok(), "ledger fixture must store");
        let conflict = update_ledger(&store, &missing, configured).await;
        assert!(matches!(conflict, Ok(false)), "{conflict:?}");
    }

    /// Retry every conflicted ledger update and return a deterministic conflict.
    ///
    /// # Panics
    ///
    /// Panics when the fixture store, allocation configuration, or request object is invalid.
    #[tokio::test]
    async fn admit_retries_conflicted_updates_and_returns_conflict() {
        let store = Arc::new(ConflictOnUpdate::new(
            SqliteStore::open(":memory:").await.unwrap(),
        ));
        let cloned: Arc<ConflictOnUpdate> = Arc::clone(&store);
        let storage: Arc<dyn Storage> = cloned;
        let configured = NodeCidrAllocations::new("10.42.0.0/16", 24).unwrap();
        initialize(&storage, &configured).await.unwrap();
        let value = json!({"metadata":{"name":"worker"},"spec":{"podCIDR":"10.42.0.0/24"}});
        let failure = admit(&storage, &configured, &value, None)
            .await
            .unwrap_err();
        assert_eq!(failure.code, 409);
        assert_eq!(failure.reason, "Conflict");
        assert_eq!(store.updates.load(Ordering::SeqCst), ALLOCATION_RETRIES);
        let _listed = storage
            .list(ListSelect::new("/registry/h3s-node-cidrs/"))
            .await;
        let _watched = storage
            .watch(WatchSelect::new("/registry/h3s-node-cidrs/", None))
            .await;
        let missing = key("/registry/nodes/missing".into()).unwrap();
        let _deleted = storage.delete(&missing, 0).await;
        let _compacted = storage.compact(0).await;
        let _maintained = storage.maintain(0).await;
        let _lease = storage.lease_grant(Duration::from_secs(1)).await;
        let _kept = storage.lease_keepalive(1).await;
    }

    /// Verify `write_initial_ledger` updates changed values and skips identical ones.
    ///
    /// # Panics
    ///
    /// Panics when the in-memory fixture store fails.
    #[tokio::test]
    async fn write_initial_ledger_distinguishes_changed_and_identical_state() {
        let store: Arc<dyn Storage> =
            Arc::new(h3s_storage::SqliteStore::open(":memory:").await.unwrap());
        let ledger_key = key(KEY.into()).unwrap();
        let initial = stored(ledger_key.clone(), &serde_json::json!({"v": 1})).unwrap();
        let created = store.create(initial).await.unwrap();
        let same = stored(ledger_key.clone(), &serde_json::json!({"v": 1})).unwrap();
        write_initial_ledger(&store, Some(created.clone()), same)
            .await
            .unwrap();
        let after_same = store.get(&ledger_key).await.unwrap().unwrap();
        assert_eq!(after_same.revision, created.revision, "identical skipped");
        let changed = stored(ledger_key.clone(), &serde_json::json!({"v": 2})).unwrap();
        write_initial_ledger(&store, Some(after_same), changed)
            .await
            .unwrap();
        let after_changed = store.get(&ledger_key).await.unwrap().unwrap();
        assert!(after_changed.revision > created.revision, "changed updated");
    }
}
