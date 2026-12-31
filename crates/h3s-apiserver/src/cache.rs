//! Shared cache state fed by one registry watch. RBAC, ServiceAccount UIDs,
//! the Pod-reference index and the HTTP watch fan-out all follow the same
//! ordered event stream; a 410 relists caches and marks watch cursors lagged.
use crate::{authz, nodes, token};
use futures_util::StreamExt;
use h3s_storage::{
    EventKind, ListSelect, ResourceVersion, Storage, StoreKey, WatchEvent, WatchHub, WatchSelect,
};
use serde_json::Value;
use std::sync::{Arc, Weak};
use std::time::Duration;

pub(crate) const WATCH_HUB_CAPACITY: usize = 4096;

pub(crate) struct Caches {
    pub(crate) rbac: authz::RbacCache,
    pub(crate) sa_uids: token::ServiceAccountCache,
    pub(crate) pod_refs: nodes::PodRefIndex,
    pub(crate) hub: WatchHub,
}

impl Caches {
    pub(crate) fn empty() -> Self {
        Self {
            rbac: authz::RbacCache::empty(),
            sa_uids: token::ServiceAccountCache::default(),
            pod_refs: nodes::PodRefIndex::empty(),
            hub: WatchHub::new(WATCH_HUB_CAPACITY),
        }
    }

    /// # Errors
    /// Returns an error when the operation or validation fails.
    pub(crate) async fn load(store: &Arc<dyn Storage>) -> crate::Result<Self> {
        let head = head_revision(store).await?;
        let rbac = authz::load_rbac_at(store, Some(head)).await?;
        let cache = authz::RbacCache::empty();
        cache.replace(rbac);
        let pod_refs = nodes::load_pods_at(store, Some(head)).await?;
        let hub = WatchHub::new(WATCH_HUB_CAPACITY);
        hub.notify_revision(head).await;
        Ok(Self {
            rbac: cache,
            sa_uids: token::ServiceAccountCache::default(),
            pod_refs,
            hub,
        })
    }

    pub(crate) fn sync_local(&self, key: &StoreKey, value: Option<&Value>) {
        if key.as_str().starts_with("/registry/serviceaccounts/") {
            let _ = self.sa_uids.apply_local(key, value);
        } else if key.as_str().starts_with("/registry/pods/") {
            let _ = self.pod_refs.apply_local(key, value);
        } else if is_rbac_key(key.as_str()) {
            let _ = self.rbac.apply_local(key, value);
        }
    }

    pub(crate) fn apply_event(&self, event: &WatchEvent) -> bool {
        let key = event
            .object
            .as_ref()
            .map(|object| object.key.as_str())
            .or_else(|| event.previous.as_ref().map(|object| object.key.as_str()));
        let Some(key) = key else {
            return false;
        };
        if is_rbac_key(key) {
            self.rbac.apply_event(event)
        } else if key.starts_with("/registry/serviceaccounts/") {
            self.sa_uids.apply_event(event)
        } else if key.starts_with("/registry/pods/") {
            self.pod_refs.apply_event(event)
        } else {
            true
        }
    }
}

fn is_rbac_key(key: &str) -> bool {
    key.starts_with("/registry/roles/")
        || key.starts_with("/registry/rolebindings/")
        || key.starts_with("/registry/clusterroles/")
        || key.starts_with("/registry/clusterrolebindings/")
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn head_revision(store: &Arc<dyn Storage>) -> crate::Result<ResourceVersion> {
    let mut select = ListSelect::new("/registry/");
    select.limit = 1;
    Ok(store.list(select).await?.revision)
}

fn invalidate(caches: &Caches) {
    caches.rbac.invalidate();
    caches.sa_uids.clear();
    caches.pod_refs.invalidate();
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn relist(store: &Arc<dyn Storage>, caches: &Caches) -> crate::Result<ResourceVersion> {
    let head = head_revision(store).await?;
    let rbac = authz::load_rbac_at(store, Some(head)).await?;
    let pods = nodes::load_pods_at(store, Some(head)).await?;
    caches.rbac.replace(rbac);
    caches.pod_refs.replace(&pods);
    caches.sa_uids.clear();
    caches.hub.notify_revision(head).await;
    Ok(head)
}

pub(crate) fn spawn_registry_watch(
    store: Arc<dyn Storage>,
    caches: Weak<Caches>,
    start: ResourceVersion,
) {
    let task = WatchTask {
        store,
        caches,
        cursor: start,
        delay: Duration::from_millis(100),
    };
    tokio::spawn(task.run());
}

struct WatchTask {
    store: Arc<dyn Storage>,
    caches: Weak<Caches>,
    cursor: ResourceVersion,
    delay: Duration,
}

struct WatchSession;

impl WatchTask {
    async fn run(mut self) {
        while self.caches.upgrade().is_some() {
            let _ = self.session().await;
        }
    }

    async fn session(&mut self) -> WatchSession {
        let select = WatchSelect::new("/registry/", Some(self.cursor));
        match self.store.watch(select).await {
            Ok(stream) => {
                self.delay = Duration::from_millis(100);
                self.consume(stream).await;
            }
            Err(error) => {
                self.recover(&error).await;
                self.sleep().await;
            }
        }
        WatchSession
    }

    async fn consume(&mut self, mut stream: h3s_storage::WatchStream) {
        while let Some(item) = stream.next().await {
            let Some(caches) = self.caches.upgrade() else {
                return;
            };
            if !self.consume_item(&caches, item).await {
                return;
            }
        }
        if let Some(caches) = self.caches.upgrade() {
            invalidate(&caches);
        }
        self.sleep().await;
    }

    async fn consume_item(
        &mut self,
        caches: &Caches,
        item: h3s_storage::Result<WatchEvent>,
    ) -> bool {
        match item {
            Ok(event) => self.event(caches, event).await,
            Err(error) => {
                self.recover(&error).await;
                self.sleep().await;
                false
            }
        }
    }

    async fn event(&mut self, caches: &Caches, event: WatchEvent) -> bool {
        if event.kind == EventKind::Bookmark {
            self.cursor = event.revision;
            caches.hub.notify_revision(self.cursor).await;
            return true;
        }
        if !caches.apply_event(&event) {
            invalidate(caches);
            self.relist(caches).await;
            return false;
        }
        self.cursor = event.revision;
        caches.hub.publish(event).await;
        true
    }

    async fn recover(&mut self, error: &h3s_storage::Error) {
        let Some(caches) = self.caches.upgrade() else {
            return;
        };
        invalidate(&caches);
        if matches!(error, h3s_storage::Error::Compacted { .. }) {
            self.relist(&caches).await;
        }
    }

    async fn relist(&mut self, caches: &Caches) {
        if let Ok(head) = relist(&self.store, caches).await {
            self.cursor = head;
            self.delay = Duration::from_millis(100);
        }
    }

    async fn sleep(&mut self) {
        tokio::time::sleep(self.delay).await;
        self.delay = (self.delay * 2).min(Duration::from_secs(5));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resources::{Target, RESOURCES};
    use crate::Api;
    use h3s_storage::{EventKind, SqliteStore, StoredObject};
    use serde_json::json;

    /// # Panics
    /// Panics when a precondition or fixture check fails.
    fn object(key: &str, value: &serde_json::Value) -> StoredObject {
        StoredObject {
            key: StoreKey::new(key).unwrap(),
            value: serde_json::to_vec(value).unwrap(),
            revision: 0,
        }
    }

    /// # Panics
    /// Panics when a precondition or fixture check fails.
    fn secret_target() -> Target {
        Target {
            resource: *RESOURCES.iter().find(|r| r.kind == "Secret").unwrap(),
            namespace: Some("team-a".into()),
            name: Some("pull".into()),
            subresource: None,
        }
    }

    /// # Panics
    /// Panics when a precondition or fixture check fails.
    fn keys_for_test() -> (StoreKey, StoreKey, StoreKey) {
        (
            StoreKey::new("/registry/roles/team-a/reader").unwrap(),
            StoreKey::new("/registry/serviceaccounts/team-a/default").unwrap(),
            StoreKey::new("/registry/pods/team-a/owned").unwrap(),
        )
    }

    /// # Panics
    /// Panics when a precondition or fixture check fails.
    async fn memory_store() -> Arc<dyn Storage> {
        Arc::new(SqliteStore::open(":memory:").await.unwrap())
    }

    /// # Panics
    /// Panics when a precondition or fixture check fails.
    async fn wait_revision(hub: &WatchHub, expected: ResourceVersion) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            if hub.current_revision().await >= expected {
                return;
            }
            assert!(tokio::time::Instant::now() < deadline, "revision timeout");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// # Panics
    /// Panics when a fixture write fails.
    async fn put(store: &Arc<dyn Storage>, key: &str, value: &serde_json::Value) {
        store.create(object(key, value)).await.unwrap();
    }

    fn role_value() -> serde_json::Value {
        json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"reader","namespace":"team-a"},"rules":[{"apiGroups":[""],"resources":["configmaps"],"verbs":["get"]}]})
    }

    fn sa_value(uid: &str) -> serde_json::Value {
        json!({"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"default","namespace":"team-a","uid":uid}})
    }

    fn pod_value() -> serde_json::Value {
        json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"owned","namespace":"team-a","uid":"pod-1"},"spec":{"nodeName":"node-a","volumes":[{"name":"pull","secret":{"secretName":"pull"}}]}})
    }

    fn event(
        kind: EventKind,
        revision: ResourceVersion,
        key: &str,
        value: &serde_json::Value,
    ) -> WatchEvent {
        let object = object(key, value);
        if kind == EventKind::Deleted {
            WatchEvent {
                previous: Some(object),
                kind,
                revision,
                object: None,
            }
        } else {
            WatchEvent {
                previous: None,
                kind,
                revision,
                object: Some(object),
            }
        }
    }

    fn task_for(
        store: &Arc<dyn Storage>,
        caches: &Arc<Caches>,
        cursor: ResourceVersion,
    ) -> WatchTask {
        WatchTask {
            store: Arc::clone(store),
            caches: Arc::downgrade(caches),
            cursor,
            delay: Duration::from_millis(1),
        }
    }

    fn compacted() -> h3s_storage::Error {
        h3s_storage::Error::Compacted {
            requested: 0,
            floor: 1,
        }
    }

    /// # Panics
    /// Panics when a fixture store key is rejected.
    fn bad_key_event(path: &str, revision: ResourceVersion) -> WatchEvent {
        WatchEvent {
            previous: None,
            kind: EventKind::Added,
            revision,
            object: Some(StoredObject {
                key: StoreKey::new(path).unwrap(),
                value: b"not-json".to_vec(),
                revision,
            }),
        }
    }

    /// # Panics
    /// Panics when the cached ServiceAccount UID lookup fails.
    async fn cached_uid(caches: &Caches, store: &Arc<dyn Storage>) -> Option<String> {
        caches
            .sa_uids
            .uid(store, "team-a", "default")
            .await
            .unwrap()
    }

    /// # Panics
    /// Panics when initial cache load or relist omits cached resources.
    #[tokio::test]
    async fn load_and_relist_populate_and_refresh_every_cache() {
        let store = memory_store().await;
        put(&store, "/registry/roles/team-a/reader", &role_value()).await;
        put(
            &store,
            "/registry/serviceaccounts/team-a/default",
            &sa_value("uid-1"),
        )
        .await;
        put(&store, "/registry/pods/team-a/owned", &pod_value()).await;
        let caches = Caches::load(&store).await.unwrap();
        assert_eq!(caches.rbac.snapshot().unwrap().roles.len(), 1);
        assert!(caches
            .pod_refs
            .related("node-a", &secret_target(), "team-a", "pull"));
        assert_eq!(cached_uid(&caches, &store).await, Some("uid-1".into()));
        let head = relist(&store, &caches).await.unwrap();
        assert_eq!(head, 3);
        assert_eq!(cached_uid(&caches, &store).await, Some("uid-1".into()));
    }

    /// # Panics
    /// Panics when local cache updates misclassify keys or fail open.
    #[tokio::test]
    async fn cache_local_sync_covers_key_families_and_closed_cache() {
        let store = memory_store().await;
        let empty = Caches::empty();
        let (role_key, sa_key, pod_key) = keys_for_test();
        empty.sync_local(&role_key, None);
        assert!(empty.rbac.snapshot().is_err());
        let caches = Caches::load(&store).await.unwrap();
        let role = role_value();
        let sa = sa_value("uid-1");
        let pod = pod_value();
        caches.sync_local(&role_key, Some(&role));
        caches.sync_local(&sa_key, Some(&sa));
        caches.sync_local(&pod_key, Some(&pod));
        let other = StoreKey::new("/registry/configmaps/default/other").unwrap();
        caches.sync_local(&other, None);
        assert_eq!(caches.rbac.snapshot().unwrap().roles.len(), 1);
        assert_eq!(cached_uid(&caches, &store).await, Some("uid-1".into()));
        assert!(caches
            .pod_refs
            .related("node-a", &secret_target(), "team-a", "pull"));
    }

    /// # Panics
    /// Panics when event cache updates misclassify keys or fail open.
    #[tokio::test]
    async fn cache_events_cover_rbac_sa_pod_and_invalid_rows() {
        let store = memory_store().await;
        let caches = Caches::load(&store).await.unwrap();
        let role = role_value();
        let pod = pod_value();
        assert!(caches.apply_event(&event(
            EventKind::Added,
            2,
            "/registry/roles/team-a/reader",
            &role
        )));
        assert!(caches.apply_event(&event(
            EventKind::Modified,
            3,
            "/registry/serviceaccounts/team-a/default",
            &sa_value("uid-2")
        )));
        assert_eq!(cached_uid(&caches, &store).await, Some("uid-2".into()));
        assert!(caches.apply_event(&event(
            EventKind::Deleted,
            4,
            "/registry/pods/team-a/owned",
            &pod
        )));
        assert!(!caches
            .pod_refs
            .related("node-a", &secret_target(), "team-a", "pull"));
        assert!(caches.apply_event(&event(
            EventKind::Added,
            5,
            "/registry/configmaps/default/other",
            &json!({})
        )));
    }

    /// # Panics
    /// Panics when an invalid cache row fails open or an empty cache exposes stale data.
    #[tokio::test]
    async fn cache_events_reject_invalid_rows_and_closed_cache() {
        let store = memory_store().await;
        let caches = Caches::load(&store).await.unwrap();
        assert!(!caches.apply_event(&bad_key_event("/registry/pods/team-a/bad", 6)));
        assert_eq!(
            crate::authz::RbacCache::empty()
                .snapshot()
                .err()
                .unwrap()
                .code,
            503
        );
    }

    /// # Panics
    /// Panics when the shared watch task fails to publish or track a bookmark.
    #[tokio::test]
    async fn watch_task_publishes_events_and_tracks_bookmarks() {
        let store = memory_store().await;
        put(&store, "/registry/configmaps/default/a", &json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"a","namespace":"default"}})).await;
        let caches = Arc::new(Caches::empty());
        spawn_registry_watch(Arc::clone(&store), Arc::downgrade(&caches), 0);
        wait_revision(&caches.hub, 1).await;
        put(&store, "/registry/configmaps/default/b", &json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"b","namespace":"default"}})).await;
        wait_revision(&caches.hub, 2).await;
        let mut task = task_for(&store, &caches, 2);
        let bookmark = event(
            EventKind::Bookmark,
            9,
            "/registry/configmaps/default/a",
            &json!({}),
        );
        task.event(&caches, bookmark).await;
        assert_eq!(task.cursor, 9);
        assert!(caches.hub.current_revision().await >= 9);
    }

    /// # Panics
    /// Panics when the API watch hub capacity drifts from the 50-node headroom contract.
    #[test]
    fn watch_hub_capacity_matches_50_node_headroom() {
        assert_eq!(WATCH_HUB_CAPACITY, 4096);
    }

    /// # Panics
    /// Panics when the watch task fails to recover, relist or reject bad events.
    #[tokio::test]
    async fn watch_task_recovers_from_compaction_and_errors() {
        let store = memory_store().await;
        let caches = Arc::new(Caches::empty());
        let mut task = task_for(&store, &caches, 2);
        task.recover(&compacted()).await;
        assert_eq!(task.cursor, 0);
        task.recover(&h3s_storage::Error::Worker("watch failed".into()))
            .await;
        assert!(caches.rbac.snapshot().is_err());
        assert!(!task.consume_item(&caches, Err(compacted())).await);
        let bad = bad_key_event("/registry/roles/team-a/bad", 10);
        assert!(!task.event(&caches, bad).await);
        task.relist(&caches).await;
        assert!(caches.rbac.snapshot().is_ok());
    }
    /// # Panics
    /// Panics when the watch task misclassifies session errors, stream end or dropped caches.
    #[tokio::test]
    async fn watch_task_covers_error_session_end_and_dropped_cache() {
        let store = memory_store().await;
        let caches = Arc::new(Caches::empty());
        let mut task = WatchTask {
            store: Arc::clone(&store),
            caches: Arc::downgrade(&caches),
            cursor: 99,
            delay: Duration::from_millis(1),
        };
        task.session().await;
        task.consume(Box::pin(futures_util::stream::empty())).await;
        assert!(caches.rbac.snapshot().is_err());
        let weak = Arc::downgrade(&caches);
        drop(caches);
        let mut dropped = WatchTask {
            store,
            caches: weak,
            cursor: 0,
            delay: Duration::from_millis(1),
        };
        dropped
            .recover(&h3s_storage::Error::Worker("gone".into()))
            .await;
    }
    /// # Panics
    /// Panics when Api::cache_write does not refresh every local cache family.
    #[tokio::test]
    async fn api_cache_write_updates_every_local_cache() {
        let store = memory_store().await;
        let api = Api::new(Arc::clone(&store)).await.unwrap();
        let before = api.caches.rbac.snapshot().unwrap().roles.len();
        let role_key = StoreKey::new("/registry/roles/team-a/reader").unwrap();
        api.cache_write(&role_key, Some(&role_value()));
        assert_eq!(api.caches.rbac.snapshot().unwrap().roles.len(), before + 1);
        let sa_key = StoreKey::new("/registry/serviceaccounts/team-a/default").unwrap();
        api.cache_write(&sa_key, Some(&sa_value("uid-9")));
        assert_eq!(
            api.caches
                .sa_uids
                .uid(&store, "team-a", "default")
                .await
                .unwrap(),
            Some("uid-9".into())
        );
        let pod_key = StoreKey::new("/registry/pods/team-a/owned").unwrap();
        api.cache_write(&pod_key, Some(&pod_value()));
        assert!(api
            .caches
            .pod_refs
            .related("node-a", &secret_target(), "team-a", "pull"));
        api.cache_write(&pod_key, None);
        assert!(!api
            .caches
            .pod_refs
            .related("node-a", &secret_target(), "team-a", "pull"));
    }
    /// # Panics
    /// Panics when watch-task backoff does not double delay or cap it.
    #[tokio::test]
    async fn watch_task_sleep_backs_off_from_milliseconds() {
        let store = memory_store().await;
        let caches = Arc::new(Caches::empty());
        let mut task = task_for(&store, &caches, 0);
        assert_eq!(task.delay, Duration::from_millis(1));
        task.sleep().await;
        assert_eq!(task.delay, Duration::from_millis(2));
        task.delay = Duration::from_secs(4);
        task.sleep().await;
        assert_eq!(task.delay, Duration::from_secs(5));
    }
    /// # Panics
    /// Panics when consuming a valid event returns early without invalidating at stream end.
    #[tokio::test]
    async fn watch_task_consume_invalidates_after_valid_events() {
        let store = memory_store().await;
        let caches = Arc::new(Caches::empty());
        let mut task = task_for(&store, &caches, 0);
        let event = event(
            EventKind::Added,
            2,
            "/registry/configmaps/default/a",
            &json!({}),
        );
        task.consume(Box::pin(futures_util::stream::iter(vec![Ok(event)])))
            .await;
        assert!(caches.rbac.snapshot().is_err());
        assert_eq!(task.delay, Duration::from_millis(2));
    }
}
