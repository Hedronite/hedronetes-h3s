#![expect(
    clippy::expect_used,
    reason = "API object lookups are validated by the request path before this module unwraps them"
)]
//! Authenticated Kubernetes API foundation. All registry access belongs here;
//! future controllers and nodes must use this API rather than write its store.
//!
//! Request flow: `handle` → `authn` → non-resource routes (`http`) **or**
//! `rest::execute`, which serves reads from `read` and runs every mutation
//! through `write` (decode → concurrency → prepare → admit → persist).
mod admission;
mod apply;
mod authn;
mod authz;
mod bootstrap;
mod cache;
mod certificates;
mod http;
mod kubelet;
mod netpol;
mod node_cidrs;
mod nodes;
mod openapi;
mod patch;
mod pod_io;
mod pvc;
mod read;
mod resources;
mod rest;
mod runtime_class;
mod seed;
mod selectors;
mod serviceaccounts;
mod services;
mod strategy;
mod supervisor;
mod table;
mod token;
mod transport;
mod wire;
mod write;
use axum::{
    body::Body,
    extract::State,
    http::{Request, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json, Router,
};
use h3s_storage::{ListSelect, Storage, StoreKey, StoredObject};
use resources::Target;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
pub use transport::serve;
use transport::Peer;

pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");
/// A read-only snapshot of what this process has served. `/metrics` renders it;
/// the API exports nothing itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Snapshot {
    /// Requests dispatched, including rejected ones.
    pub requests: u64,
    /// Watch streams open right now.
    pub watches: u64,
    /// Current registry revision.
    pub store_revision: u64,
}
/// Holds the open-watch gauge for the life of a stream.
pub(crate) struct WatchGuard(Arc<AtomicU64>);
impl Drop for WatchGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}
#[derive(Clone)]
pub struct Api {
    store: Arc<dyn Storage>,
    pub(crate) caches: Arc<cache::Caches>,
    bootstrap: Option<Arc<bootstrap::Bootstrap>>,
    node_cidrs: Option<h3s_api::network::NodeCidrAllocations>,
    supervisor: Arc<h3s_supervisor::Hub>,
    admission_writes: Arc<tokio::sync::Mutex<()>>,
    requests: Arc<AtomicU64>,
    watches: Arc<AtomicU64>,
}
#[derive(Debug)]
struct Failure {
    code: u16,
    reason: &'static str,
    message: String,
    details: Option<Value>,
}
type Result<T> = std::result::Result<T, Failure>;
impl Failure {
    fn new(code: u16, reason: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            reason,
            message: message.into(),
            details: None,
        }
    }
    fn value(&self) -> Value {
        let mut status = json!({"apiVersion":"v1","kind":"Status","status":"Failure","reason":self.reason,"message":self.message,"code":self.code});
        match &self.details {
            None => status,
            Some(details) => {
                if let Some(object) = status.as_object_mut() {
                    object.insert("details".to_owned(), details.clone());
                }
                status
            }
        }
    }
}
impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        (StatusCode::from_u16(self.code).unwrap(), Json(self.value())).into_response()
    }
}
impl From<h3s_storage::Error> for Failure {
    fn from(e: h3s_storage::Error) -> Self {
        use h3s_storage::Error::*;
        let (code, reason) = match &e {
            AlreadyExists(_) => (409, "AlreadyExists"),
            NotFound(_) => (404, "NotFound"),
            Conflict { .. } => (409, "Conflict"),
            Compacted { .. } => (410, "Expired"),
            Invalid(_) | FutureRevision { .. } => (400, "BadRequest"),
            _ => (500, "InternalError"),
        };
        Self::new(
            code,
            reason,
            if code == 500 {
                "registry operation failed".into()
            } else {
                e.to_string()
            },
        )
    }
}
impl From<serde_json::Error> for Failure {
    fn from(_: serde_json::Error) -> Self {
        Self::new(422, "Invalid", "invalid Kubernetes JSON object")
    }
}
fn bad(message: impl Into<String>) -> Failure {
    Failure::new(400, "BadRequest", message)
}
/// # Errors
/// Returns an error when the operation or validation fails.
/// # Panics
/// Panics when a precondition or fixture check fails.
pub(crate) fn json_at<'a>(mut value: &'a Value, path: &[&str]) -> &'a Value {
    for key in path {
        value = value.get(*key).unwrap_or(&Value::Null);
    }
    value
}

pub(crate) fn json_at_mut<'a>(value: &'a mut Value, path: &[&str]) -> &'a mut Value {
    let Some((first, rest)) = path.split_first() else {
        return value;
    };
    match value {
        Value::Object(map) => {
            let child = map.entry((*first).to_owned()).or_insert(Value::Null);
            if rest.is_empty() {
                child
            } else {
                json_at_mut(child, rest)
            }
        }
        _ => {
            *value = Value::Object(serde_json::Map::new());
            json_at_mut(value, path)
        }
    }
}

pub(crate) fn json_set(value: &mut Value, path: &[&str], new: Value) {
    let Some((last, parents)) = path.split_last() else {
        return;
    };
    let slot = json_at_mut(value, parents);
    if !slot.is_object() {
        *slot = Value::Object(serde_json::Map::new());
    }
    if let Some(map) = slot.as_object_mut() {
        map.insert((*last).to_owned(), new);
    }
}

fn object(stored: StoredObject) -> Result<Value> {
    let mut value: Value = serde_json::from_slice(&stored.value)
        .map_err(|_| Failure::new(500, "InternalError", "invalid stored object"))?;
    if !value["metadata"].is_object() {
        return Err(Failure::new(
            500,
            "InternalError",
            "invalid stored metadata",
        ));
    }
    // Older Protobuf writes retained namespace="" on cluster-scoped objects.
    // kube-rs ObjectRef distinguishes Some("") from None; canonicalize reads as
    // well as new writes so existing registry entries work with controllers.
    if value["metadata"]["namespace"].as_str() == Some("") {
        value["metadata"]
            .as_object_mut()
            .expect("checked metadata")
            .remove("namespace");
    }
    value["metadata"]["resourceVersion"] = stored.revision.to_string().into();
    Ok(value)
}
/// # Errors
/// Returns an error when the operation or validation fails.
fn key(value: String) -> Result<StoreKey> {
    Ok(StoreKey::new(value)?)
}
/// # Errors
/// Returns an error when the operation or validation fails.
/// # Panics
/// Panics when a precondition or fixture check fails.
/// Registry key of the object a named request addresses.
fn named(target: &Target) -> Result<StoreKey> {
    key(format!(
        "{}{}",
        target.prefix(),
        target.name.as_deref().expect("named target")
    ))
}
/// # Errors
/// Returns an error when the operation or validation fails.
fn stored(key: StoreKey, value: &Value) -> Result<StoredObject> {
    Ok(StoredObject {
        key,
        value: serde_json::to_vec(value)?,
        revision: 0,
    })
}
/// # Panics
/// Panics when a precondition or fixture check fails.
/// RFC 3339 at second precision, the shape Kubernetes stores and clients echo.
fn now() -> String {
    time::OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("zero nanoseconds")
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

impl Api {
    /// # Errors
    /// Returns an error when the operation or validation fails.
    pub async fn new(store: Arc<dyn Storage>) -> std::result::Result<Self, h3s_storage::Error> {
        Self::new_with_kubernetes_endpoint(store, std::net::Ipv4Addr::LOCALHOST, 6443).await
    }
    /// Create the API with the server HTTPS endpoint seeded for `default/kubernetes`.
    ///
    /// # Errors
    /// Returns an error when the operation or validation fails.
    pub async fn new_with_kubernetes_endpoint(
        store: Arc<dyn Storage>,
        advertise_ip: std::net::Ipv4Addr,
        https_port: u16,
    ) -> std::result::Result<Self, h3s_storage::Error> {
        let mut api = Self {
            store,
            caches: Arc::new(cache::Caches::empty()),
            bootstrap: None,
            node_cidrs: None,
            supervisor: Arc::new(h3s_supervisor::Hub::default()),
            admission_writes: Arc::new(tokio::sync::Mutex::new(())),
            requests: Arc::new(AtomicU64::new(0)),
            watches: Arc::new(AtomicU64::new(0)),
        };
        seed::cluster(&api).await?;
        seed::kubernetes_service(&api, advertise_ip, https_port).await?;
        let caches = Arc::new(
            cache::Caches::load(&api.store)
                .await
                .map_err(|failure| h3s_storage::Error::Worker(failure.message))?,
        );
        let head = caches.hub.current_revision().await;
        cache::spawn_registry_watch(Arc::clone(&api.store), Arc::downgrade(&caches), head);
        api.caches = caches;
        Ok(api)
    }
    /// # Errors
    /// Returns an error when the operation or validation fails.
    /// # Panics
    /// Panics when a precondition or fixture check fails.
    async fn bootstrap(
        &self,
        path: String,
        mut value: Value,
    ) -> std::result::Result<(), h3s_storage::Error> {
        value["metadata"]["uid"] = uuid::Uuid::new_v4().to_string().into();
        value["metadata"]["creationTimestamp"] = now().into();
        let key = StoreKey::new(path)?;
        let obj = StoredObject {
            key: key.clone(),
            value: serde_json::to_vec(&value).expect("known bootstrap JSON"),
            revision: 0,
        };
        match self.store.create(obj).await {
            Ok(_) => {
                self.caches.sync_local(&key, Some(&value));
                Ok(())
            }
            Err(h3s_storage::Error::AlreadyExists(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }
    /// # Errors
    /// Returns an error when the operation or validation fails.
    /// Enable durable IPv4 node allocation before serving requests. Existing
    /// reservations and Node allocations are checked before the listener starts.
    pub async fn with_node_cidrs(
        mut self,
        cluster_cidr: &str,
        node_prefix: u8,
    ) -> std::result::Result<Self, String> {
        let configured = h3s_api::network::NodeCidrAllocations::new(cluster_cidr, node_prefix)?;
        let _write = self.admission_writes.lock().await;
        node_cidrs::initialize(&self.store, &configured)
            .await
            .map_err(|e| e.message)?;
        seed::node_cidrs(&self).await.map_err(|e| e.to_string())?;
        self.node_cidrs = Some(configured);
        drop(_write);
        Ok(self)
    }
    /// # Errors
    /// Returns an error when the operation or validation fails.
    pub fn with_bootstrap(
        mut self,
        pki: Arc<h3s_certs::ClusterPki>,
        token: &str,
    ) -> std::result::Result<Self, &'static str> {
        if !h3s_auth::bootstrap::valid_token(token) {
            return Err("join token must be 32-256 printable ASCII bytes");
        }
        self.bootstrap = Some(Arc::new(
            bootstrap::Bootstrap::new(pki, token)
                .map_err(|_| "kubelet client credential setup failed")?,
        ));
        Ok(self)
    }
    /// Replace the supervisor hub with an explicit node reservation cap.
    pub fn with_max_nodes(mut self, limit: usize) -> Self {
        self.supervisor = Arc::new(h3s_supervisor::Hub::with_max_nodes(limit));
        self
    }
    /// Internal handle for authorized kubelet requests and transport verification.
    pub fn supervisor(&self) -> Arc<h3s_supervisor::Hub> {
        self.supervisor.clone()
    }
    /// Count one dispatched request, including rejected ones.
    pub(crate) fn served(&self) {
        self.requests.fetch_add(1, Ordering::Relaxed);
    }
    /// Count an open watch stream until the returned guard drops with it.
    pub(crate) fn watching(&self) -> WatchGuard {
        self.watches.fetch_add(1, Ordering::Relaxed);
        WatchGuard(self.watches.clone())
    }
    /// # Errors
    /// Returns an error when the operation or validation fails.
    /// Read-only counters for `/metrics`, with the current store revision.
    pub async fn snapshot(&self) -> std::result::Result<Snapshot, h3s_storage::Error> {
        let mut selection = ListSelect::new("/registry/");
        selection.limit = 1;
        Ok(Snapshot {
            requests: self.requests.load(Ordering::Relaxed),
            watches: self.watches.load(Ordering::Relaxed),
            store_revision: self.store.list(selection).await?.revision,
        })
    }
    pub(crate) fn cache_write(&self, key: &StoreKey, value: Option<&Value>) {
        self.caches.sync_local(key, value);
    }
    pub fn router(self) -> Router {
        Router::new().fallback(handle).with_state(Arc::new(self))
    }
}

async fn handle(
    State(api): State<Arc<Api>>,
    Extension(peer): Extension<Peer>,
    request: Request<Body>,
) -> Response {
    api.served();
    match dispatch(&api, peer, request).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}
enum H3sRoute {
    Serving,
    Renew,
    Connect,
    Netpol,
}

fn classify_h3s_route(path: &str) -> Option<H3sRoute> {
    match path {
        "/v1-h3s/serving" => Some(H3sRoute::Serving),
        "/v1-h3s/renew" => Some(H3sRoute::Renew),
        "/v1-h3s/connect" => Some(H3sRoute::Connect),
        "/v1-h3s/netpol" => Some(H3sRoute::Netpol),
        _ => None,
    }
}

/// # Errors
async fn run_h3s_route(
    route: H3sRoute,
    api: &Api,
    user: &h3s_auth::User,
    request: Request<Body>,
) -> Result<Response> {
    match route {
        H3sRoute::Serving => bootstrap::serving(api, user, request).await,
        H3sRoute::Renew => bootstrap::renew(api, user, request).await,
        H3sRoute::Connect => supervisor::connect(api, user, request).await,
        H3sRoute::Netpol => netpol::handle(api, user, request).await,
    }
}

enum OpenRoute {
    Cacerts,
    Join,
}

fn classify_open_route(path: &str) -> Option<OpenRoute> {
    match path {
        "/v1-h3s/server/cacerts" => Some(OpenRoute::Cacerts),
        "/v1-h3s/join" => Some(OpenRoute::Join),
        _ => None,
    }
}

/// # Errors
/// Propagates bootstrap handler errors.
async fn run_open_route(route: OpenRoute, api: &Api, request: Request<Body>) -> Result<Response> {
    match route {
        OpenRoute::Cacerts => bootstrap::cacerts(api, request).await,
        OpenRoute::Join => bootstrap::join(api, request).await,
    }
}

/// Serves discovery, OpenAPI, node CIDRs, or delegates to REST resource execution.
///
/// # Errors
/// Returns an error when query parsing, non-resource routing, or REST execution fails.
async fn dispatch_api_or_rest(
    api: &Api,
    user: &h3s_auth::User,
    path: &str,
    request: Request<Body>,
) -> Result<Response> {
    let query = http::Query::parse(request.uri())?;
    // Borrow only what the non-resource routes need: the request body is not
    // Sync, so holding `&request` across an await would make the handler !Send.
    let method = request.method().as_str();
    let accept = request.headers().get(axum::http::header::ACCEPT);
    if let Some(response) = http::non_resource(api, user, method, path, &query, accept).await? {
        return Ok(response);
    }
    rest::execute(api, user, path, query, request).await
}

/// # Errors
/// Returns an error when routing, validation, authz, or execution fails.
async fn dispatch_authenticated(
    api: &Api,
    user: &h3s_auth::User,
    path: &str,
    request: Request<Body>,
) -> Result<Response> {
    if let Some(route) = classify_h3s_route(path) {
        return run_h3s_route(route, api, user, request).await;
    }
    if let Some((node, route)) = kubelet::route(path) {
        return kubelet::proxy(api, user, node, route, request).await;
    }
    dispatch_api_or_rest(api, user, path, request).await
}

/// Authenticates `request` and dispatches it to protected routes.
///
/// # Errors
/// Returns an error when authentication, routing, or handling fails.
async fn authenticate_and_dispatch(
    api: &Api,
    peer: Peer,
    path: &str,
    request: Request<Body>,
) -> Result<Response> {
    let user = authn::authenticate(api, peer, authn::credential(&request)?).await?;
    dispatch_authenticated(api, &user, path, request).await
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// Health and join are open; everything else authenticates first and is then
/// either a non-resource URL or a resource request.
async fn dispatch(api: &Api, peer: Peer, request: Request<Body>) -> Result<Response> {
    let path = http::path(request.uri())?;
    if let Some(response) = http::health(request.method().as_str(), &path) {
        return Ok(response);
    }
    authn::forbid_impersonation(&request)?;
    if let Some(route) = classify_open_route(&path) {
        return run_open_route(route, api, request).await;
    }
    authenticate_and_dispatch(api, peer, &path, request).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics when `with_max_nodes` does not cap the supervisor hub.
    #[tokio::test]
    async fn with_max_nodes_caps_the_supervisor() {
        let store: Arc<dyn Storage> = Arc::new(
            h3s_storage::SqliteStore::open_backend("memory", "")
                .await
                .expect("memory store"),
        );
        let api = Api::new(store).await.expect("api seed").with_max_nodes(1);
        let hub = api.supervisor();
        let first = hub.reserve("a");
        assert!(first.is_ok(), "first node fits");
        let _first = first.expect("first reservation");
        assert!(
            matches!(
                hub.reserve("b"),
                Err(h3s_supervisor::ReserveError::Capacity)
            ),
            "second node hits the configured cap"
        );
    }
    /// # Panics
    /// Panics when JSON path helpers fail to read, create or overwrite nested values.
    #[test]
    fn json_helpers_cover_read_write_and_missing_paths() {
        let value = json!({"a":{"b":1}});
        assert_eq!(crate::json_at(&value, &["a", "b"]), &json!(1));
        assert_eq!(crate::json_at(&value, &[]), &value);
        assert!(crate::json_at(&value, &["missing", "b"]).is_null());
        let mut changed = json!({});
        crate::json_set(&mut changed, &[], json!(9));
        assert_eq!(changed, json!({}));
        crate::json_set(&mut changed, &["a", "b"], json!(2));
        assert_eq!(crate::json_at(&changed, &["a", "b"]), &json!(2));
        assert!(crate::json_at_mut(&mut changed, &["a", "c"]).is_null());
        *crate::json_at_mut(&mut changed, &[]) = json!(3);
        assert_eq!(changed, json!(3));
        let mut scalar = json!(1);
        *crate::json_at_mut(&mut scalar, &["a", "b"]) = json!(4);
        assert_eq!(scalar, json!({"a":{"b":4}}));
    }
}
