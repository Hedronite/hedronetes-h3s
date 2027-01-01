//! Bound ServiceAccount tokens. This single-server API is the only issuer and
//! the only verifier, so a token is an opaque high-entropy secret whose claims
//! live in the registry: issuing records them, verifying looks them up, and
//! expiry, ServiceAccount deletion, or record deletion revokes them. Nothing
//! else verifies a token, so no signing key is published or needed.
use crate::{
    authz, http::Query, key, object, resources::Target, selectors::Selection, stored, Api, Failure,
    Result,
};
use axum::{
    body::Body,
    http::Request,
    response::{IntoResponse, Response},
    Json,
};
use h3s_auth::User;
use h3s_storage::{EventKind, Storage, StoreKey, WatchEvent};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

/// The audience this API accepts when a request names none.
pub const API_AUDIENCE: &str = "https://kubernetes.default.svc";
/// Bound-token lifetimes, in the Kubernetes bounded range.
pub const DEFAULT_SECONDS: i64 = 3607;
const MIN_SECONDS: i64 = 600;
const MAX_SECONDS: i64 = 86_400;
const MAX_AUDIENCES: usize = 10;
const MAX_TOKEN: usize = 512;
/// API-private records. No resource route can address this prefix.
const PREFIX: &str = "/registry/h3s-bound-tokens/";

fn invalid(message: impl Into<String>) -> Failure {
    Failure::new(422, "Invalid", message)
}
fn unauthorized(message: impl Into<String>) -> Failure {
    Failure::new(401, "Unauthorized", message)
}
fn denied(message: &'static str) -> Failure {
    Failure::new(403, "Forbidden", message)
}
fn bounded(value: &str) -> bool {
    (1..=256).contains(&value.len()) && !value.bytes().any(|b| b.is_ascii_control())
}
/// # Errors
/// Returns an error when the operation or validation fails.
/// The record key for a presented token: its digest, never the token itself.
fn record_key(token: &str) -> Result<h3s_storage::StoreKey> {
    let digest = h3s_auth::bootstrap::digest(token);
    key(format!(
        "{PREFIX}{}",
        digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ))
}
fn seconds() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}
/// # Errors
/// Returns an error when the operation or validation fails.
fn expiry(seconds: i64) -> Result<String> {
    time::OffsetDateTime::from_unix_timestamp(seconds)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .ok_or_else(|| invalid("invalid token lifetime"))
}

/// Watch-maintained ServiceAccount UID cache. Misses read the durable current
/// row; deletes and UID changes are applied synchronously by local writers and
/// asynchronously by the registry watch, revoking stale bound tokens.
#[derive(Default)]
pub(crate) struct ServiceAccountCache {
    entries: RwLock<BTreeMap<String, String>>,
}

impl ServiceAccountCache {
    pub(crate) fn apply_local(&self, key: &StoreKey, value: Option<&Value>) -> bool {
        self.apply_change(key.as_str(), value)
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
        if event.kind == EventKind::Deleted {
            return self.apply_change(key, None);
        }
        let Some(object) = event.object.as_ref() else {
            return false;
        };
        let Ok(value) = serde_json::from_slice::<Value>(&object.value) else {
            return false;
        };
        self.apply_change(key, Some(&value))
    }

    fn apply_change(&self, key: &str, value: Option<&Value>) -> bool {
        let Some((namespace, account)) = sa_key_parts(key) else {
            return true;
        };
        let Ok(mut entries) = self.entries.write() else {
            return false;
        };
        let cache_key = format!("{namespace}/{account}");
        let uid = value.and_then(|value| value.pointer("/metadata/uid"));
        match uid.and_then(Value::as_str) {
            Some(uid) if !uid.is_empty() => {
                entries.insert(cache_key, uid.to_owned());
            }
            _ => {
                entries.remove(&cache_key);
            }
        }
        true
    }

    pub(crate) fn clear(&self) {
        if let Ok(mut entries) = self.entries.write() {
            entries.clear();
        }
    }

    fn cached(&self, namespace: &str, account: &str) -> Option<String> {
        let cache_key = format!("{namespace}/{account}");
        self.entries
            .read()
            .ok()
            .and_then(|entries| entries.get(&cache_key).cloned())
    }

    fn remember(&self, namespace: &str, account: &str, uid: &str) {
        if let Ok(mut entries) = self.entries.write() {
            entries.insert(format!("{namespace}/{account}"), uid.to_owned());
        }
    }

    /// # Errors
    /// Returns an error when the operation or validation fails.
    async fn fetch_account(
        &self,
        store: &Arc<dyn Storage>,
        namespace: &str,
        account: &str,
    ) -> Result<Option<String>> {
        let stored = store
            .get(&key(format!(
                "/registry/serviceaccounts/{namespace}/{account}"
            ))?)
            .await?;
        let Some(stored) = stored else {
            return Ok(None);
        };
        let value = object(stored)?;
        Ok(value
            .pointer("/metadata/uid")
            .and_then(Value::as_str)
            .filter(|uid| !uid.is_empty())
            .map(str::to_owned))
    }

    /// # Errors
    /// Returns an error when the operation or validation fails.
    pub(crate) async fn uid(
        &self,
        store: &Arc<dyn Storage>,
        namespace: &str,
        account: &str,
    ) -> Result<Option<String>> {
        if let Some(uid) = self.cached(namespace, account) {
            return Ok(Some(uid));
        }
        let uid = self.fetch_account(store, namespace, account).await?;
        if let Some(uid) = &uid {
            self.remember(namespace, account, uid);
        }
        Ok(uid)
    }
}

fn sa_key_parts(key: &str) -> Option<(&str, &str)> {
    let parts: Vec<&str> = key.split('/').collect();
    match parts.as_slice() {
        ["", "registry", "serviceaccounts", namespace, name] => Some((*namespace, *name)),
        _ => None,
    }
}

/// How a token is bound to a running Pod.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Bound {
    kind: String,
    name: String,
    uid: String,
}

#[derive(Debug)]
struct TokenSpec {
    audiences: Vec<String>,
    expiration: i64,
    bound: Option<Bound>,
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_http(method: &str, query: &Query) -> Result<()> {
    if method != "POST" {
        return Err(Failure::new(
            405,
            "MethodNotAllowed",
            "a bound token requires POST",
        ));
    }
    if query.params.keys().any(|key| key != "timeout") {
        return Err(Failure::new(
            400,
            "BadRequest",
            "a bound token accepts only the client timeout parameter",
        ));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn target_identity(target: &Target) -> Result<(&str, &str)> {
    let namespace = target
        .namespace
        .as_deref()
        .ok_or_else(|| invalid("a bound token requires a namespace"))?;
    let account = target
        .name
        .as_deref()
        .ok_or_else(|| invalid("a bound token requires a service account"))?;
    Ok((namespace, account))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_spec_fields(spec: &Value) -> Result<()> {
    if spec.as_object().is_none_or(|map| {
        map.keys().any(|key| {
            !["audiences", "expirationSeconds", "boundObjectRef"].contains(&key.as_str())
        })
    }) {
        return Err(invalid("unsupported TokenRequest spec field"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn parse_audiences(spec: &Value) -> Result<Vec<String>> {
    let mut audiences = Vec::new();
    for audience in spec["audiences"].as_array().into_iter().flatten() {
        let audience = audience
            .as_str()
            .filter(|value| bounded(value))
            .ok_or_else(|| {
                invalid("token audiences must be non-empty printable strings up to 256 bytes")
            })?;
        if !audiences.iter().any(|seen| seen == audience) {
            audiences.push(audience.to_owned());
        }
    }
    if audiences.is_empty() {
        audiences.push(API_AUDIENCE.into());
    }
    if audiences.len() > MAX_AUDIENCES {
        return Err(invalid(format!(
            "a token may name at most {MAX_AUDIENCES} audiences"
        )));
    }
    Ok(audiences)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn parse_expiration(spec: &Value) -> Result<i64> {
    match spec["expirationSeconds"].as_i64() {
        None if spec["expirationSeconds"].is_null() => Ok(DEFAULT_SECONDS),
        Some(seconds) if (MIN_SECONDS..=MAX_SECONDS).contains(&seconds) => Ok(seconds),
        _ => Err(invalid(format!(
            "expirationSeconds must be between {MIN_SECONDS} and {MAX_SECONDS}"
        ))),
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_bound_fields(reference: &Value) -> Result<()> {
    if reference.as_object().is_none_or(|map| {
        map.keys()
            .any(|key| !["apiVersion", "kind", "name", "uid"].contains(&key.as_str()))
    }) {
        return Err(invalid("unsupported boundObjectRef field"));
    }
    Ok(())
}

fn valid_bound(bound: &Bound) -> bool {
    bound.kind == "Pod"
        && h3s_api::valid_node_name(&bound.name)
        && !bound.uid.is_empty()
        && bound.uid.len() <= 128
        && !bound.uid.contains('\0')
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn parse_bound_ref(reference: &Value) -> Result<Bound> {
    validate_bound_fields(reference)?;
    let bound = Bound {
        kind: reference["kind"].as_str().unwrap_or("").to_owned(),
        name: reference["name"].as_str().unwrap_or("").to_owned(),
        uid: reference["uid"].as_str().unwrap_or("").to_owned(),
    };
    if !valid_bound(&bound) {
        return Err(invalid(
            "boundObjectRef must name a Pod with kind, name and uid",
        ));
    }
    Ok(bound)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_envelope(value: &Value) -> Result<()> {
    if value["kind"] != "TokenRequest" || value["apiVersion"] != "authentication.k8s.io/v1" {
        return Err(invalid(
            "a bound token requires an authentication.k8s.io/v1 TokenRequest",
        ));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn parse_bound(spec: &Value) -> Result<Option<Bound>> {
    match &spec["boundObjectRef"] {
        Value::Null => Ok(None),
        reference => Ok(Some(parse_bound_ref(reference)?)),
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn parse_spec(value: &Value) -> Result<TokenSpec> {
    validate_envelope(value)?;
    let spec = &value["spec"];
    validate_spec_fields(spec)?;
    let bound = parse_bound(spec)?;
    Ok(TokenSpec {
        audiences: parse_audiences(spec)?,
        expiration: parse_expiration(spec)?,
        bound,
    })
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn node_bound_pod(api: &Api, namespace: &str, reference: &Bound) -> Result<Value> {
    let pod = api
        .store
        .get(&key(format!(
            "/registry/pods/{namespace}/{}",
            reference.name
        ))?)
        .await?
        .map(object)
        .transpose()?;
    pod.ok_or_else(|| denied("a node may only mint a token bound to a Pod it is running"))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn pod_matches_node(pod: &Value, node: &str, reference: &Bound) -> Result<()> {
    if crate::json_at(pod, &["metadata", "uid"]).as_str() != Some(reference.uid.as_str())
        || crate::json_at(pod, &["spec", "nodeName"]).as_str() != Some(node)
    {
        return Err(denied(
            "a node may only mint a token bound to a Pod it is running",
        ));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn verify_node_bound_pod(
    api: &Api,
    user: &User,
    namespace: &str,
    bound: Option<&Bound>,
) -> Result<()> {
    let Some(node) = user.node_name() else {
        return Ok(());
    };
    // A node may only mint a token for a Pod it is running, exactly as the
    // node authorizer narrows its other Pod relationships.
    let reference =
        bound.ok_or_else(|| denied("a node may only mint a token bound to a Pod it is running"))?;
    let pod = node_bound_pod(api, namespace, reference).await?;
    pod_matches_node(&pod, node, reference)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn account_active(account_object: &Value) -> Result<()> {
    if crate::json_at(account_object, &["metadata", "deletionTimestamp"]).is_null() {
        return Ok(());
    }
    Err(denied("service account is terminating"))
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn fetch_account_object(api: &Api, account_key: &h3s_storage::StoreKey) -> Result<Value> {
    let stored = api
        .store
        .get(account_key)
        .await?
        .ok_or_else(|| Failure::new(404, "NotFound", "service account not found"))?;
    object(stored)
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn load_account(api: &Api, namespace: &str, account: &str) -> Result<Value> {
    let account_key = key(format!("/registry/serviceaccounts/{namespace}/{account}"))?;
    let account_object = fetch_account_object(api, &account_key).await?;
    account_active(&account_object)?;
    Ok(account_object)
}

fn record_json(
    namespace: &str,
    account: &str,
    account_object: &Value,
    spec: &TokenSpec,
    expires: i64,
) -> Value {
    json!({
        "version": 1,
        "namespace": namespace,
        "service_account": account,
        "uid": account_object["metadata"]["uid"],
        "audiences": spec.audiences,
        "expiration": expires,
        "bound": spec.bound.as_ref().map(|bound| json!({"kind": bound.kind, "name": bound.name, "uid": bound.uid})),
    })
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn token_response(value: &Value, spec: &TokenSpec, token: &str, expires: i64) -> Result<Response> {
    Ok((
        axum::http::StatusCode::CREATED,
        [("cache-control", "no-store")],
        Json(json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenRequest",
            "metadata": value["metadata"],
            "spec": {
                "audiences": spec.audiences,
                "expirationSeconds": spec.expiration,
                "boundObjectRef": value["spec"]["boundObjectRef"],
            },
            "status": {
                "token": token,
                "expirationTimestamp": expiry(expires)?,
            },
        })),
    )
        .into_response())
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn authorize_token(
    api: &Api,
    user: &User,
    target: &Target,
    query: &Query,
    method: &str,
) -> Result<()> {
    validate_http(method, query)?;
    target_identity(target)?;
    // Authorization uses the ordinary RBAC and node paths for this subresource.
    authz::resource(
        api,
        user,
        target,
        "create",
        Selection::parse("", "", target.resource.kind)?,
    )
    .await
    .map(|_| ())
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn read_token_body(request: Request<Body>) -> Result<Value> {
    let (content_type, bytes) = crate::http::body(request).await?;
    crate::wire::decode(&bytes, &content_type)
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn mint_token(
    api: &Api,
    namespace: &str,
    account: &str,
    account_object: &Value,
    spec: &TokenSpec,
) -> Result<(String, i64)> {
    let issued = h3s_auth::bootstrap::random_secret()
        .map_err(|error| Failure::new(500, "InternalError", format!("mint failed: {error}")))?;
    let expires = seconds()
        .checked_add(spec.expiration)
        .ok_or_else(|| invalid("invalid token lifetime"))?;
    let record = record_json(namespace, account, account_object, spec, expires);
    let _guard = api.admission_writes.lock().await;
    api.store
        .create(stored(record_key(&issued)?, &record)?)
        .await?;
    Ok((issued, expires))
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn issue_token(
    api: &Api,
    namespace: &str,
    account: &str,
    value: &Value,
    spec: &TokenSpec,
) -> Result<Response> {
    let account_object = load_account(api, namespace, account).await?;
    let (issued, expires) = mint_token(api, namespace, account, &account_object, spec).await?;
    token_response(value, spec, &issued, expires)
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// `POST /api/v1/namespaces/{ns}/serviceaccounts/{name}/token`.
pub async fn create(
    api: &Api,
    user: &User,
    target: &Target,
    query: &Query,
    request: Request<Body>,
) -> Result<Response> {
    let (namespace, account) = target_identity(target)?;
    authorize_token(api, user, target, query, request.method().as_str()).await?;
    let value = read_token_body(request).await?;
    let spec = parse_spec(&value)?;
    verify_node_bound_pod(api, user, namespace, spec.bound.as_ref()).await?;
    issue_token(api, namespace, account, &value, &spec).await
}

/// Virtual TokenReview collection path; never a persisted resource.
pub(crate) const TOKEN_REVIEW_PATH: &str = "/apis/authentication.k8s.io/v1/tokenreviews";

fn audience_list(value: Option<&Value>, requested: &[String]) -> Vec<String> {
    let audiences: Vec<String> = value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    if requested.is_empty() {
        audiences
    } else {
        audiences
            .into_iter()
            .filter(|audience| requested.contains(audience))
            .collect()
    }
}

/// # Errors
/// Returns authorization, decoding, or storage failures for a TokenReview.
async fn authorize_token_review(api: &Api, user: &User) -> Result<()> {
    let target = Target {
        resource: crate::resources::TOKEN_REVIEW,
        namespace: None,
        name: None,
        subresource: None,
    };
    let selection = Selection::parse("", "", target.resource.kind)?;
    authz::resource(api, user, &target, "create", selection)
        .await
        .map(|_| ())
}

/// # Errors
/// Returns storage failures while evaluating a TokenReview.
async fn review_status(api: &Api, token: &str, requested: &[String]) -> Result<Value> {
    let Ok(user) = authenticate(api, token).await else {
        return Ok(json!({"authenticated": false, "error": "token is not valid"}));
    };
    let record = api
        .store
        .get(&record_key(token)?)
        .await?
        .and_then(|stored| serde_json::from_slice::<Value>(&stored.value).ok());
    let Some(record) = record else {
        return Ok(json!({"authenticated": false, "error": "token is not valid"}));
    };
    let audiences = audience_list(record.get("audiences"), requested);
    if audiences.is_empty() {
        return Ok(json!({"authenticated": false, "error": "token is not valid"}));
    }
    let uid = record.get("uid").and_then(Value::as_str).unwrap_or("");
    Ok(json!({
        "authenticated": true,
        "user": {"username": user.name, "uid": uid, "groups": user.groups},
        "audiences": audiences
    }))
}

/// # Errors
/// Returns method, authorization, decoding, or storage failures for TokenReview.
pub(crate) async fn review(api: &Api, user: &User, request: Request<Body>) -> Result<Response> {
    if request.method().as_str() != "POST" {
        return Err(Failure::new(
            405,
            "MethodNotAllowed",
            "tokenreviews supports only POST",
        ));
    }
    authorize_token_review(api, user).await?;
    let value = read_token_body(request).await?;
    let token = value
        .pointer("/spec/token")
        .and_then(Value::as_str)
        .unwrap_or("");
    let requested = audience_list(value.pointer("/spec/audiences"), &[]);
    let status = review_status(api, token, &requested).await?;
    Ok((
        axum::http::StatusCode::CREATED,
        Json(json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "metadata": {},
            "status": status
        })),
    )
        .into_response())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_token_shape(token: &str) -> Result<()> {
    if !(32..=MAX_TOKEN).contains(&token.len()) || token.bytes().any(|b| !b.is_ascii_graphic()) {
        return Err(unauthorized("invalid bound token"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn parse_record(raw: &[u8]) -> Result<Value> {
    serde_json::from_slice(raw)
        .map_err(|error| unauthorized(format!("bound token is not valid: {error}")))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn record_active(record: &Value) -> Result<()> {
    if record["version"] != 1 || record["expiration"].as_i64().is_none_or(|e| e < seconds()) {
        return Err(unauthorized("bound token is not valid"));
    }
    Ok(())
}

#[derive(Debug)]
struct BoundIdentity {
    namespace: String,
    account: String,
    uid: String,
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn record_identity(record: &Value) -> Result<BoundIdentity> {
    let namespace = record["namespace"]
        .as_str()
        .filter(|value| h3s_api::valid_node_name(value))
        .ok_or_else(|| unauthorized("bound token is not valid"))?;
    let account = record["service_account"]
        .as_str()
        .filter(|value| h3s_api::valid_node_name(value))
        .ok_or_else(|| unauthorized("bound token is not valid"))?;
    let uid = record["uid"]
        .as_str()
        .ok_or_else(|| unauthorized("bound token is not valid"))?;
    Ok(BoundIdentity {
        namespace: namespace.to_owned(),
        account: account.to_owned(),
        uid: uid.to_owned(),
    })
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn active_record(api: &Api, token: &str) -> Result<BoundIdentity> {
    let stored = api
        .store
        .get(&record_key(token)?)
        .await?
        .ok_or_else(|| unauthorized("bound token is not valid"))?;
    let record = parse_record(&stored.value)?;
    record_active(&record)?;
    record_identity(&record)
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn current_sa_uid(api: &Api, identity: &BoundIdentity) -> Result<String> {
    api.caches
        .sa_uids
        .uid(&api.store, &identity.namespace, &identity.account)
        .await?
        .ok_or_else(|| unauthorized("bound token is not valid"))
}

fn user_identity(identity: &BoundIdentity) -> User {
    User {
        name: format!(
            "system:serviceaccount:{}:{}",
            identity.namespace, identity.account
        ),
        groups: vec![
            "system:serviceaccounts".into(),
            format!("system:serviceaccounts:{}", identity.namespace),
            "system:authenticated".into(),
        ],
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// Verify a presented bearer token against its issued record.
pub async fn authenticate(api: &Api, token: &str) -> Result<User> {
    validate_token_shape(token)?;
    let identity = active_record(api, token).await?;
    let current_uid = current_sa_uid(api, &identity).await?;
    if current_uid != identity.uid {
        return Err(unauthorized("bound token is not valid"));
    }
    Ok(user_identity(&identity))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resources::RESOURCES;
    use h3s_storage::{SqliteStore, StoredObject};

    /// # Panics
    /// Panics when a precondition or fixture check fails.
    fn stored_object(key: &str, value: &Value) -> StoredObject {
        StoredObject {
            key: crate::key(key.to_owned()).unwrap(),
            value: serde_json::to_vec(value).unwrap(),
            revision: 0,
        }
    }

    fn query(pairs: &[(&str, &str)]) -> Query {
        let params = pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        Query {
            params,
            commands: Vec::new(),
        }
    }

    /// # Panics
    /// Panics when a precondition or fixture check fails.
    fn target(namespace: Option<&str>, name: Option<&str>) -> Target {
        Target {
            resource: *RESOURCES
                .iter()
                .find(|r| r.kind == "ServiceAccount")
                .unwrap(),
            namespace: namespace.map(str::to_owned),
            name: name.map(str::to_owned),
            subresource: Some("token"),
        }
    }

    /// # Panics
    /// Panics when pure TokenRequest validation helpers diverge from the contract.
    #[test]
    fn token_request_parsers_cover_errors_and_boundaries() {
        assert!(validate_http("POST", &query(&[])).is_ok());
        assert_eq!(validate_http("GET", &query(&[])).unwrap_err().code, 405);
        assert_eq!(
            validate_http("POST", &query(&[("other", "1")]))
                .unwrap_err()
                .code,
            400
        );
        assert!(target_identity(&target(Some("ns"), Some("sa"))).is_ok());
        assert_eq!(
            target_identity(&target(None, Some("sa"))).unwrap_err().code,
            422
        );
        assert_eq!(
            target_identity(&target(Some("ns"), None)).unwrap_err().code,
            422
        );
        assert!(validate_spec_fields(&json!({"audiences":[]})).is_ok());
        assert_eq!(
            validate_spec_fields(&json!({"bad":1})).unwrap_err().code,
            422
        );
        assert_eq!(
            parse_audiences(&json!({})).unwrap(),
            vec![API_AUDIENCE.to_owned()]
        );
        assert_eq!(
            parse_audiences(&json!({"audiences":["a","a","b"]})).unwrap(),
            vec!["a".to_owned(), "b".to_owned()]
        );
        assert_eq!(
            parse_audiences(&json!({"audiences":[""]}))
                .unwrap_err()
                .code,
            422
        );
        let many: Vec<String> = (0..=MAX_AUDIENCES).map(|i| format!("a{i}")).collect();
        assert_eq!(
            parse_audiences(&json!({"audiences": many}))
                .unwrap_err()
                .code,
            422
        );
        assert_eq!(parse_expiration(&json!({})).unwrap(), DEFAULT_SECONDS);
        assert_eq!(
            parse_expiration(&json!({"expirationSeconds": MIN_SECONDS})).unwrap(),
            MIN_SECONDS
        );
        assert_eq!(
            parse_expiration(&json!({"expirationSeconds": MAX_SECONDS})).unwrap(),
            MAX_SECONDS
        );
        assert_eq!(
            parse_expiration(&json!({"expirationSeconds": 1}))
                .unwrap_err()
                .code,
            422
        );
        let valid = json!({"kind":"Pod","name":"pod-a","uid":"uid-1"});
        assert!(parse_bound_ref(&valid).is_ok());
        assert_eq!(parse_bound_ref(&json!({"extra":1})).unwrap_err().code, 422);
        for invalid in [
            json!({"kind":"Node","name":"pod-a","uid":"uid-1"}),
            json!({"kind":"Pod","name":"bad name","uid":"uid-1"}),
            json!({"kind":"Pod","name":"pod-a","uid":""}),
            json!({"kind":"Pod","name":"pod-a","uid":"x".repeat(129)}),
            json!({"kind":"Pod","name":"pod-a","uid":"a\0b"}),
        ] {
            assert_eq!(
                parse_bound_ref(&invalid).unwrap_err().code,
                422,
                "{invalid}"
            );
        }
        assert!(parse_bound(&json!({})).unwrap().is_none());
        assert_eq!(
            validate_envelope(&json!({"kind":"TokenRequest"}))
                .unwrap_err()
                .code,
            422
        );
        let valid_spec = json!({"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"audiences":["a"],"expirationSeconds":600,"boundObjectRef":valid}});
        assert_eq!(parse_spec(&valid_spec).unwrap().expiration, 600);
        assert_eq!(
            parse_spec(&json!({"apiVersion":"v1","kind":"TokenRequest","spec":{}}))
                .unwrap_err()
                .code,
            422
        );
    }

    /// # Panics
    /// Panics when ServiceAccount UID cache updates or token-record validation misbehave.
    #[tokio::test]
    async fn account_cache_and_record_helpers_cover_hits_misses_and_events() {
        let store: Arc<dyn Storage> = Arc::new(SqliteStore::open(":memory:").await.unwrap());
        let cache = ServiceAccountCache::default();
        let sa_key = crate::key("/registry/serviceaccounts/team-a/default".into()).unwrap();
        let sa = json!({"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"default","namespace":"team-a","uid":"uid-1"}});
        assert!(cache.apply_local(&sa_key, Some(&sa)));
        assert_eq!(cache.cached("team-a", "default"), Some("uid-1".into()));
        store
            .create(stored_object(
                "/registry/serviceaccounts/team-a/default",
                &sa,
            ))
            .await
            .unwrap();
        let fresh = ServiceAccountCache::default();
        assert_eq!(
            fresh
                .fetch_account(&store, "team-a", "default")
                .await
                .unwrap(),
            Some("uid-1".into())
        );
        assert!(account_active(&json!({"metadata":{"deletionTimestamp":null}})).is_ok());
        assert_eq!(
            account_active(&json!({"metadata":{"deletionTimestamp":"2026-01-01T00:00:00Z"}}))
                .unwrap_err()
                .code,
            403
        );
        cache.remember("team-a", "default", "uid-2");
        assert_eq!(
            cache.uid(&store, "team-a", "default").await.unwrap(),
            Some("uid-2".into())
        );
        assert!(cache.apply_event(&WatchEvent {
            previous: None,
            kind: EventKind::Deleted,
            revision: 1,
            object: Some(stored_object(
                "/registry/serviceaccounts/team-a/default",
                &sa
            ))
        }));
        assert!(cache.cached("team-a", "default").is_none());
        assert_eq!(
            cache
                .fetch_account(&store, "team-a", "missing")
                .await
                .unwrap(),
            None
        );
        assert!(!cache.apply_event(&WatchEvent {
            previous: None,
            kind: EventKind::Added,
            revision: 2,
            object: Some(StoredObject {
                key: sa_key.clone(),
                value: b"bad".to_vec(),
                revision: 2
            })
        }));
        assert!(cache.apply_local(
            &crate::key("/registry/configmaps/default/a".into()).unwrap(),
            None
        ));
        cache.clear();
        assert!(validate_token_shape(&"a".repeat(32)).is_ok());
        assert_eq!(validate_token_shape("short").unwrap_err().code, 401);
        assert_eq!(
            validate_token_shape(&"a".repeat(MAX_TOKEN + 1))
                .unwrap_err()
                .code,
            401
        );
        assert_eq!(parse_record(b"bad").unwrap_err().code, 401);
        assert_eq!(
            record_active(&json!({"version":2,"expiration":seconds() + 10}))
                .unwrap_err()
                .code,
            401
        );
        assert_eq!(
            record_active(&json!({"version":1,"expiration":0}))
                .unwrap_err()
                .code,
            401
        );
        assert!(record_active(&json!({"version":1,"expiration":seconds() + 100})).is_ok());
        assert_eq!(
            record_identity(&json!({"namespace":"bad name","service_account":"a","uid":"u"}))
                .unwrap_err()
                .code,
            401
        );
        assert_eq!(
            record_identity(&json!({"namespace":"ns","service_account":"bad name","uid":"u"}))
                .unwrap_err()
                .code,
            401
        );
        assert_eq!(
            record_identity(&json!({"namespace":"ns","service_account":"sa"}))
                .unwrap_err()
                .code,
            401
        );
        let identity =
            record_identity(&json!({"namespace":"ns","service_account":"sa","uid":"u"})).unwrap();
        assert_eq!(identity.namespace, "ns");
        assert!(user_identity(&identity).name.contains("ns:sa"));
    }
    /// # Panics
    /// Panics when node-bound Pod lookup accepts missing Pods or returns the wrong object.
    #[tokio::test]
    async fn node_bound_pod_reads_the_referenced_pod() {
        let store: Arc<dyn Storage> = Arc::new(SqliteStore::open(":memory:").await.unwrap());
        let pod = json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a","namespace":"team-a","uid":"uid-1"},"spec":{"nodeName":"node-a","containers":[{"name":"web","image":"x"}]}});
        store
            .create(stored_object("/registry/pods/team-a/pod-a", &pod))
            .await
            .unwrap();
        let api = crate::Api::new(store).await.unwrap();
        let bound = Bound {
            kind: "Pod".into(),
            name: "pod-a".into(),
            uid: "uid-1".into(),
        };
        let found = node_bound_pod(&api, "team-a", &bound).await.unwrap();
        assert_eq!(
            found.pointer("/metadata/uid").and_then(Value::as_str),
            Some("uid-1")
        );
        let missing = Bound {
            name: "missing".into(),
            ..bound
        };
        assert_eq!(
            node_bound_pod(&api, "team-a", &missing)
                .await
                .unwrap_err()
                .code,
            403
        );
    }
    /// # Panics
    /// Panics when empty SA UIDs, cache clear, expiration parsing or bound fields fail.
    #[test]
    fn cache_change_clear_expiration_and_bound_fields_cover_edges() {
        let cache = ServiceAccountCache::default();
        let key = crate::key("/registry/serviceaccounts/team-a/default".into()).unwrap();
        assert!(cache.apply_local(
            &key,
            Some(&json!({"metadata":{"name":"default","namespace":"team-a","uid":""}}))
        ));
        assert_eq!(cache.cached("team-a", "default"), None);
        assert!(cache.apply_local(
            &key,
            Some(&json!({"metadata":{"name":"default","namespace":"team-a","uid":"uid-1"}}))
        ));
        assert_eq!(cache.cached("team-a", "default"), Some("uid-1".into()));
        cache.clear();
        assert_eq!(cache.cached("team-a", "default"), None);
        assert_eq!(
            parse_expiration(&json!({"expirationSeconds":"600"}))
                .unwrap_err()
                .code,
            422
        );
        assert!(validate_bound_fields(&json!({"extra":1})).is_err());
        assert!(validate_bound_fields(&json!({"kind":"Pod"})).is_ok());
    }

    /// # Panics
    /// Panics when token authorization accepts a principal with no serviceaccount permission.
    #[tokio::test]
    async fn authorize_token_denies_unprivileged_user() {
        let store: Arc<dyn Storage> = Arc::new(SqliteStore::open(":memory:").await.unwrap());
        let api = crate::Api::new(store).await.unwrap();
        let user = User {
            name: "nobody".into(),
            groups: vec!["system:authenticated".into()],
        };
        let error = authorize_token(
            &api,
            &user,
            &target(Some("team-a"), Some("default")),
            &query(&[]),
            "POST",
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, 403);
    }
}
