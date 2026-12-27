//! Native agent enrollment. This API is the only owner of enrollment registry
//! records; the supervisor and kubelet never receive registry access.
use crate::{key, Api, Failure, Result};
use axum::{
    body::{to_bytes, Body},
    http::Request,
    response::{IntoResponse, Response},
    Json,
};
use h3s_api::{JoinRequest, JoinResponse};
use h3s_auth::bootstrap::{digest, matches, valid_password};
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::Duration};

pub struct Bootstrap {
    pki: Arc<h3s_certs::ClusterPki>,
    token_hash: [u8; 32],
    slots: Arc<tokio::sync::Semaphore>,
    pub kubelet_client: Arc<rustls::ClientConfig>,
}
impl Bootstrap {
    /// # Errors
    /// Returns an error when the operation or validation fails.
    pub fn new(pki: Arc<h3s_certs::ClusterPki>, token: &str) -> h3s_certs::Result<Self> {
        let identity = pki.issue_client(h3s_api::KUBELET_CLIENT_ID, None)?;
        let kubelet_client = Arc::new(pki.client_config(Some(&identity))?);
        Ok(Self {
            pki,
            token_hash: digest(token),
            slots: Arc::new(tokio::sync::Semaphore::new(4)),
            kubelet_client,
        })
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    version: u32,
    password_hash: [u8; 32],
}
fn invalid() -> Failure {
    Failure::new(401, "Unauthorized", "invalid agent enrollment credentials")
}

/// Re-read a concurrently created enrollment record and verify its password.
///
/// # Errors
/// Returns 409, 500 or 401 when the record is unavailable, malformed or carries a different password.
async fn existing_registration(
    store: &Arc<dyn h3s_storage::Storage>,
    registry_key: &h3s_storage::StoreKey,
    password: &str,
) -> Result<()> {
    let previous = store
        .get(registry_key)
        .await?
        .ok_or_else(|| Failure::new(409, "Conflict", "enrollment was concurrently changed"))?;
    let record: Registration = serde_json::from_slice(&previous.value).map_err(|err| {
        Failure::new(
            500,
            "InternalError",
            format!("invalid enrollment record: {err}"),
        )
    })?;
    if record.version != 1 {
        return Err(Failure::new(
            500,
            "InternalError",
            "unsupported enrollment record",
        ));
    }
    if !matches(&record.password_hash, password) {
        return Err(invalid());
    }
    Ok(())
}

/// Create an enrollment record or verify the winner of a concurrent create.
///
/// # Errors
/// Returns storage or validation failures; an already-created record must match the password.
///
/// # Panics
/// Panics only if the fixed enrollment registration record cannot serialize.
async fn create_registration(
    store: &Arc<dyn h3s_storage::Storage>,
    registry_key: h3s_storage::StoreKey,
    password: &str,
) -> Result<bool> {
    let record = Registration {
        version: 1,
        password_hash: digest(password),
    };
    let object = h3s_storage::StoredObject {
        key: registry_key.clone(),
        value: serde_json::to_vec(&record).expect("enrollment registration serializes"),
        revision: 0,
    };
    match store.create(object).await {
        Ok(_) => Ok(true),
        Err(h3s_storage::Error::AlreadyExists(_)) => {
            existing_registration(store, &registry_key, password).await?;
            Ok(false)
        }
        Err(error) => Err(error.into()),
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn join_token(request: &Request<Body>, state: &Bootstrap) -> Result<()> {
    let mut headers = request.headers().get_all("authorization").iter();
    let token = headers
        .next()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or_else(invalid)?;
    if headers.next().is_some() || !matches(&state.token_hash, token) {
        return Err(invalid());
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn join_http(request: &Request<Body>, state: &Bootstrap) -> Result<()> {
    if request.method() != "POST" {
        return Err(Failure::new(
            405,
            "MethodNotAllowed",
            "agent enrollment requires POST",
        ));
    }
    if request.uri().query().is_some() {
        return Err(Failure::new(
            400,
            "BadRequest",
            "enrollment does not accept query parameters",
        ));
    }
    join_token(request, state)?;
    if request
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        != Some("application/json")
    {
        return Err(Failure::new(
            415,
            "UnsupportedMediaType",
            "enrollment requires application/json",
        ));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_join(values: &JoinRequest) -> Result<()> {
    if !h3s_api::valid_node_name(&values.node_name)
        || !valid_password(&values.password)
        || values.csr_pem.len() > 8192
    {
        return Err(Failure::new(
            400,
            "BadRequest",
            "invalid node name, password format or CSR size",
        ));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn read_join(request: Request<Body>) -> Result<JoinRequest> {
    let bytes = tokio::time::timeout(
        Duration::from_secs(10),
        to_bytes(request.into_body(), 16 * 1024),
    )
    .await
    .map_err(|_| Failure::new(408, "Timeout", "enrollment body timed out"))?
    .map_err(|_| {
        Failure::new(
            413,
            "RequestEntityTooLarge",
            "enrollment body exceeds limit",
        )
    })?;
    let joined: JoinRequest = serde_json::from_slice(&bytes)
        .map_err(|_| Failure::new(400, "BadRequest", "invalid enrollment request"))?;
    validate_join(&joined)?;
    Ok(joined)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn verify_existing_password(previous: &h3s_storage::StoredObject, password: &str) -> Result<()> {
    let record: Registration = serde_json::from_slice(&previous.value).map_err(|error| {
        Failure::new(
            500,
            "InternalError",
            format!("invalid enrollment record: {error}"),
        )
    })?;
    if record.version != 1 {
        return Err(Failure::new(
            500,
            "InternalError",
            "unsupported enrollment record",
        ));
    }
    if !matches(&record.password_hash, password) {
        return Err(invalid());
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn ensure_unenrolled_node(api: &Api, node: &str) -> Result<()> {
    let exists = api
        .store
        .get(&key(format!("/registry/nodes/{node}"))?)
        .await?
        .is_some();
    if exists {
        return Err(Failure::new(
            409,
            "Conflict",
            "node exists without an enrollment record; administrator recovery is required",
        ));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn check_join_identity(
    api: &Api,
    registry_key: &h3s_storage::StoreKey,
    joined: &JoinRequest,
) -> Result<bool> {
    let Some(previous) = api.store.get(registry_key).await? else {
        ensure_unenrolled_node(api, &joined.node_name).await?;
        return Ok(true);
    };
    verify_existing_password(&previous, &joined.password)?;
    Ok(false)
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn sign_join(state: &Bootstrap, node: String, csr: String) -> Result<String> {
    let pki = state.pki.clone();
    tokio::task::spawn_blocking(move || pki.sign_node_csr(&node, &csr))
        .await
        .map_err(|_| Failure::new(500, "InternalError", "enrollment signer unavailable"))?
        .map_err(|error| Failure::new(400, "BadRequest", format!("invalid node CSR: {error}")))
}

fn join_response(created: bool, certificate_pem: String) -> Response {
    (
        if created {
            axum::http::StatusCode::CREATED
        } else {
            axum::http::StatusCode::OK
        },
        [("cache-control", "no-store")],
        Json(JoinResponse { certificate_pem }),
    )
        .into_response()
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn prepare_join(
    request: Request<Body>,
    state: &Bootstrap,
) -> Result<(tokio::sync::OwnedSemaphorePermit, JoinRequest)> {
    join_http(&request, state)?;
    let permit = Arc::clone(&state.slots)
        .try_acquire_owned()
        .map_err(|error| {
            Failure::new(
                429,
                "TooManyRequests",
                format!("enrollment capacity reached: {error}"),
            )
        })?;
    let joined = read_join(request).await?;
    Ok((permit, joined))
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn finish_registration(
    api: &Api,
    registry_key: h3s_storage::StoreKey,
    joined: &JoinRequest,
    create: bool,
) -> Result<bool> {
    if !create {
        return Ok(false);
    }
    create_registration(&api.store, registry_key, &joined.password).await
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn join_locked(api: &Api, state: &Bootstrap, joined: JoinRequest) -> Result<Response> {
    let registry_key = key(format!(
        "/registry/h3s-node-identities/{}",
        joined.node_name
    ))?;
    let create = check_join_identity(api, &registry_key, &joined).await?;
    let certificate_pem =
        sign_join(state, joined.node_name.clone(), joined.csr_pem.clone()).await?;
    let created = finish_registration(api, registry_key, &joined, create).await?;
    Ok(join_response(created, certificate_pem))
}

/// # Errors
/// Returns an error when the operation or validation fails.
pub async fn join(api: &Api, request: Request<Body>) -> Result<Response> {
    let state = api
        .bootstrap
        .as_ref()
        .ok_or_else(|| Failure::new(404, "NotFound", "agent enrollment is not configured"))?;
    let (_permit, joined) = prepare_join(request, state).await?;
    let _guard = api.admission_writes.lock().await;
    join_locked(api, state, joined).await
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// The cluster CA an agent needs before it can verify any other call. This is
/// public material: it is the trust anchor every client already holds, and
/// fetching it is the first step of enrollment, so the request carries no
/// credential. Everything an agent does with it still requires the join token.
pub async fn cacerts(api: &Api, request: Request<Body>) -> Result<Response> {
    let state = api
        .bootstrap
        .as_ref()
        .ok_or_else(|| Failure::new(404, "NotFound", "native enrollment is not configured"))?;
    if request.method() != "GET" {
        return Err(Failure::new(
            405,
            "MethodNotAllowed",
            "the cluster CA requires GET",
        ));
    }
    if request.uri().query().is_some() {
        return Err(Failure::new(
            400,
            "BadRequest",
            "the cluster CA does not accept query parameters",
        ));
    }
    Ok((
        [
            ("content-type", "application/x-pem-file"),
            ("cache-control", "no-store"),
        ],
        state.pki.ca_pem().to_owned(),
    )
        .into_response())
}

/// # Errors
/// Returns `400` when the serving request JSON or CSR exceeds limits.
async fn parse_serving_request(request: Request<Body>) -> Result<h3s_api::ServingRequest> {
    require_json_post(&request, "kubelet certificate")?;
    let bytes = read_json_body(request).await?;
    let csr: h3s_api::ServingRequest = serde_json::from_slice(&bytes).map_err(|error| {
        Failure::new(
            400,
            "BadRequest",
            format!("invalid serving certificate request: {error}"),
        )
    })?;
    if csr.csr_pem.len() > 8192 {
        return Err(Failure::new(400, "BadRequest", "CSR exceeds limit"));
    }
    Ok(csr)
}

/// # Errors
/// Returns `500` if the signer task fails or `400` if the kubelet CSR is invalid.
async fn sign_serving_cert(
    pki: Arc<h3s_certs::ClusterPki>,
    node: String,
    csr_pem: String,
) -> Result<Response> {
    let certificate_pem =
        tokio::task::spawn_blocking(move || pki.sign_kubelet_csr(&node, &csr_pem))
            .await
            .map_err(|error| {
                Failure::new(500, "InternalError", format!("signer unavailable: {error}"))
            })?
            .map_err(|error| {
                Failure::new(400, "BadRequest", format!("invalid kubelet CSR: {error}"))
            })?;
    Ok((
        [("cache-control", "no-store")],
        Json(h3s_api::ServingResponse { certificate_pem }),
    )
        .into_response())
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// Only an existing native node may request its own dedicated serving identity.
pub async fn serving(api: &Api, user: &h3s_auth::User, request: Request<Body>) -> Result<Response> {
    let node = require_node_caller(user, "kubelet certificate")?;
    let state = require_bootstrap(api)?;
    let _slot = acquire_signer_slot(state)?;
    let csr = parse_serving_request(request).await?;
    require_registered_node(api, node).await?;
    sign_serving_cert(Arc::clone(&state.pki), node.to_owned(), csr.csr_pem).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RenewRequest {
    csr_pem: String,
    #[serde(default)]
    node_name: Option<String>,
}

/// # Errors
pub(crate) fn require_node_caller<'a>(user: &'a h3s_auth::User, label: &str) -> Result<&'a str> {
    user.node_name()
        .filter(|n| h3s_api::valid_node_name(n))
        .ok_or_else(|| {
            Failure::new(
                403,
                "Forbidden",
                format!("{label} requires a native node identity"),
            )
        })
}

/// # Errors
fn require_json_post(request: &Request<Body>, label: &str) -> Result<()> {
    if request.method() != "POST" || request.uri().query().is_some() {
        return Err(Failure::new(
            400,
            "BadRequest",
            format!("{label} requires POST without query"),
        ));
    }
    let content_type = request
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok());
    if content_type != Some("application/json") {
        return Err(Failure::new(415, "UnsupportedMediaType", "JSON required"));
    }
    Ok(())
}

/// # Errors
async fn read_json_body(request: Request<Body>) -> Result<axum::body::Bytes> {
    tokio::time::timeout(
        Duration::from_secs(10),
        to_bytes(request.into_body(), 16 * 1024),
    )
    .await
    .map_err(|error| {
        Failure::new(
            408,
            "Timeout",
            format!("certificate body timed out: {error}"),
        )
    })?
    .map_err(|error| {
        Failure::new(
            413,
            "RequestEntityTooLarge",
            format!("certificate body exceeds limit: {error}"),
        )
    })
}

/// # Errors
async fn require_registered_node(api: &Api, node: &str) -> Result<()> {
    let _guard = api.admission_writes.lock().await;
    for path in [
        format!("/registry/nodes/{node}"),
        format!("/registry/h3s-node-identities/{node}"),
    ] {
        if api.store.get(&key(path)?).await?.is_none() {
            return Err(Failure::new(
                403,
                "Forbidden",
                "registered native node required",
            ));
        }
    }
    Ok(())
}

/// # Errors
fn acquire_signer_slot(state: &Bootstrap) -> Result<tokio::sync::SemaphorePermit<'_>> {
    state.slots.try_acquire().map_err(|error| {
        Failure::new(
            429,
            "TooManyRequests",
            format!("certificate signer capacity reached: {error}"),
        )
    })
}

/// # Errors
async fn parse_renew_request(node: &str, request: Request<Body>) -> Result<RenewRequest> {
    require_json_post(&request, "node renewal")?;
    let bytes = read_json_body(request).await?;
    let req: RenewRequest = serde_json::from_slice(&bytes).map_err(|error| {
        Failure::new(
            400,
            "BadRequest",
            format!("invalid renewal certificate request: {error}"),
        )
    })?;
    check_renew_request(node, &req)?;
    Ok(req)
}

/// # Errors
async fn sign_renewed_node_cert(
    pki: Arc<h3s_certs::ClusterPki>,
    node: String,
    csr_pem: String,
) -> Result<Response> {
    let certificate_pem = tokio::task::spawn_blocking(move || pki.sign_node_csr(&node, &csr_pem))
        .await
        .map_err(|error| {
            Failure::new(500, "InternalError", format!("signer unavailable: {error}"))
        })?
        .map_err(|error| Failure::new(400, "BadRequest", format!("invalid node CSR: {error}")))?;
    Ok((
        [("cache-control", "no-store")],
        Json(h3s_api::ServingResponse { certificate_pem }),
    )
        .into_response())
}

/// # Errors
fn require_bootstrap(api: &Api) -> Result<&Bootstrap> {
    api.bootstrap
        .as_deref()
        .ok_or_else(|| Failure::new(404, "NotFound", "native bootstrap is not configured"))
}

/// Renew an authenticated, enrolled native node's client certificate without a join token.
///
/// # Errors
/// Returns `403` for non-node, cross-node, or unregistered callers and `400`/`415`/`429`
/// for malformed, oversized, non-JSON, or capacity-limited requests.
pub(crate) async fn renew(
    api: &Api,
    user: &h3s_auth::User,
    request: Request<Body>,
) -> Result<Response> {
    let node = require_node_caller(user, "node renewal")?;
    let state = require_bootstrap(api)?;
    let _slot = acquire_signer_slot(state)?;
    let req = parse_renew_request(node, request).await?;
    require_registered_node(api, node).await?;
    sign_renewed_node_cert(Arc::clone(&state.pki), node.to_owned(), req.csr_pem).await
}

/// # Errors
fn check_renew_request(auth_node: &str, req: &RenewRequest) -> Result<()> {
    if req
        .node_name
        .as_deref()
        .is_some_and(|target| target != auth_node)
    {
        return Err(Failure::new(
            403,
            "Forbidden",
            "node identity may only renew itself",
        ));
    }
    if req.csr_pem.len() > 8192 {
        return Err(Failure::new(400, "BadRequest", "CSR exceeds limit"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stored;

    /// Cover create, duplicate-password verification and mismatched password rejection.
    ///
    /// # Panics
    ///
    /// Panics when the fixture store or enrollment record cannot be prepared.
    #[tokio::test]
    async fn create_registration_handles_existing_record_and_password_match() {
        let store: Arc<dyn h3s_storage::Storage> =
            Arc::new(h3s_storage::SqliteStore::open(":memory:").await.unwrap());
        let registry_key = key("/registry/h3s-node-identities/worker".into()).unwrap();
        assert!(matches!(
            create_registration(&store, registry_key.clone(), "password").await,
            Ok(true)
        ));
        assert!(matches!(
            create_registration(&store, registry_key.clone(), "password").await,
            Ok(false)
        ));
        let mismatch = create_registration(&store, registry_key, "other").await;
        assert_eq!(mismatch.unwrap_err().code, 401);
    }

    /// Cover missing, corrupt, unsupported and mismatched enrollment records.
    ///
    /// # Panics
    ///
    /// Panics when the fixture store or enrollment records cannot be prepared.
    #[tokio::test]
    async fn existing_registration_rejects_missing_corrupt_version_and_password() {
        let store: Arc<dyn h3s_storage::Storage> =
            Arc::new(h3s_storage::SqliteStore::open(":memory:").await.unwrap());
        let missing = key("/registry/h3s-node-identities/missing".into()).unwrap();
        let error = existing_registration(&store, &missing, "password").await;
        assert_eq!(error.unwrap_err().code, 409);
        let corrupt = key("/registry/h3s-node-identities/corrupt".into()).unwrap();
        let bad = stored(corrupt.clone(), &serde_json::json!({"wrong": true})).unwrap();
        store.create(bad).await.unwrap();
        let error = existing_registration(&store, &corrupt, "password").await;
        assert_eq!(error.unwrap_err().code, 500);
        let version = key("/registry/h3s-node-identities/version".into()).unwrap();
        let record = serde_json::to_value(Registration {
            version: 2,
            password_hash: digest("password"),
        })
        .unwrap();
        store
            .create(stored(version.clone(), &record).unwrap())
            .await
            .unwrap();
        let error = existing_registration(&store, &version, "password").await;
        assert_eq!(error.unwrap_err().code, 500);
        let mismatch = key("/registry/h3s-node-identities/mismatch".into()).unwrap();
        let record = serde_json::to_value(Registration {
            version: 1,
            password_hash: digest("password"),
        })
        .unwrap();
        store
            .create(stored(mismatch.clone(), &record).unwrap())
            .await
            .unwrap();
        let error = existing_registration(&store, &mismatch, "wrong").await;
        assert_eq!(error.unwrap_err().code, 401);
        assert!(existing_registration(&store, &mismatch, "password")
            .await
            .is_ok());
    }
    /// # Panics
    /// Panics when a precondition or fixture check fails.
    fn test_bootstrap() -> (tempfile::TempDir, Bootstrap) {
        let dir = tempfile::tempdir().unwrap();
        let pki = Arc::new(
            h3s_certs::ClusterPki::open_or_create(&dir.path().join("tls"), &["localhost".into()])
                .unwrap(),
        );
        let state = Bootstrap::new(pki, "join-token-for-tests").unwrap();
        (dir, state)
    }

    /// # Panics
    /// Panics when a precondition or fixture check fails.
    fn join_request(
        method: &str,
        uri: &str,
        token: Option<&str>,
        content_type: Option<&str>,
    ) -> Request<Body> {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        if let Some(content_type) = content_type {
            builder = builder.header("content-type", content_type);
        }
        builder.body(Body::empty()).unwrap()
    }

    /// # Panics
    /// Panics when enrollment HTTP validation accepts a malformed request.
    #[test]
    fn join_http_and_body_validation_cover_http_failures() {
        let (_dir, state) = test_bootstrap();
        assert!(join_http(
            &join_request(
                "POST",
                "/v1-h3s/join",
                Some("join-token-for-tests"),
                Some("application/json")
            ),
            &state
        )
        .is_ok());
        assert_eq!(
            join_http(
                &join_request(
                    "GET",
                    "/v1-h3s/join",
                    Some("join-token-for-tests"),
                    Some("application/json")
                ),
                &state
            )
            .unwrap_err()
            .code,
            405
        );
        assert_eq!(
            join_http(
                &join_request(
                    "POST",
                    "/v1-h3s/join?x=1",
                    Some("join-token-for-tests"),
                    Some("application/json")
                ),
                &state
            )
            .unwrap_err()
            .code,
            400
        );
        assert_eq!(
            join_http(
                &join_request("POST", "/v1-h3s/join", None, Some("application/json")),
                &state
            )
            .unwrap_err()
            .code,
            401
        );
        assert_eq!(
            join_http(
                &join_request(
                    "POST",
                    "/v1-h3s/join",
                    Some("wrong"),
                    Some("application/json")
                ),
                &state
            )
            .unwrap_err()
            .code,
            401
        );
        assert_eq!(
            join_http(
                &join_request(
                    "POST",
                    "/v1-h3s/join",
                    Some("join-token-for-tests"),
                    Some("text/plain")
                ),
                &state
            )
            .unwrap_err()
            .code,
            415
        );
        assert_eq!(
            validate_join(&JoinRequest {
                node_name: "bad name".into(),
                password: "x".into(),
                csr_pem: String::new()
            })
            .unwrap_err()
            .code,
            400
        );
        assert!(validate_join(&JoinRequest {
            node_name: "worker".into(),
            password: "bad".into(),
            csr_pem: String::new()
        })
        .is_err());
        assert!(validate_join(&JoinRequest {
            node_name: "worker".into(),
            password: "a".repeat(64),
            csr_pem: "x".repeat(8193)
        })
        .is_err());
        assert!(validate_join(&JoinRequest {
            node_name: "worker".into(),
            password: "a".repeat(64),
            csr_pem: "x".repeat(8192)
        })
        .is_ok());
    }

    /// # Panics
    /// Panics when malformed enrollment bodies are not rejected with 400.
    #[tokio::test]
    async fn read_join_rejects_invalid_json() {
        let request = Request::builder()
            .method("POST")
            .uri("/")
            .body(Body::from("not-json"))
            .unwrap();
        assert_eq!(read_join(request).await.err().unwrap().code, 400);
    }
    /// # Panics
    /// Panics when renewal request validation misses method, query, size, or CSR bounds.
    #[tokio::test]
    async fn renew_validators_enforce_method_query_and_body_bounds() {
        let get_req = Request::builder()
            .method("GET")
            .uri("/v1-h3s/renew")
            .header("content-type", "application/json")
            .body(Body::empty())
            .expect("get req");
        assert!(
            require_json_post(&get_req, "renew").is_err(),
            "GET rejected"
        );
        let query_req = Request::builder()
            .method("POST")
            .uri("/v1-h3s/renew?x=1")
            .header("content-type", "application/json")
            .body(Body::empty())
            .expect("query req");
        assert!(
            require_json_post(&query_req, "renew").is_err(),
            "query rejected"
        );
        let body_req = Request::builder()
            .method("POST")
            .uri("/v1-h3s/renew")
            .header("content-type", "application/json")
            .body(Body::from(vec![b'x'; 2048]))
            .expect("body req");
        assert_eq!(
            read_json_body(body_req).await.expect("2 KiB fits").len(),
            2048,
            "2 KiB fits 16 KiB limit"
        );
    }
    /// # Panics
    /// Panics when renewal CSR size limits accept oversized input or reject the boundary.
    #[test]
    fn renew_request_checks_exact_csr_limit() {
        let at_limit = RenewRequest {
            csr_pem: "a".repeat(8192),
            node_name: None,
        };
        assert!(check_renew_request("w1", &at_limit).is_ok(), "8192 CSR ok");
        let over_limit = RenewRequest {
            csr_pem: "a".repeat(8193),
            node_name: None,
        };
        assert!(
            check_renew_request("w1", &over_limit).is_err(),
            "8193 CSR rejected"
        );
    }

    /// Verify `parse_serving_request` accepts an 8192-byte CSR and rejects 8193 bytes.
    ///
    /// # Panics
    ///
    /// Panics if the HTTP request fixture cannot be constructed.
    #[tokio::test]
    async fn parse_serving_request_enforces_exact_csr_limit() {
        let req_for = |len: usize| {
            let body = serde_json::json!({"csr_pem": "a".repeat(len)}).to_string();
            Request::builder()
                .method("POST")
                .uri("/v1-h3s/serving")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap()
        };
        assert!(
            parse_serving_request(req_for(8192)).await.is_ok(),
            "8192 ok"
        );
        assert_eq!(
            parse_serving_request(req_for(8193))
                .await
                .err()
                .map(|f| f.code),
            Some(400),
            "8193 rejected"
        );
    }
}
