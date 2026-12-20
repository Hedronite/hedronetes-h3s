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
    slots: tokio::sync::Semaphore,
    pub kubelet_client: Arc<rustls::ClientConfig>,
}
impl Bootstrap {
    pub fn new(pki: Arc<h3s_certs::ClusterPki>, token: &str) -> h3s_certs::Result<Self> {
        let identity = pki.issue_client(h3s_api::KUBELET_CLIENT_ID, None)?;
        let kubelet_client = Arc::new(pki.client_config(Some(&identity))?);
        Ok(Self {
            pki,
            token_hash: digest(token),
            slots: tokio::sync::Semaphore::new(4),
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

pub async fn join(api: &Api, request: Request<Body>) -> Result<Response> {
    let state = api
        .bootstrap
        .as_ref()
        .ok_or_else(|| Failure::new(404, "NotFound", "agent enrollment is not configured"))?;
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
    let mut headers = request.headers().get_all("authorization").iter();
    let token = headers
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(invalid)?;
    if headers.next().is_some() || !matches(&state.token_hash, token) {
        return Err(invalid());
    }
    if request
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        != Some("application/json")
    {
        return Err(Failure::new(
            415,
            "UnsupportedMediaType",
            "enrollment requires application/json",
        ));
    }
    let _permit = state
        .slots
        .try_acquire()
        .map_err(|_| Failure::new(429, "TooManyRequests", "enrollment capacity reached"))?;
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
    if !h3s_api::valid_node_name(&joined.node_name)
        || !valid_password(&joined.password)
        || joined.csr_pem.len() > 8192
    {
        return Err(Failure::new(
            400,
            "BadRequest",
            "invalid node name, password format or CSR size",
        ));
    }
    let _guard = api.admission_writes.lock().await;
    let registry_key = key(format!(
        "/registry/h3s-node-identities/{}",
        joined.node_name
    ))?;
    let previous = api.store.get(&registry_key).await?;
    if let Some(previous) = &previous {
        let record: Registration = serde_json::from_slice(&previous.value)
            .map_err(|_| Failure::new(500, "InternalError", "invalid enrollment record"))?;
        if record.version != 1 {
            return Err(Failure::new(
                500,
                "InternalError",
                "unsupported enrollment record",
            ));
        }
        if !matches(&record.password_hash, &joined.password) {
            return Err(invalid());
        }
    } else if api
        .store
        .get(&key(format!("/registry/nodes/{}", joined.node_name))?)
        .await?
        .is_some()
    {
        return Err(Failure::new(
            409,
            "Conflict",
            "node exists without an enrollment record; administrator recovery is required",
        ));
    }
    let pki = state.pki.clone();
    let node = joined.node_name;
    let csr = joined.csr_pem;
    let certificate_pem = tokio::task::spawn_blocking(move || pki.sign_node_csr(&node, &csr))
        .await
        .map_err(|_| Failure::new(500, "InternalError", "enrollment signer unavailable"))?
        .map_err(|_| Failure::new(400, "BadRequest", "invalid node CSR"))?;
    let created = if previous.is_none() {
        create_registration(&api.store, registry_key, &joined.password).await?
    } else {
        false
    };
    Ok((
        if created {
            axum::http::StatusCode::CREATED
        } else {
            axum::http::StatusCode::OK
        },
        [("cache-control", "no-store")],
        Json(JoinResponse { certificate_pem }),
    )
        .into_response())
}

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

/// Only an existing native node may request its own dedicated serving identity.
pub async fn serving(api: &Api, user: &h3s_auth::User, request: Request<Body>) -> Result<Response> {
    let node = user
        .node_name()
        .filter(|n| h3s_api::valid_node_name(n))
        .ok_or_else(|| {
            Failure::new(
                403,
                "Forbidden",
                "kubelet certificate requires a native node identity",
            )
        })?;
    let state = api
        .bootstrap
        .as_ref()
        .ok_or_else(|| Failure::new(404, "NotFound", "native bootstrap is not configured"))?;
    if request.method() != "POST" || request.uri().query().is_some() {
        return Err(Failure::new(
            400,
            "BadRequest",
            "kubelet certificate requires POST without query",
        ));
    }
    if request
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        != Some("application/json")
    {
        return Err(Failure::new(415, "UnsupportedMediaType", "JSON required"));
    }
    let _slot = state.slots.try_acquire().map_err(|_| {
        Failure::new(
            429,
            "TooManyRequests",
            "certificate signer capacity reached",
        )
    })?;
    let bytes = tokio::time::timeout(
        Duration::from_secs(10),
        to_bytes(request.into_body(), 16 * 1024),
    )
    .await
    .map_err(|_| Failure::new(408, "Timeout", "certificate body timed out"))?
    .map_err(|_| {
        Failure::new(
            413,
            "RequestEntityTooLarge",
            "certificate body exceeds limit",
        )
    })?;
    let csr: h3s_api::ServingRequest = serde_json::from_slice(&bytes)
        .map_err(|_| Failure::new(400, "BadRequest", "invalid serving certificate request"))?;
    if csr.csr_pem.len() > 8192 {
        return Err(Failure::new(400, "BadRequest", "CSR exceeds limit"));
    }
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
    let pki = state.pki.clone();
    let node = node.to_owned();
    let certificate_pem =
        tokio::task::spawn_blocking(move || pki.sign_kubelet_csr(&node, &csr.csr_pem))
            .await
            .map_err(|_| Failure::new(500, "InternalError", "signer unavailable"))?
            .map_err(|_| Failure::new(400, "BadRequest", "invalid kubelet CSR"))?;
    Ok((
        [("cache-control", "no-store")],
        Json(h3s_api::ServingResponse { certificate_pem }),
    )
        .into_response())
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
}
