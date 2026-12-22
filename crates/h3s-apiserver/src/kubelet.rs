//! Authorization and verified application TLS precede private kubelet requests.
use crate::{bootstrap::Bootstrap, key, Api, Failure, Result};
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    response::{IntoResponse, Response},
};
use h3s_auth::{Request as AuthRequest, ResourceRequest, User};
use http_body_util::Empty;
use hyper_util::rt::TokioIo;
use std::sync::Arc;
use std::time::Duration;

pub fn route(path: &str) -> Option<(&str, &str)> {
    let (node, route) = path.strip_prefix("/api/v1/nodes/")?.split_once("/proxy/")?;
    (!node.is_empty() && !node.contains('/')).then_some((node, route))
}
struct Driver(tokio::task::JoinHandle<()>);
impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}
fn gateway(error: impl std::fmt::Display) -> Failure {
    Failure::new(
        502,
        "BadGateway",
        format!("verified kubelet request failed: {error}"),
    )
}

/// # Errors
/// Returns an error when the operation or validation fails.
pub async fn proxy(
    api: &Api,
    user: &User,
    node: &str,
    route: &str,
    request: Request<Body>,
) -> Result<Response> {
    let auth = AuthRequest::Resource(ResourceRequest {
        verb: "get",
        group: "",
        resource: "nodes",
        subresource: Some("proxy"),
        namespace: None,
        name: Some(node),
    });
    if !api.rbac_snapshot()?.allows(user, &auth) {
        return Err(Failure::new(403, "Forbidden", "node proxy access denied"));
    }
    if request.method() != "GET" {
        return Err(Failure::new(
            405,
            "MethodNotAllowed",
            "kubelet health proxy supports GET",
        ));
    }
    let query: Vec<(String, String)> =
        serde_urlencoded::from_str(request.uri().query().unwrap_or(""))
            .map_err(|_| Failure::new(400, "BadRequest", "invalid proxy query"))?;
    // Stock kubectl adds its request timeout even to --raw requests. Accept
    // that client hint, but keep our own 15-second cap and never forward it.
    if query.len() > 1 || query.iter().any(|(key, _)| key != "timeout") {
        return Err(Failure::new(
            400,
            "BadRequest",
            "kubelet health proxy accepts only the client timeout hint",
        ));
    }
    if !matches!(route, "healthz" | "readyz") {
        return Err(Failure::new(
            404,
            "NotFound",
            "kubelet endpoint is not implemented",
        ));
    }
    forward(api, node, "GET", route, &[], 4096).await
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn ensure_node(api: &Api, node: &str) -> Result<()> {
    if !h3s_api::valid_node_name(node)
        || api
            .store
            .get(&key(format!("/registry/nodes/{node}"))?)
            .await?
            .is_none()
    {
        return Err(Failure::new(404, "NotFound", "node does not exist"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn kubelet_path(route: &str, query: &[(String, String)]) -> Result<String> {
    if query.is_empty() {
        return Ok(format!("/{route}"));
    }
    Ok(format!(
        "/{route}?{}",
        serde_urlencoded::to_string(query).map_err(bad_query)?
    ))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn kubelet_request(method: &str, path: &str) -> Result<Request<Empty<axum::body::Bytes>>> {
    // Never forward caller Authorization, identity, cookies, Host or arbitrary paths.
    Request::builder()
        .method(method)
        .uri(path)
        .header("host", "kubelet")
        .header("connection", "close")
        .body(Empty::<axum::body::Bytes>::new())
        .map_err(gateway)
}

fn response_content_type<B>(response: &hyper::Response<B>) -> String {
    response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("text/plain; charset=utf-8")
        .to_owned()
}

const FAILURE_STATUSES: &[(u16, &str)] = &[
    (400, "BadRequest"),
    (404, "NotFound"),
    (405, "MethodNotAllowed"),
    (409, "Conflict"),
    (501, "NotImplemented"),
    (503, "ServiceUnavailable"),
];

fn failure_status(status: StatusCode) -> Option<(u16, &'static str)> {
    for (code, reason) in FAILURE_STATUSES {
        if status.as_u16() == *code {
            return Some((*code, reason));
        }
    }
    None
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn kubelet_response(
    route: &str,
    status: StatusCode,
    content_type: &str,
    bytes: axum::body::Bytes,
) -> Result<Response> {
    if status == StatusCode::OK {
        return Ok((
            status,
            [
                ("content-type", content_type),
                ("cache-control", "no-store"),
            ],
            bytes,
        )
            .into_response());
    }
    if matches!(route, "healthz" | "readyz") && status == StatusCode::SERVICE_UNAVAILABLE {
        return Ok((
            status,
            [
                ("content-type", "text/plain; charset=utf-8"),
                ("cache-control", "no-store"),
            ],
            bytes,
        )
            .into_response());
    }
    let message = String::from_utf8_lossy(&bytes).trim().to_string();
    let (code, reason) =
        failure_status(status).ok_or_else(|| gateway("invalid kubelet response status"))?;
    Err(Failure::new(
        code,
        reason,
        if message.is_empty() {
            "kubelet request failed".into()
        } else {
            message
        },
    ))
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn kubelet_tls(
    api: &Api,
    state: &Bootstrap,
    node: &str,
) -> Result<tokio_rustls::client::TlsStream<h3s_supervisor::TunnelStream>> {
    let stream = api.supervisor.open_kubelet(node).await.map_err(gateway)?;
    tokio_rustls::TlsConnector::from(Arc::clone(&state.kubelet_client))
        .connect(h3s_certs::kubelet_server_name(node), stream)
        .await
        .map_err(gateway)
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn send_kubelet_request(
    api: &Api,
    state: &Bootstrap,
    node: &str,
    method: &str,
    path: &str,
) -> Result<(hyper::Response<hyper::body::Incoming>, Driver)> {
    let tls = kubelet_tls(api, state, node).await?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .map_err(gateway)?;
    let driver = Driver(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let outgoing = kubelet_request(method, path)?;
    let response = sender.send_request(outgoing).await.map_err(gateway)?;
    Ok((response, driver))
}

/// # Errors
/// Returns an error when the operation or validation fails.
struct KubeletCall<'a> {
    node: &'a str,
    method: &'a str,
    route: &'a str,
    path: &'a str,
    max_bytes: usize,
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn kubelet_exchange(
    api: &Api,
    state: &Bootstrap,
    call: &KubeletCall<'_>,
) -> Result<Response> {
    let (response, _driver) =
        send_kubelet_request(api, state, call.node, call.method, call.path).await?;
    let status = response.status();
    let content_type = response_content_type(&response);
    let bytes = to_bytes(Body::new(response.into_body()), call.max_bytes)
        .await
        .map_err(gateway)?;
    kubelet_response(call.route, status, &content_type, bytes)
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// Node-authenticated kubelet call using the API's kubelet client, not the
/// caller's identity. Used for pods/log and pods/exec after those RBAC checks.
pub async fn forward(
    api: &Api,
    node: &str,
    method: &str,
    route: &str,
    query: &[(String, String)],
    max_bytes: usize,
) -> Result<Response> {
    ensure_node(api, node).await?;
    let state = api
        .bootstrap
        .as_ref()
        .ok_or_else(|| gateway("bootstrap kubelet client unavailable"))?;
    let path = kubelet_path(route, query)?;
    let call = KubeletCall {
        node,
        method,
        route,
        path: &path,
        max_bytes,
    };
    let result =
        tokio::time::timeout(Duration::from_secs(30), kubelet_exchange(api, state, &call)).await;
    match result {
        Ok(response) => response,
        Err(_) => Err(Failure::new(504, "Timeout", "kubelet request timed out")),
    }
}
fn bad_query(error: impl std::fmt::Display) -> Failure {
    Failure::new(400, "BadRequest", format!("invalid kubelet query: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics when kubelet response mapping or status lookup diverges from the proxy contract.
    #[test]
    fn kubelet_response_mapping_covers_known_and_unknown_statuses() {
        for (status, expected) in [
            (StatusCode::BAD_REQUEST, Some((400, "BadRequest"))),
            (StatusCode::NOT_FOUND, Some((404, "NotFound"))),
            (
                StatusCode::METHOD_NOT_ALLOWED,
                Some((405, "MethodNotAllowed")),
            ),
            (StatusCode::CONFLICT, Some((409, "Conflict"))),
            (StatusCode::NOT_IMPLEMENTED, Some((501, "NotImplemented"))),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Some((503, "ServiceUnavailable")),
            ),
            (StatusCode::IM_A_TEAPOT, None),
        ] {
            assert_eq!(failure_status(status), expected, "{status}");
        }
        let ok = kubelet_response("healthz", StatusCode::OK, "text/plain", "ok".into()).unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        let health = kubelet_response(
            "healthz",
            StatusCode::SERVICE_UNAVAILABLE,
            "text/plain",
            "down".into(),
        )
        .unwrap();
        assert_eq!(health.status(), StatusCode::SERVICE_UNAVAILABLE);
        let error = kubelet_response(
            "other",
            StatusCode::NOT_FOUND,
            "text/plain",
            "missing".into(),
        )
        .unwrap_err();
        assert_eq!(error.code, 404);
        assert_eq!(error.message, "missing");
        let empty =
            kubelet_response("other", StatusCode::CONFLICT, "text/plain", "".into()).unwrap_err();
        assert_eq!(empty.message, "kubelet request failed");
        let unknown =
            kubelet_response("other", StatusCode::IM_A_TEAPOT, "text/plain", "tea".into())
                .unwrap_err();
        assert_eq!(unknown.code, 502);
        assert_eq!(kubelet_path("healthz", &[]).unwrap(), "/healthz");
        assert_eq!(
            kubelet_path("exec", &[("a".into(), "b".into())]).unwrap(),
            "/exec?a=b"
        );
        assert!(kubelet_path("exec", &[("a".into(), "b".into())])
            .unwrap()
            .contains("a=b"));
        assert!(kubelet_request("GET", "/healthz").is_ok());
        assert!(route("/api/v1/nodes/node-a/proxy/healthz").is_some());
        assert!(route("/api/v1/nodes//proxy/healthz").is_none());
    }
    /// # Panics
    /// Panics when content-type fallback or route status mapping diverges.
    #[test]
    fn content_type_fallback_and_route_status_edges_cover_boundaries() {
        let response = hyper::Response::builder()
            .header("content-type", "application/json")
            .body(())
            .unwrap();
        assert_eq!(response_content_type(&response), "application/json");
        let empty: hyper::Response<()> = hyper::Response::builder().body(()).unwrap();
        assert_eq!(response_content_type(&empty), "text/plain; charset=utf-8");
        assert_eq!(
            kubelet_response(
                "other",
                StatusCode::SERVICE_UNAVAILABLE,
                "text/plain",
                "down".into()
            )
            .unwrap_err()
            .code,
            503
        );
    }
}
