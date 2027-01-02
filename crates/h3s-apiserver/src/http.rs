//! The HTTP surface that is not a Kubernetes resource: path and query
//! parsing, bounded request bodies, health, discovery, OpenAPI and the node
//! CIDR ledger.
use crate::{authz, bad, node_cidrs, openapi, resources::RESOURCES, Api, Failure, Result};
use axum::{
    body::{to_bytes, Body, Bytes},
    http::{HeaderValue, Request, Uri},
    response::{IntoResponse, Response},
    Json,
};
use h3s_auth::User;
use serde_json::{json, Value};
use std::{collections::BTreeMap, sync::OnceLock, time::Duration};

/// # Errors
/// Returns an error when the operation or validation fails.
/// Decode each segment once, including colon-bearing RBAC names. Encoded
/// separators may not turn a name into a different resource/subresource.
pub(crate) fn path(uri: &Uri) -> Result<String> {
    let segments: Result<Vec<_>> = uri
        .path()
        .split('/')
        .map(|segment| {
            let decoded = percent_encoding::percent_decode_str(segment)
                .decode_utf8()
                .map_err(|_| bad("path must be UTF-8"))?;
            if decoded.contains(['/', '\\', '\0']) || matches!(decoded.as_ref(), "." | "..") {
                return Err(bad("invalid path segment"));
            }
            Ok(decoded.into_owned())
        })
        .collect();
    Ok(segments?.join("/"))
}

pub(crate) fn health(method: &str, path: &str) -> Option<Response> {
    if method != "GET" || !["/livez", "/readyz", "/version"].contains(&path) {
        return None;
    }
    Some(if path == "/version" {
        Json(json!({"major":"1","minor":"34","gitVersion":"v1.34.0+h3s","platform":format!("{}/{}",std::env::consts::OS,match std::env::consts::ARCH{"aarch64"=>"arm64","x86_64"=>"amd64",other=>other})})).into_response()
    } else {
        "ok\n".into_response()
    })
}

/// Query parameters; only `command` (exec) may repeat and keeps its order.
pub(crate) struct Query {
    pub params: BTreeMap<String, String>,
    pub commands: Vec<String>,
}
impl Query {
    /// # Errors
    /// Returns an error when the operation or validation fails.
    pub fn parse(uri: &Uri) -> Result<Self> {
        let pairs: Vec<(String, String)> = serde_urlencoded::from_str(uri.query().unwrap_or(""))
            .map_err(|_| bad("invalid query"))?;
        let mut params = BTreeMap::new();
        let mut commands = Vec::new();
        for (k, v) in pairs {
            if k == "command" {
                commands.push(v);
                continue;
            }
            if params.insert(k, v).is_some() {
                return Err(bad("duplicate query parameter"));
            }
        }
        Ok(Self { params, commands })
    }
    pub fn get(&self, name: &str) -> Option<&str> {
        self.params.get(name).map(String::as_str)
    }
    pub fn has(&self, name: &str) -> bool {
        self.params.contains_key(name)
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// Content type and the bounded body of a write.
pub(crate) async fn body(request: Request<Body>) -> Result<(String, Bytes)> {
    let content_type = request
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_owned();
    let bytes = tokio::time::timeout(
        Duration::from_secs(30),
        to_bytes(request.into_body(), 2 * 1024 * 1024),
    )
    .await
    .map_err(|_| Failure::new(408, "Timeout", "request body timed out"))?
    .map_err(|_| {
        Failure::new(
            413,
            "RequestEntityTooLarge",
            "request body exceeds limit or failed to read",
        )
    })?;
    Ok((content_type, bytes))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn read_only(method: &str, what: &'static str) -> Result<()> {
    if method != "GET" {
        return Err(Failure::new(405, "MethodNotAllowed", what));
    }
    Ok(())
}

/// Executes a classified non-resource route.
///
/// # Errors
/// Propagates validation, authorization, or backend errors.
async fn serve_non_resource(
    route: NonResourceRoute,
    api: &Api,
    user: &User,
    meta: (&str, &str, &Query, Option<&HeaderValue>),
) -> Result<Response> {
    let (method, path, query, accept) = meta;
    match route {
        NonResourceRoute::NodeCidrs => serve_node_cidrs(api, user, method, path, query).await,
        NonResourceRoute::Discovery(v) => serve_discovery(api, user, method, path, v).await,
        NonResourceRoute::OpenApi => serve_openapi(api, user, method, query, accept).await,
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// Node CIDR ledger, discovery and OpenAPI. `None` means the path is a
/// resource request.
/// # Errors
/// Returns an error when method, query, authz, or CIDR snapshot fails.
async fn serve_node_cidrs(
    api: &Api,
    user: &User,
    method: &str,
    path: &str,
    query: &Query,
) -> Result<Response> {
    read_only(method, "node CIDR ledger is read-only")?;
    // client-go appends its transport deadline as `timeout`, including to
    // kubectl --raw requests. It does not change snapshot semantics.
    validate_cidr_query(query)?;
    authz::non_resource(api, user, path, "node CIDR snapshot access denied").await?;
    let configured = require_node_cidrs(api)?;
    let snapshot = node_cidrs::snapshot(&api.store, configured).await?;
    Ok(Json(snapshot).into_response())
}

/// Ensures only the `timeout` parameter is present on CIDR snapshot reads.
///
/// # Errors
/// Returns `BadRequest` for any unrecognized query parameter.
fn validate_cidr_query(query: &Query) -> Result<()> {
    if query.params.keys().any(|key| key != "timeout") {
        return Err(bad(
            "node CIDR snapshot accepts only the client timeout parameter",
        ));
    }
    Ok(())
}

/// Returns the configured node CIDR allocator or 503 ServiceUnavailable.
///
/// # Errors
/// Returns `ServiceUnavailable` when node CIDR allocation is disabled.
fn require_node_cidrs(api: &Api) -> Result<&h3s_api::network::NodeCidrAllocations> {
    api.node_cidrs.as_ref().ok_or_else(|| {
        Failure::new(
            503,
            "ServiceUnavailable",
            "node CIDR allocation is not configured",
        )
    })
}

/// # Errors
/// Returns an error when method or authorization denies discovery access.
async fn serve_discovery(
    api: &Api,
    user: &User,
    method: &str,
    path: &str,
    value: Value,
) -> Result<Response> {
    read_only(method, "discovery is read-only")?;
    authz::non_resource(api, user, path, "discovery access denied").await?;
    Ok(Json(value).into_response())
}

/// # Errors
/// Returns an error when method, query, or authorization denies OpenAPI access.
async fn serve_openapi(
    api: &Api,
    user: &User,
    method: &str,
    query: &Query,
    accept: Option<&HeaderValue>,
) -> Result<Response> {
    read_only(method, "OpenAPI is read-only")?;
    if query
        .params
        .keys()
        .any(|key| !matches!(key.as_str(), "timeout" | "timeoutSeconds"))
    {
        return Err(bad("OpenAPI accepts only the client timeout parameter"));
    }
    authz::non_resource(api, user, "/openapi/v2", "OpenAPI access denied").await?;
    Ok(openapi::v2(accept))
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// Node CIDR ledger, discovery and OpenAPI. `None` means the path is a
/// resource request.
enum NonResourceRoute {
    NodeCidrs,
    Discovery(Value),
    OpenApi,
}

fn classify_non_resource(path: &str) -> Option<NonResourceRoute> {
    if path == h3s_api::network::NODE_CIDR_PATH {
        Some(NonResourceRoute::NodeCidrs)
    } else if let Some(value) = discovery(path) {
        Some(NonResourceRoute::Discovery(value))
    } else if matches!(path, "/openapi/v2" | "/swagger.json") {
        Some(NonResourceRoute::OpenApi)
    } else {
        None
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// Node CIDR ledger, discovery and OpenAPI. `None` means the path is a
/// resource request.
pub(crate) async fn non_resource(
    api: &Api,
    user: &User,
    method: &str,
    path: &str,
    query: &Query,
    accept: Option<&HeaderValue>,
) -> Result<Option<Response>> {
    let path = path.trim_end_matches('/');
    let Some(route) = classify_non_resource(path) else {
        return Ok(None);
    };
    Ok(Some(
        serve_non_resource(route, api, user, (method, path, query, accept)).await?,
    ))
}

struct DiscoveryIndex {
    paths: BTreeMap<String, Value>,
}

fn discovery_index() -> &'static DiscoveryIndex {
    static INDEX: OnceLock<DiscoveryIndex> = OnceLock::new();
    INDEX.get_or_init(build_discovery)
}

fn group_json(name: &str) -> Value {
    json!({"name":name,"versions":[{"groupVersion":format!("{name}/v1"),"version":"v1"}],"preferredVersion":{"groupVersion":format!("{name}/v1"),"version":"v1"}})
}

const SHORT_NAMES: &[(&str, &[&str])] = &[
    ("Namespace", &["ns"]),
    ("ConfigMap", &["cm"]),
    ("Pod", &["po"]),
    ("Node", &["no"]),
    ("Service", &["svc"]),
    ("Endpoints", &["ep"]),
    ("ServiceAccount", &["sa"]),
    ("Deployment", &["deploy"]),
    ("ReplicaSet", &["rs"]),
    ("DaemonSet", &["ds"]),
    ("StatefulSet", &["sts"]),
    ("CronJob", &["cj"]),
    ("PersistentVolume", &["pv"]),
    ("PersistentVolumeClaim", &["pvc"]),
    ("StorageClass", &["sc"]),
    ("Ingress", &["ing"]),
    ("NetworkPolicy", &["netpol"]),
    ("Event", &["ev"]),
    ("CertificateSigningRequest", &["csr"]),
    ("PodDisruptionBudget", &["pdb"]),
];

fn short_names(kind: &str) -> &'static [&'static str] {
    SHORT_NAMES
        .iter()
        .find(|(k, _)| *k == kind)
        .map_or(&[], |(_, names)| *names)
}

fn push_optional_subresources(entries: &mut Vec<Value>, resource: &crate::resources::Resource) {
    if resource.has_status() {
        entries.push(json!({"name":format!("{}/status",resource.plural),"singularName":"","namespaced":resource.namespaced,"kind":resource.kind,"verbs":["get","update","patch"]}));
    }
    if resource.has_scale() {
        entries.push(json!({"name":format!("{}/scale",resource.plural),"singularName":"","namespaced":true,"group":"autoscaling","version":"v1","kind":"Scale","verbs":["get","patch","update"]}));
    }
    if let "Namespace" = resource.kind {
        entries.push(json!({"name":format!("{}/finalize",resource.plural),"singularName":"","namespaced":false,"kind":"Namespace","verbs":["update"]}));
    }
    push_csr_approval(entries, resource);
}

fn push_csr_approval(entries: &mut Vec<Value>, resource: &crate::resources::Resource) {
    if let "CertificateSigningRequest" = resource.kind {
        entries.push(json!({"name":format!("{}/approval",resource.plural),"singularName":"","namespaced":false,"kind":resource.kind,"verbs":["get","update","patch"]}));
    }
}

fn resource_entries(resources: &[&crate::resources::Resource]) -> Vec<Value> {
    let mut entries = Vec::new();
    for resource in resources {
        let mut verbs = vec!["get", "list", "watch", "create", "update", "patch"];
        if resource.kind != "Namespace" {
            verbs.push("delete");
            verbs.push("deletecollection");
        }
        let entry = json!({
            "name": resource.plural,
            "singularName": resource.kind.to_ascii_lowercase(),
            "namespaced": resource.namespaced,
            "kind": resource.kind,
            "verbs": verbs,
            "shortNames": short_names(resource.kind),
        });
        entries.push(entry);
        if resource.kind == "Pod" {
            entries.push(json!({"name":"pods/binding","singularName":"","namespaced":true,"kind":"Binding","verbs":["create"]}));
            entries.push(json!({"name":"pods/eviction","singularName":"","namespaced":true,"group":"policy","version":"v1","kind":"Eviction","verbs":["create"]}));
            entries.push(json!({"name":"pods/log","singularName":"","namespaced":true,"kind":"Pod","verbs":["get"]}));
            entries.push(json!({"name":"pods/exec","singularName":"","namespaced":true,"kind":"Pod","verbs":["create"]}));
        }
        push_optional_subresources(&mut entries, resource);
    }
    entries
}

fn version_discovery(version: &str) -> (String, Value) {
    let resources: Vec<_> = RESOURCES
        .iter()
        .filter(|resource| resource.api_version() == version)
        .collect();
    let path = if version.contains('/') {
        format!("/apis/{version}")
    } else {
        format!("/api/{version}")
    };
    let value = json!({"apiVersion":"v1","kind":"APIResourceList","groupVersion":version,"resources":resource_entries(&resources)});
    (path, value)
}

fn add_authorization_discovery(paths: &mut BTreeMap<String, Value>) {
    paths.insert(
        "/apis/authorization.k8s.io/v1".to_owned(),
        json!({"apiVersion":"v1","kind":"APIResourceList","groupVersion":"authorization.k8s.io/v1","resources":[{"name":"subjectaccessreviews","singularName":"","namespaced":false,"kind":"SubjectAccessReview","verbs":["create"]},{"name":"selfsubjectaccessreviews","singularName":"","namespaced":false,"kind":"SelfSubjectAccessReview","verbs":["create"]},{"name":"localsubjectaccessreviews","singularName":"","namespaced":true,"kind":"LocalSubjectAccessReview","verbs":["create"]}]}),
    );
}

fn build_discovery() -> DiscoveryIndex {
    let mut paths = BTreeMap::new();
    paths.insert(
        "/api".to_owned(),
        json!({"apiVersion":"v1","kind":"APIVersions","versions":["v1"],"serverAddressByClientCIDRs":[]}),
    );
    let groups: std::collections::BTreeSet<_> = RESOURCES
        .iter()
        .map(|resource| resource.group)
        .filter(|group| !group.is_empty())
        .chain(["authentication.k8s.io", "authorization.k8s.io"])
        .collect();
    paths.insert(
        "/apis".to_owned(),
        json!({"apiVersion":"v1","kind":"APIGroupList","groups":groups.iter().map(|group| group_json(group)).collect::<Vec<_>>()}),
    );
    for name in &groups {
        let mut result = group_json(name);
        crate::json_set(&mut result, &["apiVersion"], "v1".into());
        crate::json_set(&mut result, &["kind"], "APIGroup".into());
        paths.insert(format!("/apis/{name}"), result);
    }
    let mut versions: Vec<_> = RESOURCES
        .iter()
        .map(|resource| resource.api_version())
        .collect();
    versions.sort();
    versions.dedup();
    for version in versions {
        let (path, value) = version_discovery(&version);
        paths.insert(path, value);
    }
    paths.insert(
        "/apis/authentication.k8s.io/v1".to_owned(),
        json!({"apiVersion":"v1","kind":"APIResourceList","groupVersion":"authentication.k8s.io/v1","resources":[{"name":"tokenreviews","singularName":"","namespaced":false,"kind":"TokenReview","verbs":["create"]}]}),
    );
    add_authorization_discovery(&mut paths);
    DiscoveryIndex { paths }
}

fn discovery(path: &str) -> Option<Value> {
    discovery_index().paths.get(path).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics when discovery endpoints are missing.
    #[test]
    fn discovery_serves_apis_and_group_paths() {
        assert!(discovery("/apis").is_some());
        assert!(discovery("/apis/apps").is_some());
        assert!(discovery("/apis/batch").is_some());
        assert!(discovery("/apis/batch/v1").is_some());
        assert!(discovery("/apis/policy").is_some());
        assert!(discovery("/apis/policy/v1").is_some());
        assert_eq!(short_names("PodDisruptionBudget"), &["pdb"]);
        assert_eq!(short_names("DaemonSet"), &["ds"]);
        assert_eq!(short_names("StatefulSet"), &["sts"]);
        assert_eq!(short_names("CronJob"), &["cj"]);
        assert_eq!(short_names("NetworkPolicy"), &["netpol"]);
        assert_eq!(short_names("Event"), &["ev"]);
        assert!(short_names("Job").is_empty());
    }

    /// # Panics
    /// Panics when authorization discovery misses namespaced LocalSubjectAccessReview.
    #[test]
    fn authorization_discovery_advertises_local_subject_access_review() {
        let value = discovery("/apis/authorization.k8s.io/v1").expect("authorization discovery");
        let entry = value
            .pointer("/resources")
            .and_then(Value::as_array)
            .and_then(|items| {
                items
                    .iter()
                    .find(|item| item["name"] == "localsubjectaccessreviews")
            })
            .expect("localsubjectaccessreviews entry");
        assert_eq!(entry["kind"], "LocalSubjectAccessReview");
        assert_eq!(entry["namespaced"], true);
        assert_eq!(entry["verbs"], json!(["create"]));
    }
}
