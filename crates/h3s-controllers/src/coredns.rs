//! Leader-gated idempotent CoreDNS bootstrapper (create-if-missing only).
use crate::Error;
use k8s_openapi::api::{
    apps::v1::Deployment,
    core::v1::{ConfigMap, Service, ServiceAccount},
    rbac::v1::{ClusterRole, ClusterRoleBinding},
};
use kube::{
    api::{Api, PostParams},
    Client,
};
use serde::Serialize;
use serde_json::json;
use std::time::Duration;

/// Seeded least-privilege identity for bootstrapping the CoreDNS add-on.
pub const COREDNS_ADDON_ID: &str = "system:h3s:coredns-controller";
/// Reserved cluster DNS Service IP matching the API server reservation.
pub const COREDNS_CLUSTER_IP: &str = "10.43.0.10";
/// Pinned multi-arch cap-free CoreDNS container image.
pub const COREDNS_IMAGE: &str = "ghcr.io/hedronite/hedronetes-h3s/coredns:v1.11.3-nocap";
/// Non-privileged DNS listener port satisfying the restricted-v1 pod profile.
pub const COREDNS_PORT: i32 = 1053;

const NAMESPACE: &str = "kube-system";
const NAME: &str = "coredns";
const RBAC_NAME: &str = "system:coredns";
const SERVICE_NAME: &str = "kube-dns";
const RETRY_BACKOFF: Duration = Duration::from_secs(2);

const COREFILE: &str = "\
.:1053 {
    errors
    health {
        lameduck 5s
    }
    ready
    kubernetes cluster.local in-addr.arpa ip6.arpa {
        pods insecure
        fallthrough in-addr.arpa ip6.arpa
        ttl 30
    }
    prometheus :9153
    forward . /etc/resolv.conf
    cache 30
    loop
    reload
    loadbalance
}
";

/// # Errors
/// Returns serialization or API errors.
fn decode<T: serde::de::DeserializeOwned>(value: serde_json::Value) -> Result<T, Error> {
    serde_json::from_value(value).map_err(Error::Json)
}

/// # Errors
/// Returns serialization or API errors.
fn build_service_account() -> Result<ServiceAccount, Error> {
    decode(json!({
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": {
            "name": NAME,
            "namespace": NAMESPACE,
            "labels": {"k8s-app": SERVICE_NAME}
        }
    }))
}

/// # Errors
/// Returns serialization or API errors.
fn build_cluster_role() -> Result<ClusterRole, Error> {
    decode(json!({
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRole",
        "metadata": {"name": RBAC_NAME, "labels": {"k8s-app": SERVICE_NAME}},
        "rules": [
            {
                "apiGroups": [""],
                "resources": ["endpoints", "services", "pods", "namespaces"],
                "verbs": ["get", "list", "watch"]
            },
            {
                "apiGroups": ["discovery.k8s.io"],
                "resources": ["endpointslices"],
                "verbs": ["get", "list", "watch"]
            }
        ]
    }))
}

/// # Errors
/// Returns serialization or API errors.
fn build_cluster_role_binding() -> Result<ClusterRoleBinding, Error> {
    decode(json!({
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRoleBinding",
        "metadata": {"name": RBAC_NAME, "labels": {"k8s-app": SERVICE_NAME}},
        "roleRef": {
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": "ClusterRole",
            "name": RBAC_NAME
        },
        "subjects": [{"kind": "ServiceAccount", "name": NAME, "namespace": NAMESPACE}]
    }))
}

/// # Errors
/// Returns serialization or API errors.
fn build_config_map() -> Result<ConfigMap, Error> {
    decode(json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": NAME,
            "namespace": NAMESPACE,
            "labels": {"k8s-app": SERVICE_NAME}
        },
        "data": {"Corefile": COREFILE}
    }))
}

fn build_pod_template(image: &str) -> serde_json::Value {
    json!({
        "metadata": {"labels": {"k8s-app": SERVICE_NAME}},
        "spec": {
            "serviceAccountName": NAME,
            "automountServiceAccountToken": true,
            "dnsPolicy": "Default",
            "securityContext": {
                "runAsNonRoot": true,
                "runAsUser": 65532,
                "runAsGroup": 65532,
                "seccompProfile": {"type": "RuntimeDefault"}
            },
            "tolerations": [
                {"key": "CriticalAddonsOnly", "operator": "Exists"},
                {"key": "node-role.kubernetes.io/control-plane", "operator": "Exists", "effect": "NoSchedule"}
            ],
            "containers": [{
                "name": NAME,
                "image": image,
                "imagePullPolicy": "IfNotPresent",
                "args": ["-conf", "/etc/coredns/Corefile"],
                "ports": [
                    {"name": "dns", "containerPort": COREDNS_PORT, "protocol": "UDP"},
                    {"name": "dns-tcp", "containerPort": COREDNS_PORT, "protocol": "TCP"},
                    {"name": "metrics", "containerPort": 9153, "protocol": "TCP"}
                ],
                "volumeMounts": [{"name": "config-volume", "mountPath": "/etc/coredns", "readOnly": true}],
                "readinessProbe": {"httpGet": {"path": "/ready", "port": 8181}},
                "securityContext": {
                    "allowPrivilegeEscalation": false,
                    "readOnlyRootFilesystem": true,
                    "capabilities": {"drop": ["ALL"]}
                }
            }],
            "volumes": [{"name": "config-volume", "configMap": {"name": NAME}}]
        }
    })
}

/// # Errors
/// Returns serialization or API errors.
fn build_deployment(image: &str) -> Result<Deployment, Error> {
    decode(json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "name": NAME,
            "namespace": NAMESPACE,
            "labels": {"k8s-app": SERVICE_NAME}
        },
        "spec": {
            "replicas": 1,
            "selector": {"matchLabels": {"k8s-app": SERVICE_NAME}},
            "template": build_pod_template(image)
        }
    }))
}

/// # Errors
/// Returns serialization or API errors.
fn build_service() -> Result<Service, Error> {
    decode(json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {
            "name": SERVICE_NAME,
            "namespace": NAMESPACE,
            "labels": {"k8s-app": SERVICE_NAME}
        },
        "spec": {
            "clusterIP": COREDNS_CLUSTER_IP,
            "selector": {"k8s-app": SERVICE_NAME},
            "ports": [
                {"name": "dns", "port": 53, "protocol": "UDP", "targetPort": COREDNS_PORT},
                {"name": "dns-tcp", "port": 53, "protocol": "TCP", "targetPort": COREDNS_PORT},
                {"name": "metrics", "port": 9153, "protocol": "TCP", "targetPort": 9153}
            ]
        }
    }))
}

/// # Errors
/// Propagates API errors whose status code does not match `code`.
fn ignore_status<T>(result: Result<T, kube::Error>, code: u16) -> Result<bool, Error> {
    match result {
        Ok(_) => Ok(true),
        Err(kube::Error::Api(err)) if err.code == code => Ok(false),
        Err(err) => Err(err.into()),
    }
}

/// # Errors
/// Returns serialization or non-`409` API errors.
async fn create_if_missing<T>(api: &Api<T>, name: &str, object: &T) -> Result<(), Error>
where
    T: kube::Resource + Serialize + serde::de::DeserializeOwned + Clone + std::fmt::Debug,
{
    if ignore_status(api.get(name).await, 404)? {
        return Ok(());
    }
    ignore_status(api.create(&PostParams::default(), object).await, 409)?;
    Ok(())
}

/// # Errors
/// Returns serialization or non-`409` API errors.
async fn ensure_namespaced<T>(client: &Client, name: &str, object: &T) -> Result<(), Error>
where
    T: kube::Resource<Scope = kube::core::NamespaceResourceScope>
        + Serialize
        + serde::de::DeserializeOwned
        + Clone
        + std::fmt::Debug,
    <T as kube::Resource>::DynamicType: Default,
{
    create_if_missing(
        &Api::<T>::namespaced(client.clone(), NAMESPACE),
        name,
        object,
    )
    .await
}

/// # Errors
/// Returns serialization or non-`409` API errors.
async fn ensure_rbac(client: &Client) -> Result<(), Error> {
    ensure_namespaced(client, NAME, &build_service_account()?).await?;
    create_if_missing(
        &Api::<ClusterRole>::all(client.clone()),
        RBAC_NAME,
        &build_cluster_role()?,
    )
    .await?;
    create_if_missing(
        &Api::<ClusterRoleBinding>::all(client.clone()),
        RBAC_NAME,
        &build_cluster_role_binding()?,
    )
    .await
}

/// # Errors
/// Returns serialization or non-`409` API errors.
async fn ensure_workloads(client: &Client, image: &str) -> Result<(), Error> {
    ensure_namespaced(client, NAME, &build_config_map()?).await?;
    ensure_namespaced(client, NAME, &build_deployment(image)?).await?;
    ensure_namespaced(client, SERVICE_NAME, &build_service()?).await
}

/// Ensures the six CoreDNS manifests exist without overwriting operator edits.
///
/// # Errors
/// Returns serialization or non-`409` Kubernetes API errors.
pub async fn ensure_coredns(client: &Client, image: &str) -> Result<(), Error> {
    ensure_rbac(client).await?;
    ensure_workloads(client, image).await
}

/// Bootstraps CoreDNS on the active leader with backoff, then idles without polling.
///
/// # Errors
/// Never returns normally under transient API failures; exits only when cancelled.
pub async fn run_coredns_addon(client: Client, image: &str) -> Result<(), Error> {
    while ensure_coredns(&client, image).await.is_err() {
        tokio::time::sleep(RETRY_BACKOFF).await;
    }
    std::future::pending::<()>().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::MockApi;
    use serde_json::Value;

    const ROUTES: &[(&str, &str, &str)] = &[
        (
            "/api/v1/namespaces/kube-system/serviceaccounts",
            NAME,
            "ServiceAccount",
        ),
        (
            "/apis/rbac.authorization.k8s.io/v1/clusterroles",
            RBAC_NAME,
            "ClusterRole",
        ),
        (
            "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
            RBAC_NAME,
            "ClusterRoleBinding",
        ),
        (
            "/api/v1/namespaces/kube-system/configmaps",
            NAME,
            "ConfigMap",
        ),
        (
            "/apis/apps/v1/namespaces/kube-system/deployments",
            NAME,
            "Deployment",
        ),
        (
            "/api/v1/namespaces/kube-system/services",
            SERVICE_NAME,
            "Service",
        ),
    ];

    fn ok_body(kind: &str, name: &str) -> Value {
        let api_version = match kind {
            "ClusterRole" | "ClusterRoleBinding" => "rbac.authorization.k8s.io/v1",
            "Deployment" => "apps/v1",
            _ => "v1",
        };
        if kind == "ClusterRoleBinding" {
            return json!({
                "apiVersion": api_version,
                "kind": kind,
                "metadata": {"name": name},
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": name}
            });
        }
        json!({"apiVersion": api_version, "kind": kind, "metadata": {"name": name}})
    }

    fn route_all(api: &MockApi, get_status: u16, post_status: u16) {
        for &(path, name, kind) in ROUTES {
            let get_body = if get_status == 404 {
                json!({"kind": "Status", "apiVersion": "v1", "status": "Failure", "code": 404, "reason": "NotFound"})
            } else {
                ok_body(kind, name)
            };
            api.route("GET", &format!("{path}/{name}"), get_status, get_body);
            let post_body = if post_status == 409 {
                json!({"kind": "Status", "apiVersion": "v1", "status": "Failure", "code": 409, "reason": "AlreadyExists"})
            } else {
                ok_body(kind, name)
            };
            api.route("POST", path, post_status, post_body);
        }
    }

    fn find_post(requests: &[(String, String, Value)], path: &str) -> Option<Value> {
        requests
            .iter()
            .find_map(|(m, p, body)| (m == "POST" && p == path).then(|| body.clone()))
    }

    /// # Panics
    /// Panics if CoreDNS RBAC manifests diverge.
    fn assert_rbac_posts(reqs: &[(String, String, Value)]) {
        let sa = find_post(reqs, "/api/v1/namespaces/kube-system/serviceaccounts");
        assert_eq!(
            sa.as_ref().and_then(|v| v.pointer("/metadata/name")),
            Some(&json!(NAME))
        );
        let cr = find_post(reqs, "/apis/rbac.authorization.k8s.io/v1/clusterroles");
        assert_eq!(
            cr.as_ref().and_then(|v| v.pointer("/metadata/name")),
            Some(&json!(RBAC_NAME))
        );
        let crb = find_post(
            reqs,
            "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
        );
        assert_eq!(
            crb.as_ref().and_then(|v| v.pointer("/roleRef/name")),
            Some(&json!(RBAC_NAME))
        );
    }

    /// # Panics
    /// Panics if the CoreDNS Deployment pod template diverges.
    fn assert_deployment_post(reqs: &[(String, String, Value)]) {
        let dep = find_post(reqs, "/apis/apps/v1/namespaces/kube-system/deployments");
        let spec = dep.as_ref().and_then(|v| v.pointer("/spec/template/spec"));
        assert_eq!(
            spec.and_then(|v| v.get("automountServiceAccountToken")),
            Some(&json!(true))
        );
        assert_eq!(
            spec.and_then(|v| v.get("dnsPolicy")),
            Some(&json!("Default"))
        );
        assert_eq!(
            spec.and_then(|v| v.pointer("/containers/0/image")),
            Some(&json!(COREDNS_IMAGE)),
            "default image"
        );
        assert_restricted_v1(spec);
    }

    /// # Panics
    /// Panics if CoreDNS loses any restricted-v1 securityContext field.
    fn assert_restricted_v1(spec: Option<&Value>) {
        let pod = spec.and_then(|v| v.get("securityContext"));
        let container = spec.and_then(|v| v.pointer("/containers/0/securityContext"));
        assert_eq!(
            pod.and_then(|v| v.get("runAsNonRoot")),
            Some(&json!(true)),
            "runAsNonRoot"
        );
        assert_eq!(
            pod.and_then(|v| v.get("runAsUser")),
            Some(&json!(65532)),
            "runAsUser"
        );
        assert_eq!(
            pod.and_then(|v| v.get("runAsGroup")),
            Some(&json!(65532)),
            "runAsGroup"
        );
        assert_eq!(
            pod.and_then(|v| v.pointer("/seccompProfile/type")),
            Some(&json!("RuntimeDefault")),
            "seccompProfile"
        );
        assert_eq!(
            container.and_then(|v| v.get("allowPrivilegeEscalation")),
            Some(&json!(false)),
            "allowPrivilegeEscalation"
        );
        assert_eq!(
            container.and_then(|v| v.get("readOnlyRootFilesystem")),
            Some(&json!(true)),
            "readOnlyRootFilesystem"
        );
        assert_eq!(
            container.and_then(|v| v.pointer("/capabilities/drop")),
            Some(&json!(["ALL"])),
            "capabilities.drop"
        );
    }

    #[tokio::test]
    /// # Panics
    /// Panics if any manifest field or service port diverges.
    async fn ensure_coredns_creates_all_six_manifests_with_reserved_ip() {
        let api = MockApi::start().await;
        route_all(&api, 404, 201);
        let r = ensure_coredns(&api.client, COREDNS_IMAGE).await;
        assert!(r.is_ok(), "create ok: {r:?} reqs={:?}", api.requests());
        let reqs = api.requests();
        assert_eq!(
            reqs.iter().filter(|(m, _, _)| m == "POST").count(),
            6,
            "six POST requests"
        );
        let cm = find_post(&reqs, "/api/v1/namespaces/kube-system/configmaps");
        assert!(
            cm.as_ref()
                .and_then(|v| v.pointer("/data/Corefile"))
                .and_then(Value::as_str)
                .is_some_and(|s| s.contains(".:1053") && s.contains("kubernetes cluster.local")),
            "corefile content"
        );
        let svc = find_post(&reqs, "/api/v1/namespaces/kube-system/services");
        assert_eq!(
            svc.as_ref().and_then(|v| v.pointer("/spec/clusterIP")),
            Some(&json!(COREDNS_CLUSTER_IP))
        );
        assert_eq!(
            svc.as_ref()
                .and_then(|v| v.pointer("/spec/ports"))
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(3)
        );
        assert_rbac_posts(&reqs);
        assert_deployment_post(&reqs);
    }

    #[test]
    /// # Panics
    /// Panics if the default CoreDNS image or pod template drifts.
    fn coredns_image_constant_and_template_use_default_or_custom_image() {
        assert_eq!(
            COREDNS_IMAGE,
            "ghcr.io/hedronite/hedronetes-h3s/coredns:v1.11.3-nocap"
        );
        let default = build_pod_template(COREDNS_IMAGE);
        assert_eq!(
            default.pointer("/spec/containers/0/image"),
            Some(&json!(COREDNS_IMAGE)),
            "default template image"
        );
        let custom = build_pod_template("registry.example.com/coredns:custom");
        assert_eq!(
            custom.pointer("/spec/containers/0/image"),
            Some(&json!("registry.example.com/coredns:custom")),
            "custom template image"
        );
        assert_restricted_v1(custom.get("spec"));
    }

    #[tokio::test]
    /// # Panics
    /// Panics if custom CoreDNS images do not reach the Deployment POST.
    async fn ensure_coredns_propagates_custom_image_into_deployment() {
        let api = MockApi::start().await;
        route_all(&api, 404, 201);
        let custom = "registry.example.com/coredns:test";
        let result = ensure_coredns(&api.client, custom).await;
        assert!(result.is_ok(), "custom create: {result:?}");
        let dep = find_post(
            &api.requests(),
            "/apis/apps/v1/namespaces/kube-system/deployments",
        );
        assert_eq!(
            dep.as_ref()
                .and_then(|v| v.pointer("/spec/template/spec/containers/0/image")),
            Some(&json!(custom)),
            "custom image propagated"
        );
        assert_restricted_v1(dep.as_ref().and_then(|v| v.pointer("/spec/template/spec")));
    }

    #[tokio::test]
    /// # Panics
    /// Panics if existing objects or `409` races fail or trigger writes.
    async fn ensure_coredns_skips_existing_and_handles_409_race() {
        let existing = MockApi::start().await;
        route_all(&existing, 200, 201);
        assert!(
            ensure_coredns(&existing.client, COREDNS_IMAGE)
                .await
                .is_ok(),
            "existing ok"
        );
        assert!(
            existing.requests().iter().all(|(m, _, _)| m == "GET"),
            "no writes when present"
        );
        let racing = MockApi::start().await;
        route_all(&racing, 404, 409);
        assert!(
            ensure_coredns(&racing.client, COREDNS_IMAGE).await.is_ok(),
            "409 race ok"
        );
        assert!(
            racing
                .requests()
                .iter()
                .all(|(m, _, _)| m == "GET" || m == "POST"),
            "no PUT/PATCH"
        );
    }

    #[tokio::test]
    /// # Panics
    /// Panics if non-404 GET or non-409 POST errors are swallowed.
    async fn ensure_coredns_propagates_unexpected_errors() {
        let get_err = MockApi::start().await;
        get_err.route(
            "GET",
            "/api/v1/namespaces/kube-system/serviceaccounts/coredns",
            500,
            json!({"kind": "Status", "apiVersion": "v1", "status": "Failure", "code": 500}),
        );
        assert!(
            ensure_coredns(&get_err.client, COREDNS_IMAGE)
                .await
                .is_err(),
            "get 500 propagates"
        );
        let post_err = MockApi::start().await;
        route_all(&post_err, 404, 500);
        assert!(
            ensure_coredns(&post_err.client, COREDNS_IMAGE)
                .await
                .is_err(),
            "post 500 propagates"
        );
    }

    #[tokio::test]
    /// # Panics
    /// Panics if `run_coredns_addon` exits after reconciling.
    async fn run_coredns_addon_idles_after_bootstrap() {
        let api = MockApi::start().await;
        route_all(&api, 404, 201);
        let task = tokio::spawn(run_coredns_addon(api.client.clone(), COREDNS_IMAGE));
        assert!(
            tokio::time::timeout(Duration::from_millis(200), task)
                .await
                .is_err(),
            "stays pending"
        );
        assert_eq!(
            api.requests()
                .iter()
                .filter(|(m, _, _)| m == "POST")
                .count(),
            6,
            "no polling"
        );
    }
}
