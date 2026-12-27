//! Namespaces and RBAC objects the control plane needs before it serves.
//! Every object is created once; an existing object is left untouched.
use crate::Api;
use h3s_api::network::{NODE_CIDR_CONTROLLER_ID, NODE_CIDR_PATH};
use serde_json::{json, Value};

type Result = std::result::Result<(), h3s_storage::Error>;

/// # Errors
/// Returns an error when the operation or validation fails.
async fn cluster_role(api: &Api, name: &str, rules: Value, subject: Value) -> Result {
    api.bootstrap(format!("/registry/clusterroles/{name}"),json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":name},"rules":rules})).await?;
    api.bootstrap(format!("/registry/clusterrolebindings/{name}"),json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":name},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":name},"subjects":[subject]})).await
}
/// Seed a namespaced Role and RoleBinding from one rule set.
///
/// # Errors
/// Returns the storage error when either bootstrap object cannot be created.
async fn namespace_role(
    api: &Api,
    namespace: &str,
    name: &str,
    rules: Value,
    subject: Value,
) -> Result {
    api.bootstrap(format!("/registry/roles/{namespace}/{name}"),json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":name,"namespace":namespace},"rules":rules})).await?;
    api.bootstrap(format!("/registry/rolebindings/{namespace}/{name}"),json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":name,"namespace":namespace},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":name},"subjects":[subject]})).await
}
fn user(name: &str) -> Value {
    json!({"kind":"User","apiGroup":"rbac.authorization.k8s.io","name":name})
}
fn group(name: &str) -> Value {
    json!({"kind":"Group","apiGroup":"rbac.authorization.k8s.io","name":name})
}

/// Seed the system namespaces before role objects.
///
/// # Errors
/// Returns the storage error when a namespace bootstrap write fails.
async fn namespaces(api: &Api) -> Result {
    for namespace in ["default", "kube-system", "kube-public", "kube-node-lease"] {
        api.bootstrap(format!("/registry/namespaces/{namespace}"),json!({"apiVersion":"v1","kind":"Namespace","metadata":{"name":namespace},"status":{"phase":"Active"}})).await?;
    }
    Ok(())
}

/// System namespaces plus the discovery, controller and scheduler grants.
///
/// # Errors
/// Returns the storage error when any namespace or RBAC bootstrap write fails.
pub(crate) async fn cluster(api: &Api) -> Result {
    namespaces(api).await?;
    cluster_role(
        api,
        "h3s-discovery",
        json!([{"verbs":["get"],"nonResourceURLs":["/api","/api/*","/apis","/apis/*","/openapi","/openapi/*"]}]),
        group("system:authenticated"),
    )
    .await?;
    for (name, identity, rules) in [
        (
            "h3s-namespace-controller",
            "system:h3s:namespace-controller",
            json!([
                {"apiGroups":[""],"resources":["namespaces"],"verbs":["get","list","watch","update"]},
                {"apiGroups":[""],"resources":["serviceaccounts"],"verbs":["get","watch"],"resourceNames":["default"]},
                {"apiGroups":[""],"resources":["configmaps"],"verbs":["get","watch","update"],"resourceNames":["kube-root-ca.crt"]},
                {"apiGroups":[""],"resources":["serviceaccounts","configmaps"],"verbs":["create"]},
                {"apiGroups":[""],"resources":["pods","services","configmaps","secrets","serviceaccounts"],"verbs":["list","delete"]},
                {"apiGroups":["apps"],"resources":["deployments","replicasets","daemonsets","statefulsets"],"verbs":["list","delete"]},
                {"apiGroups":["batch"],"resources":["jobs","cronjobs"],"verbs":["list","delete"]},
                {"apiGroups":["networking.k8s.io"],"resources":["networkpolicies"],"verbs":["list","delete"]},
                {"apiGroups":["discovery.k8s.io"],"resources":["endpointslices"],"verbs":["list","delete"]},
                {"apiGroups":["rbac.authorization.k8s.io"],"resources":["roles","rolebindings"],"verbs":["list","delete"]},
                {"apiGroups":["coordination.k8s.io"],"resources":["leases"],"verbs":["list","delete"]}
            ]),
        ),
        (
            "h3s-scheduler",
            "system:h3s:scheduler",
            json!([
                {"apiGroups":[""],"resources":["nodes","pods"],"verbs":["get","list","watch"]},
                {"apiGroups":[""],"resources":["pods/binding"],"verbs":["create"]},
                {"apiGroups":[""],"resources":["pods/status"],"verbs":["update"]},
                {"apiGroups":["coordination.k8s.io"],"resources":["leases"],"verbs":["list","watch"]}
            ]),
        ),
        (
            "h3s-servicelb",
            "system:h3s:servicelb",
            json!([
                {"apiGroups":[""],"resources":["services"],"verbs":["get","list","watch"]},
                {"apiGroups":[""],"resources":["services/status"],"verbs":["get","update","patch"]},
                {"apiGroups":[""],"resources":["nodes"],"verbs":["get","list","watch"]}
            ]),
        ),
        (
            "h3s-traefik",
            "system:h3s:traefik",
            json!([
                {"apiGroups":["networking.k8s.io"],"resources":["ingresses"],"verbs":["list","watch"]},
                {"apiGroups":[""],"resources":["services"],"verbs":["list","watch"]}
            ]),
        ),
        (
            "h3s-endpointslice-controller",
            "system:h3s:endpointslice-controller",
            json!([
                {"apiGroups":[""],"resources":["services"],"verbs":["get","list","watch"]},
                {"apiGroups":[""],"resources":["pods"],"verbs":["list","watch"]},
                {"apiGroups":["discovery.k8s.io"],"resources":["endpointslices"],"verbs":["get","list","watch","create","update","delete"]}
            ]),
        ),
        (
            "h3s-deployment-controller",
            "system:h3s:deployment-controller",
            json!([
                {"apiGroups":["apps"],"resources":["deployments"],"verbs":["get","list","watch"]},
                {"apiGroups":["apps"],"resources":["deployments/status"],"verbs":["update"]},
                {"apiGroups":["apps"],"resources":["replicasets"],"verbs":["get","list","watch","create","update","delete"]},
                {"apiGroups":[""],"resources":["pods"],"verbs":["list"]}
            ]),
        ),
        (
            "h3s-replicaset-controller",
            "system:h3s:replicaset-controller",
            json!([
                {"apiGroups":["apps"],"resources":["replicasets"],"verbs":["get","list","watch"]},
                {"apiGroups":["apps"],"resources":["replicasets/status"],"verbs":["update"]},
                {"apiGroups":[""],"resources":["pods"],"verbs":["get","list","watch","create","update","delete"]}
            ]),
        ),
        (
            "h3s-daemonset-controller",
            "system:h3s:daemonset-controller",
            json!([
                {"apiGroups":["apps"],"resources":["daemonsets"],"verbs":["get","list","watch","update"]},
                {"apiGroups":["apps"],"resources":["daemonsets/status"],"verbs":["update"]},
                {"apiGroups":[""],"resources":["nodes"],"verbs":["get","list","watch"]},
                {"apiGroups":[""],"resources":["pods"],"verbs":["get","list","watch","create","delete","update"]}
            ]),
        ),
        (
            "h3s-statefulset-controller",
            "system:h3s:statefulset-controller",
            json!([
                {"apiGroups":["apps"],"resources":["statefulsets"],"verbs":["get","list","watch","update"]},
                {"apiGroups":["apps"],"resources":["statefulsets/status"],"verbs":["update"]},
                {"apiGroups":[""],"resources":["pods"],"verbs":["get","list","watch","create","delete","update"]},
                {"apiGroups":[""],"resources":["persistentvolumeclaims"],"verbs":["get","list","watch","create","delete"]}
            ]),
        ),
        (
            "h3s-job-controller",
            "system:h3s:job-controller",
            json!([
                {"apiGroups":["batch"],"resources":["jobs"],"verbs":["get","list","watch","update","delete"]},
                {"apiGroups":["batch"],"resources":["jobs/status"],"verbs":["update"]},
                {"apiGroups":[""],"resources":["pods"],"verbs":["get","list","watch","create","delete","update"]}
            ]),
        ),
        (
            "h3s-cronjob-controller",
            "system:h3s:cronjob-controller",
            json!([
                {"apiGroups":["batch"],"resources":["cronjobs"],"verbs":["get","list","watch","update"]},
                {"apiGroups":["batch"],"resources":["cronjobs/status"],"verbs":["update"]},
                {"apiGroups":["batch"],"resources":["jobs"],"verbs":["get","list","watch","create","delete"]}
            ]),
        ),
        (
            "h3s-coredns-controller",
            "system:h3s:coredns-controller",
            json!([
                {"apiGroups":[""],"resources":["serviceaccounts","configmaps","services"],"verbs":["get","list","watch","create","update"]},
                {"apiGroups":[""],"resources":["endpoints","pods","namespaces"],"verbs":["get","list","watch"]},
                {"apiGroups":["discovery.k8s.io"],"resources":["endpointslices"],"verbs":["get","list","watch"]},
                {"apiGroups":["apps"],"resources":["deployments"],"verbs":["get","list","watch","create","update"]},
                {"apiGroups":["rbac.authorization.k8s.io"],"resources":["clusterroles","clusterrolebindings"],"verbs":["get","list","watch","create","update"]}
            ]),
        ),
        (
            "h3s-workload-gc",
            "system:h3s:workload-gc",
            json!([
                {"apiGroups":["apps"],"resources":["deployments","replicasets","daemonsets","statefulsets"],"verbs":["get","list","watch"]},
                {"apiGroups":["apps"],"resources":["replicasets"],"verbs":["delete"]},
                {"apiGroups":["batch"],"resources":["jobs","cronjobs"],"verbs":["get","list","watch","delete"]},
                {"apiGroups":[""],"resources":["pods"],"verbs":["list","watch","delete"]}
            ]),
        ),
    ] {
        cluster_role(api, name, rules, user(identity)).await?;
    }
    // One lease in kube-system gates every single-active control loop. The
    // elector identity can only read, create and renew kube-system leases.
    namespace_role(
        api,
        "kube-system",
        "h3s-leader-elector",
        json!([{
            "apiGroups":["coordination.k8s.io"],
            "resources":["leases"],
            "verbs":["get","list","watch","create","update","patch"]
        }]),
        user("system:h3s:leader-elector"),
    )
    .await?;
    // A node mounts the local paths its Pods claim and mints the bound token
    // each Pod projects. Admission still holds both to a Pod assigned to it.
    cluster_role(
        api,
        "h3s-node-volumes",
        json!([
            {"apiGroups":[""],"resources":["persistentvolumeclaims","persistentvolumes"],"verbs":["get"]},
            {"apiGroups":[""],"resources":["serviceaccounts/token"],"verbs":["create"]}
        ]),
        group("system:nodes"),
    )
    .await?;
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// Grants that only exist once node CIDR allocation is configured.
pub(crate) async fn node_cidrs(api: &Api) -> Result {
    for (name, rules, subject) in [
        (
            "h3s-node-cidr-controller",
            json!([
                {"apiGroups":[""],"resources":["nodes"],"verbs":["get","list","watch","patch"]},
                {"nonResourceURLs":[NODE_CIDR_PATH],"verbs":["get"]}
            ]),
            user(NODE_CIDR_CONTROLLER_ID),
        ),
        (
            "h3s-network-topology",
            json!([
                {"apiGroups":[""],"resources":["nodes"],"verbs":["get","list","watch"]}
            ]),
            group("system:nodes"),
        ),
        (
            "h3s-service-discovery",
            json!([
                {"apiGroups":[""],"resources":["services"],"verbs":["get","list","watch"]},
                {"apiGroups":["discovery.k8s.io"],"resources":["endpointslices"],"verbs":["get","list","watch"]}
            ]),
            group("system:nodes"),
        ),
    ] {
        cluster_role(api, name, rules, subject).await?;
    }
    Ok(())
}
