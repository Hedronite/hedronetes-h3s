//! Namespaces and RBAC objects the control plane needs before it serves.
//! Every object is created once; an existing object is left untouched.
use crate::services::KUBERNETES_SERVICE_IP;
use crate::Api;
use h3s_api::network::{NODE_CIDR_CONTROLLER_ID, NODE_CIDR_PATH};
use h3s_storage::{ListSelect, StoredObject};
use serde_json::{json, Value};
use std::net::Ipv4Addr;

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

fn kubernetes_service_doc(https_port: u16) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {
            "name": "kubernetes",
            "namespace": "default",
            "labels": {"component": "apiserver", "provider": "kubernetes"}
        },
        "spec": {
            "clusterIP": KUBERNETES_SERVICE_IP,
            "clusterIPs": [KUBERNETES_SERVICE_IP],
            "ipFamilies": ["IPv4"],
            "ipFamilyPolicy": "SingleStack",
            "type": "ClusterIP",
            "sessionAffinity": "None",
            "ports": [{
                "name": "https",
                "protocol": "TCP",
                "port": 443,
                "targetPort": https_port
            }]
        }
    })
}

fn kubernetes_endpoints_doc(address: &str, https_port: u16) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "Endpoints",
        "metadata": {
            "name": "kubernetes",
            "namespace": "default",
            "labels": {"component": "apiserver", "provider": "kubernetes"}
        },
        "subsets": [{
            "addresses": [{"ip": address}],
            "ports": [{"name": "https", "port": https_port, "protocol": "TCP"}]
        }]
    })
}

fn kubernetes_endpointslice_doc(address: &str, https_port: u16) -> Value {
    json!({
        "apiVersion": "discovery.k8s.io/v1",
        "kind": "EndpointSlice",
        "metadata": {
            "name": "kubernetes",
            "namespace": "default",
            "labels": {"kubernetes.io/service-name": "kubernetes"}
        },
        "addressType": "IPv4",
        "ports": [{"name": "https", "port": https_port, "protocol": "TCP"}],
        "endpoints": [{
            "addresses": [address],
            "conditions": {"ready": true, "serving": true, "terminating": false}
        }]
    })
}

const DEFAULT_CLASS_ANNOTATION: &str = "storageclass.kubernetes.io/is-default-class";
const BETA_DEFAULT_CLASS_ANNOTATION: &str = "storageclass.beta.kubernetes.io/is-default-class";

fn is_default_class(value: &Value) -> bool {
    let annotations = value.pointer("/metadata/annotations");
    [DEFAULT_CLASS_ANNOTATION, BETA_DEFAULT_CLASS_ANNOTATION]
        .iter()
        .any(|key| {
            annotations
                .and_then(|labels| labels.get(*key))
                .and_then(Value::as_str)
                == Some("true")
        })
}

/// # Errors
/// Returns a storage worker error when a stored StorageClass is not valid JSON.
fn parse_class(saved: &StoredObject) -> std::result::Result<Value, h3s_storage::Error> {
    serde_json::from_slice(&saved.value)
        .map_err(|error| h3s_storage::Error::Worker(format!("invalid StorageClass: {error}")))
}

/// # Errors
/// Returns storage or decode errors while listing StorageClasses.
async fn storage_class_values(api: &Api) -> std::result::Result<Vec<Value>, h3s_storage::Error> {
    let mut values = Vec::new();
    let mut select = ListSelect::new("/registry/storageclasses/");
    loop {
        let page = api.store.list(select.clone()).await?;
        select.at_revision = Some(page.revision);
        for saved in page.items {
            values.push(parse_class(&saved)?);
        }
        let Some(next) = page.next_after else {
            return Ok(values);
        };
        select.start_after = Some(next);
    }
}

fn local_path_class_doc() -> Value {
    json!({
        "apiVersion": "storage.k8s.io/v1",
        "kind": "StorageClass",
        "metadata": {
            "name": "local-path",
            "annotations": {DEFAULT_CLASS_ANNOTATION: "true"}
        },
        "provisioner": "h3s.io/local-path",
        "reclaimPolicy": "Delete",
        "volumeBindingMode": "Immediate"
    })
}

/// Seed `local-path` as the default StorageClass only when none exists.
///
/// # Errors
/// Returns storage or decode errors from the StorageClass list or bootstrap write.
async fn default_storage_class(api: &Api) -> Result {
    let classes = storage_class_values(api).await?;
    let has_default = classes.iter().any(is_default_class);
    let has_local = classes
        .iter()
        .any(|class| class.pointer("/metadata/name").and_then(Value::as_str) == Some("local-path"));
    if has_default || has_local {
        return Ok(());
    }
    api.bootstrap(
        "/registry/storageclasses/local-path".into(),
        local_path_class_doc(),
    )
    .await
}

fn default_service_cidr_doc() -> Value {
    json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "ServiceCIDR",
        "metadata": {"name": "kubernetes"},
        "spec": {"cidrs": ["10.43.0.0/16"]},
        "status": {
            "conditions": [{
                "type": "Ready",
                "status": "True",
                "reason": "Ready",
                "message": "ServiceCIDR is ready",
                "lastTransitionTime": "1970-01-01T00:00:00Z"
            }]
        }
    })
}

/// Seed the default cluster-scoped `kubernetes` ServiceCIDR idempotently.
///
/// # Errors
/// Returns the storage error when the bootstrap write fails.
async fn default_service_cidr(api: &Api) -> Result {
    api.bootstrap(
        "/registry/servicecidrs/kubernetes".into(),
        default_service_cidr_doc(),
    )
    .await
}

/// Seed the API server's `default/kubernetes` Service, Endpoints and EndpointSlice.
/// Existing objects are left untouched so restarts and HA servers are idempotent.
///
/// # Errors
/// Returns the storage error when any bootstrap write fails.
pub(crate) async fn kubernetes_service(
    api: &Api,
    advertise_ip: Ipv4Addr,
    https_port: u16,
) -> Result {
    let address = advertise_ip.to_string();
    api.bootstrap(
        "/registry/services/default/kubernetes".into(),
        kubernetes_service_doc(https_port),
    )
    .await?;
    api.bootstrap(
        "/registry/endpoints/default/kubernetes".into(),
        kubernetes_endpoints_doc(&address, https_port),
    )
    .await?;
    api.bootstrap(
        "/registry/endpointslices/default/kubernetes".into(),
        kubernetes_endpointslice_doc(&address, https_port),
    )
    .await
}

/// # Errors
/// Returns the storage error when the discovery role cannot be created.
async fn discovery_role(api: &Api) -> Result {
    cluster_role(
        api,
        "h3s-discovery",
        json!([{"verbs":["get"],"nonResourceURLs":["/api","/api/*","/apis","/apis/*","/openapi","/openapi/*"]}]),
        group("system:authenticated"),
    )
    .await
}

/// # Errors
/// Returns the storage error when the namespace controller role cannot be created.
async fn namespace_controller_role(api: &Api) -> Result {
    cluster_role(
        api,
        "h3s-namespace-controller",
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
        user("system:h3s:namespace-controller"),
    )
    .await
}

/// # Errors
/// Returns the storage error when a scheduler or network role cannot be created.
async fn scheduler_and_network_roles(api: &Api) -> Result {
    for (name, identity, rules) in [
        (
            "h3s-scheduler",
            "system:h3s:scheduler",
            json!([
                {"apiGroups":[""],"resources":["nodes","pods"],"verbs":["get","list","watch"]},
                {"apiGroups":[""],"resources":["pods/binding"],"verbs":["create"]},
                {"apiGroups":[""],"resources":["pods/status"],"verbs":["update"]},
                {"apiGroups":[""],"resources":["events"],"verbs":["create","patch","update"]},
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
    ] {
        cluster_role(api, name, rules, user(identity)).await?;
    }
    Ok(())
}

/// # Errors
/// Returns the storage error when the disruption controller role cannot be created.
async fn disruption_controller_role(api: &Api) -> Result {
    cluster_role(
        api,
        "h3s-disruption-controller",
        json!([
            {"apiGroups":["policy"],"resources":["poddisruptionbudgets"],"verbs":["get","list","watch"]},
            {"apiGroups":["policy"],"resources":["poddisruptionbudgets/status"],"verbs":["update","patch"]},
            {"apiGroups":[""],"resources":["pods"],"verbs":["get","list","watch"]}
        ]),
        user("system:h3s:disruption-controller"),
    )
    .await
}

/// # Errors
/// Returns the storage error when a workload controller role cannot be created.
async fn workload_controller_roles(api: &Api) -> Result {
    for (name, identity, rules) in [
        (
            "h3s-endpointslice-controller",
            "system:h3s:endpointslice-controller",
            json!([
                {"apiGroups":[""],"resources":["services"],"verbs":["get","list","watch"]},
                {"apiGroups":[""],"resources":["pods"],"verbs":["list","watch"]},
                {"apiGroups":[""],"resources":["endpoints"],"verbs":["get","list","watch","create","update","delete"]},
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
    ] {
        cluster_role(api, name, rules, user(identity)).await?;
    }
    Ok(())
}

/// # Errors
/// Returns the storage error when a stateful workload role cannot be created.
async fn workload_state_roles(api: &Api) -> Result {
    for (name, identity, rules) in [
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
    ] {
        cluster_role(api, name, rules, user(identity)).await?;
    }
    Ok(())
}

/// # Errors
/// Returns the storage error when a batch or addon role cannot be created.
async fn batch_and_addon_roles(api: &Api) -> Result {
    for (name, identity, rules) in [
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
    Ok(())
}

/// # Errors
/// Returns the storage error when the leader elector role cannot be created.
async fn leader_elector_role(api: &Api) -> Result {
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
    .await
}

/// # Errors
/// Returns the storage error when the node volume role cannot be created.
async fn node_volumes_role(api: &Api) -> Result {
    cluster_role(
        api,
        "h3s-node-volumes",
        json!([
            {"apiGroups":[""],"resources":["persistentvolumeclaims","persistentvolumes"],"verbs":["get"]},
            {"apiGroups":[""],"resources":["serviceaccounts/token"],"verbs":["create"]}
        ]),
        group("system:nodes"),
    )
    .await
}

/// # Errors
/// Returns the storage error when a core RBAC role cannot be created.
async fn rbac_core(api: &Api) -> Result {
    discovery_role(api).await?;
    namespace_controller_role(api).await?;
    scheduler_and_network_roles(api).await?;
    leader_elector_role(api).await?;
    node_volumes_role(api).await
}

/// # Errors
/// Returns the storage error when a workload RBAC role cannot be created.
async fn rbac_workloads(api: &Api) -> Result {
    workload_controller_roles(api).await?;
    workload_state_roles(api).await?;
    batch_and_addon_roles(api).await?;
    disruption_controller_role(api).await
}

/// # Errors
/// Returns the storage error when any RBAC bootstrap role cannot be created.
async fn rbac(api: &Api) -> Result {
    rbac_core(api).await?;
    rbac_workloads(api).await
}

/// System namespaces plus the discovery, controller and scheduler grants.
///
/// # Errors
/// Returns the storage error when any namespace or RBAC bootstrap write fails.
pub(crate) async fn cluster(api: &Api) -> Result {
    namespaces(api).await?;
    default_storage_class(api).await?;
    default_service_cidr(api).await?;
    rbac(api).await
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

#[cfg(test)]
mod tests {
    use super::*;
    use h3s_storage::{ListSelect, SqliteStore, Storage, StoreKey};
    use std::sync::Arc;

    async fn seeded_store() -> Option<(Arc<dyn Storage>, Api)> {
        let store = SqliteStore::open(":memory:").await.ok()?;
        let store: Arc<dyn Storage> = Arc::new(store);
        let api = Api::new_with_kubernetes_endpoint(
            Arc::clone(&store),
            Ipv4Addr::new(127, 0, 0, 1),
            6443,
        )
        .await
        .ok()?;
        Some((store, api))
    }
    async fn seed_json(store: &Arc<dyn Storage>, path: &str) -> Option<Value> {
        let key = StoreKey::new(path.to_owned()).ok()?;
        let saved = store.get(&key).await.ok()??;
        serde_json::from_slice::<Value>(&saved.value).ok()
    }

    /// # Panics
    /// Panics when the scheduler role lacks the Event write grant.
    #[tokio::test]
    async fn scheduler_role_seeds_event_write_grant() {
        let Some((store, _api)) = seeded_store().await else {
            return;
        };
        let role = seed_json(&store, "/registry/clusterroles/h3s-scheduler")
            .await
            .expect("scheduler role seeded");
        let rule = role
            .get("rules")
            .and_then(Value::as_array)
            .and_then(|rules| {
                rules
                    .iter()
                    .find(|rule| rule.pointer("/resources") == Some(&json!(["events"])))
            });
        assert_eq!(
            rule.and_then(|value| value.pointer("/verbs")),
            Some(&json!(["create", "patch", "update"])),
            "scheduler event verbs"
        );
    }

    /// # Panics
    /// Panics when the seeded Service fields differ from the API contract.
    #[tokio::test]
    async fn kubernetes_service_seeded_service_matches_contract() {
        let Some((store, _api)) = seeded_store().await else {
            return;
        };
        let service = seed_json(&store, "/registry/services/default/kubernetes")
            .await
            .expect("seeded Service present");
        assert_eq!(
            service.pointer("/spec/clusterIP"),
            Some(&json!(KUBERNETES_SERVICE_IP))
        );
        assert_eq!(service.pointer("/spec/ports/0/port"), Some(&json!(443)));
        assert_eq!(
            service.pointer("/spec/ports/0/targetPort"),
            Some(&json!(6443))
        );
        assert_eq!(service.pointer("/spec/type"), Some(&json!("ClusterIP")));
    }

    /// # Panics
    /// Panics when the seeded Endpoints fields differ from the API contract.
    #[tokio::test]
    async fn kubernetes_service_seeded_endpoints_match_contract() {
        let Some((store, _api)) = seeded_store().await else {
            return;
        };
        let endpoints = seed_json(&store, "/registry/endpoints/default/kubernetes")
            .await
            .expect("seeded Endpoints present");
        assert_eq!(
            endpoints.pointer("/subsets/0/addresses/0/ip"),
            Some(&json!("127.0.0.1"))
        );
        assert_eq!(
            endpoints.pointer("/subsets/0/ports/0/port"),
            Some(&json!(6443))
        );
    }

    /// # Panics
    /// Panics when the seeded EndpointSlice fields differ from the API contract.
    #[tokio::test]
    async fn kubernetes_service_seeded_endpointslice_matches_contract() {
        let Some((store, _api)) = seeded_store().await else {
            return;
        };
        let slice = seed_json(&store, "/registry/endpointslices/default/kubernetes")
            .await
            .expect("seeded EndpointSlice present");
        assert_eq!(slice.pointer("/addressType"), Some(&json!("IPv4")));
        assert_eq!(
            slice.pointer("/metadata/labels/kubernetes.io~1service-name"),
            Some(&json!("kubernetes"))
        );
        assert_eq!(
            slice.pointer("/endpoints/0/addresses/0"),
            Some(&json!("127.0.0.1"))
        );
        assert_eq!(slice.pointer("/ports/0/port"), Some(&json!(6443)));
    }

    async fn store_with_class(doc: &Value) -> Option<Arc<dyn Storage>> {
        let store: Arc<dyn Storage> = Arc::new(SqliteStore::open(":memory:").await.ok()?);
        let name = doc.pointer("/metadata/name").and_then(Value::as_str)?;
        let key = StoreKey::new(format!("/registry/storageclasses/{name}")).ok()?;
        let object = h3s_storage::StoredObject {
            key,
            value: serde_json::to_vec(doc).ok()?,
            revision: 0,
        };
        store.create(object).await.ok()?;
        Some(store)
    }

    /// # Panics
    /// Panics when the seeded ServiceCIDR contract or idempotence drifts.
    #[tokio::test]
    async fn default_service_cidr_is_seeded_and_idempotent() {
        let Some((store, api)) = seeded_store().await else {
            return;
        };
        let cidr = seed_json(&store, "/registry/servicecidrs/kubernetes")
            .await
            .expect("seeded ServiceCIDR present");
        assert_eq!(
            cidr.pointer("/apiVersion"),
            Some(&json!("networking.k8s.io/v1")),
            "apiVersion"
        );
        assert_eq!(cidr.pointer("/kind"), Some(&json!("ServiceCIDR")), "kind");
        assert_eq!(
            cidr.pointer("/spec/cidrs"),
            Some(&json!(["10.43.0.0/16"])),
            "cidrs"
        );
        assert_eq!(
            cidr.pointer("/status/conditions/0/type"),
            Some(&json!("Ready")),
            "condition type"
        );
        assert_eq!(
            cidr.pointer("/status/conditions/0/status"),
            Some(&json!("True")),
            "condition status"
        );
        let uid = cidr.pointer("/metadata/uid").cloned();
        default_service_cidr(&api)
            .await
            .expect("idempotent ServiceCIDR reseed");
        let again = seed_json(&store, "/registry/servicecidrs/kubernetes")
            .await
            .expect("ServiceCIDR again");
        assert_eq!(
            again.pointer("/metadata/uid").cloned(),
            uid,
            "uid preserved"
        );
    }

    /// # Panics
    /// Panics when the seeded default StorageClass fields differ.
    #[tokio::test]
    async fn default_storage_class_is_seeded_with_local_path() {
        let Some((store, _api)) = seeded_store().await else {
            return;
        };
        let class = seed_json(&store, "/registry/storageclasses/local-path")
            .await
            .expect("default StorageClass present");
        assert_eq!(
            class.pointer("/metadata/annotations/storageclass.kubernetes.io~1is-default-class"),
            Some(&json!("true"))
        );
        assert_eq!(
            class.pointer("/provisioner"),
            Some(&json!("h3s.io/local-path"))
        );
        assert_eq!(class.pointer("/reclaimPolicy"), Some(&json!("Delete")));
        assert_eq!(
            class.pointer("/volumeBindingMode"),
            Some(&json!("Immediate"))
        );
    }

    /// # Panics
    /// Panics when default-class annotation classification differs.
    #[test]
    fn is_default_class_checks_values_and_annotations() {
        let v1 = json!({"metadata":{"annotations":{DEFAULT_CLASS_ANNOTATION:"true"}}});
        let beta = json!({"metadata":{"annotations":{BETA_DEFAULT_CLASS_ANNOTATION:"true"}}});
        let false_value = json!({"metadata":{"annotations":{DEFAULT_CLASS_ANNOTATION:"false"}}});
        let missing = json!({"metadata":{}});
        assert!(is_default_class(&v1));
        assert!(is_default_class(&beta));
        assert!(!is_default_class(&false_value));
        assert!(!is_default_class(&missing));
    }

    /// # Panics
    /// Panics when the fixture StorageClass cannot be stored.
    async fn add_class(store: &Arc<dyn Storage>, doc: &Value) {
        let Some(name) = doc.pointer("/metadata/name").and_then(Value::as_str) else {
            return;
        };
        let Ok(key) = StoreKey::new(format!("/registry/storageclasses/{name}")) else {
            return;
        };
        let Ok(value) = serde_json::to_vec(doc) else {
            return;
        };
        assert!(
            store
                .create(h3s_storage::StoredObject {
                    key,
                    value,
                    revision: 0,
                })
                .await
                .is_ok(),
            "seed class"
        );
    }

    /// # Panics
    /// Panics when a non-default class blocks the local-path default seed.
    #[tokio::test]
    async fn non_default_existing_class_still_seeds_local_path() {
        let fast = json!({
            "apiVersion": "storage.k8s.io/v1",
            "kind": "StorageClass",
            "metadata": {
                "name": "fast",
                "annotations": {"storageclass.kubernetes.io/is-default-class": "false"}
            },
            "provisioner": "example.invalid/fast"
        });
        let plain = json!({
            "apiVersion": "storage.k8s.io/v1",
            "kind": "StorageClass",
            "metadata": {"name": "plain"},
            "provisioner": "example.invalid/plain"
        });
        let Some(store) = store_with_class(&fast).await else {
            return;
        };
        add_class(&store, &plain).await;
        let api = Api::new_with_kubernetes_endpoint(Arc::clone(&store), Ipv4Addr::LOCALHOST, 6443)
            .await
            .expect("api seeds");
        drop(api);
        let class = seed_json(&store, "/registry/storageclasses/local-path")
            .await
            .expect("local-path seeded");
        assert_eq!(
            class.pointer("/metadata/annotations/storageclass.kubernetes.io~1is-default-class"),
            Some(&json!("true"))
        );
    }

    /// # Panics
    /// Panics when local-path is seeded beside an operator default class.
    #[tokio::test]
    async fn existing_default_class_prevents_local_path_seed() {
        let operator = json!({
            "apiVersion": "storage.k8s.io/v1",
            "kind": "StorageClass",
            "metadata": {
                "name": "operator-default",
                "annotations": {"storageclass.kubernetes.io/is-default-class": "true"}
            },
            "provisioner": "example.invalid/operator"
        });
        let Some(store) = store_with_class(&operator).await else {
            return;
        };
        let api = Api::new_with_kubernetes_endpoint(Arc::clone(&store), Ipv4Addr::LOCALHOST, 6443)
            .await
            .expect("api seeds");
        drop(api);
        assert!(seed_json(&store, "/registry/storageclasses/local-path")
            .await
            .is_none());
        let list = store
            .list(ListSelect::new("/registry/storageclasses/"))
            .await
            .expect("list classes");
        assert_eq!(list.items.len(), 1, "no second default class");
    }

    /// # Panics
    /// Panics when an operator-edited local-path class is reseeded.
    #[tokio::test]
    async fn existing_local_path_without_default_is_preserved() {
        let local = json!({
            "apiVersion": "storage.k8s.io/v1",
            "kind": "StorageClass",
            "metadata": {
                "name": "local-path",
                "annotations": {"storageclass.kubernetes.io/is-default-class": "false"}
            },
            "provisioner": "h3s.io/local-path"
        });
        let Some(store) = store_with_class(&local).await else {
            return;
        };
        let api = Api::new_with_kubernetes_endpoint(Arc::clone(&store), Ipv4Addr::LOCALHOST, 6443)
            .await
            .expect("api seeds");
        drop(api);
        let class = seed_json(&store, "/registry/storageclasses/local-path")
            .await
            .expect("local-path preserved");
        assert_eq!(
            class.pointer("/metadata/annotations/storageclass.kubernetes.io~1is-default-class"),
            Some(&json!("false"))
        );
        let list = store
            .list(ListSelect::new("/registry/storageclasses/"))
            .await
            .expect("list classes");
        assert_eq!(list.items.len(), 1, "operator edits not clobbered");
    }

    /// # Panics
    /// Panics when reseeding clobbers the Service or duplicates the slice.
    #[tokio::test]
    async fn kubernetes_service_reseed_is_idempotent() {
        let Some((store, api)) = seeded_store().await else {
            return;
        };
        let service = seed_json(&store, "/registry/services/default/kubernetes")
            .await
            .expect("seeded Service present");
        let uid = service.pointer("/metadata/uid").cloned();
        kubernetes_service(&api, Ipv4Addr::new(10, 0, 0, 5), 9443)
            .await
            .expect("idempotent reseed");
        let again = seed_json(&store, "/registry/services/default/kubernetes")
            .await
            .expect("service again");
        assert_eq!(again.pointer("/metadata/uid").cloned(), uid);
        let list = store
            .list(ListSelect::new("/registry/endpointslices/default/"))
            .await
            .expect("list slices");
        assert_eq!(list.items.len(), 1, "no duplicate EndpointSlice");
    }
}
