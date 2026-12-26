//! Integration checks for DaemonSet, StatefulSet, Job, CronJob, and NetworkPolicy APIs.
mod common;
use common::Server;
use http_body_util::BodyExt;
use serde_json::{json, Value};

const TABLE_V1: &str = "application/json;as=Table;v=v1;g=meta.k8s.io";

/// Fetches a JSON response using the Kubernetes v1 Table `Accept` header.
///
/// # Panics
/// Panics if reading the HTTP response body fails.
async fn get_table(s: &Server, path: &str) -> (u16, Value) {
    let resp = s
        .raw(s.admin(), "GET", path, json!({}), &[("accept", TABLE_V1)])
        .await;
    let status = resp.status().as_u16();
    let Ok(collected) = resp.into_body().collect().await else {
        return (status, Value::Null);
    };
    (
        status,
        serde_json::from_slice(&collected.to_bytes()).unwrap_or(Value::Null),
    )
}

fn workload_fixtures() -> Vec<(&'static str, &'static str, Value, Option<Value>)> {
    vec![
        (
            "/apis/apps/v1/namespaces/wn-ns/daemonsets",
            "agent",
            json!({"apiVersion":"apps/v1","kind":"DaemonSet","metadata":{"name":"agent"},"spec":{"selector":{"matchLabels":{"app":"agent"}},"template":{"metadata":{"labels":{"app":"agent"}},"spec":{"containers":[{"name":"a","image":"a:1"}]}}}}),
            Some(json!({"desiredNumberScheduled": 2, "numberReady": 1})),
        ),
        (
            "/apis/apps/v1/namespaces/wn-ns/statefulsets",
            "db",
            json!({"apiVersion":"apps/v1","kind":"StatefulSet","metadata":{"name":"db"},"spec":{"serviceName":"db","replicas":3,"selector":{"matchLabels":{"app":"db"}},"template":{"metadata":{"labels":{"app":"db"}},"spec":{"containers":[{"name":"p","image":"pg:18"}]}}}}),
            Some(json!({"readyReplicas": 2})),
        ),
        (
            "/apis/batch/v1/namespaces/wn-ns/jobs",
            "once",
            json!({"apiVersion":"batch/v1","kind":"Job","metadata":{"name":"once"},"spec":{"completions":1,"template":{"spec":{"restartPolicy":"Never","containers":[{"name":"j","image":"j:1"}]}}}}),
            Some(json!({"succeeded": 1, "conditions": [{"type": "Complete", "status": "True"}]})),
        ),
        (
            "/apis/batch/v1/namespaces/wn-ns/cronjobs",
            "nightly",
            json!({"apiVersion":"batch/v1","kind":"CronJob","metadata":{"name":"nightly"},"spec":{"schedule":"0 * * * *","jobTemplate":{"spec":{"template":{"spec":{"restartPolicy":"Never","containers":[{"name":"c","image":"c:1"}]}}}}}}),
            Some(json!({"active": []})),
        ),
        (
            "/apis/networking.k8s.io/v1/namespaces/wn-ns/networkpolicies",
            "deny-all",
            json!({"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"deny-all"},"spec":{"podSelector":{"matchLabels":{"app":"api"}},"policyTypes":["Ingress"]}}),
            None,
        ),
    ]
}

/// Verifies `/apis` and `/apis/batch/v1` discovery expose new resources and status subresources.
///
/// # Panics
/// Panics if discovery omits `batch`, `jobs`, `cronjobs`, or their `/status` entries.
#[tokio::test]
async fn discovery_exposes_batch_v1_group_and_status_subresources() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let (_, apis) = s.json(s.admin(), "GET", "/apis", json!({})).await;
    let has_batch = apis
        .get("groups")
        .and_then(Value::as_array)
        .is_some_and(|groups| {
            groups
                .iter()
                .any(|g| g.get("name").and_then(Value::as_str) == Some("batch"))
        });
    assert!(has_batch, "missing batch group in {apis}");
    let (code, batch) = s.json(s.admin(), "GET", "/apis/batch/v1", json!({})).await;
    assert_eq!(code, 200, "{batch}");
    let names: Vec<&str> = batch
        .get("resources")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .filter_map(|r| r.get("name").and_then(Value::as_str))
        .collect();
    for expected in ["jobs", "jobs/status", "cronjobs", "cronjobs/status"] {
        assert!(names.contains(&expected), "missing {expected} in {names:?}");
    }
}

/// Verifies CRUD, `/status` routing, and server-side Table rendering for all five kinds.
///
/// # Panics
/// Panics if create, status update/rejection, or Table response differs from expectation.
#[tokio::test]
async fn new_workload_and_netpol_kinds_support_crud_status_and_table() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("wn-ns").await;
    for (collection, name, manifest, status_patch) in workload_fixtures() {
        let (code, created) = s.json(s.admin(), "POST", collection, manifest).await;
        assert_eq!(code, 201, "{collection}: {created}");
        if let Some(status) = status_patch {
            let status_path = format!("{collection}/{name}/status");
            let rv = created
                .pointer("/metadata/resourceVersion")
                .cloned()
                .unwrap_or(Value::Null);
            let body = json!({"apiVersion":created.get("apiVersion"),"kind":created.get("kind"),"metadata":{"name":name,"namespace":"wn-ns","resourceVersion":rv},"status":status});
            let (code, updated) = s.json(s.admin(), "PUT", &status_path, body).await;
            assert_eq!(code, 200, "{status_path}: {updated}");
        } else {
            let (code, _) = s
                .json(
                    s.admin(),
                    "GET",
                    &format!("{collection}/{name}/status"),
                    json!({}),
                )
                .await;
            assert_eq!(code, 404, "{collection} must not expose /status");
        }
        let (code, table) = get_table(&s, collection).await;
        assert_eq!(code, 200, "table {collection}: {table}");
        assert_eq!(table.get("kind").and_then(Value::as_str), Some("Table"));
        assert_eq!(
            table.pointer("/rows/0/cells/0").and_then(Value::as_str),
            Some(name)
        );
    }
}

/// Verifies seeded ClusterRoles and ClusterRoleBindings exist for all new controllers.
///
/// # Panics
/// Panics if any expected controller ClusterRole or ClusterRoleBinding is missing.
#[tokio::test]
async fn seeded_controller_clusterroles_cover_new_workloads_and_netpol() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    for role in [
        "h3s-daemonset-controller",
        "h3s-statefulset-controller",
        "h3s-job-controller",
        "h3s-cronjob-controller",
        "h3s-coredns-controller",
        "h3s-namespace-controller",
        "h3s-workload-gc",
    ] {
        let (code, body) = s
            .json(
                s.admin(),
                "GET",
                &format!("/apis/rbac.authorization.k8s.io/v1/clusterroles/{role}"),
                json!({}),
            )
            .await;
        assert_eq!(code, 200, "{role}: {body}");
        let (code, binding) = s
            .json(
                s.admin(),
                "GET",
                &format!("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/{role}"),
                json!({}),
            )
            .await;
        assert_eq!(code, 200, "binding {role}: {binding}");
    }
}
