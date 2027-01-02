//! Event-driven `policy/v1` PodDisruptionBudget status controller.
use super::{list, status, text, timestamp};
use crate::Error;
use futures_util::StreamExt;
use h3s_api::pdb::compute_pdb_status;
use k8s_openapi::api::{core::v1::Pod, policy::v1::PodDisruptionBudget};
use kube::{
    runtime::{watcher, WatchStreamExt},
    Api, Client,
};
use serde_json::Value;
use std::time::Duration;

/// Leader-gated identity used by the DisruptionController.
pub const DISRUPTION_CONTROLLER_ID: &str = "system:h3s:disruption-controller";

/// Reconciles one PodDisruptionBudget status from the namespace Pods.
///
/// # Errors
/// Returns API, list, or serialization errors while reading or updating the PDB.
pub async fn disruption_once(client: &Client, namespace: &str, name: &str) -> Result<(), Error> {
    let pdbs = Api::<PodDisruptionBudget>::namespaced(client.clone(), namespace);
    let Some(pdb) = pdbs.get_opt(name).await? else {
        return Ok(());
    };
    let pdb = serde_json::to_value(pdb)?;
    let pods = list(&Api::<Pod>::namespaced(client.clone(), namespace)).await?;
    let desired = compute_pdb_status(&pdb, &pods, &timestamp()).into_value();
    status(&pdbs, &pdb, desired).await
}

/// Reconciles every PodDisruptionBudget in the cluster.
///
/// # Errors
/// Returns API or serialization errors while listing or updating PDBs.
async fn reconcile_all(client: &Client) -> Result<(), Error> {
    let pdbs = list(&Api::<PodDisruptionBudget>::all(client.clone())).await?;
    for pdb in pdbs {
        let metadata = pdb.get("metadata").unwrap_or(&Value::Null);
        disruption_once(
            client,
            text(metadata, "namespace")?,
            text(metadata, "name")?,
        )
        .await?;
    }
    Ok(())
}

/// Runs the event-driven PDB status controller with a periodic expiry tick.
///
/// # Errors
/// Returns `Error::Stopped` if the watch stream terminates unexpectedly.
pub async fn run_disruption_controller(client: Client) -> Result<(), Error> {
    let mut pdbs = Box::pin(
        watcher(
            Api::<PodDisruptionBudget>::all(client.clone()),
            watcher::Config::default(),
        )
        .default_backoff(),
    );
    let mut pods = Box::pin(
        watcher(Api::<Pod>::all(client.clone()), watcher::Config::default()).default_backoff(),
    );
    let mut tick = tokio::time::interval(Duration::from_secs(30));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = pdbs.next() => {}
            _ = pods.next() => {}
            _ = tick.tick() => {}
        }
        if let Err(error) = reconcile_all(&client).await {
            use std::io::Write;
            drop(writeln!(
                std::io::stderr(),
                "Disruption controller: {error}"
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::MockApi;
    use serde_json::json;

    const PDB_PATH: &str = "/apis/policy/v1/namespaces/default/poddisruptionbudgets/guard";
    const STATUS_PATH: &str =
        "/apis/policy/v1/namespaces/default/poddisruptionbudgets/guard/status";
    const PODS_PATH: &str = "/api/v1/namespaces/default/pods";

    fn pdb_fixture(status: Value) -> Value {
        let mut pdb = json!({
            "apiVersion": "policy/v1",
            "kind": "PodDisruptionBudget",
            "metadata": {
                "name": "guard",
                "namespace": "default",
                "uid": "pdb-1",
                "resourceVersion": "1",
                "generation": 1
            },
            "spec": {"minAvailable": 1, "selector": {"matchLabels": {"app": "web"}}},
            "status": {}
        });
        if let Some(object) = pdb.as_object_mut() {
            object.insert("status".into(), status);
        }
        pdb
    }

    fn pod_fixture(name: &str, ready: bool) -> Value {
        let state = if ready { "True" } else { "False" };
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": name,
                "namespace": "default",
                "uid": format!("uid-{name}"),
                "resourceVersion": "1",
                "labels": {"app": "web"}
            },
            "spec": {"containers": []},
            "status": {
                "phase": "Running",
                "conditions": [{
                    "type": "Ready",
                    "status": state,
                    "lastTransitionTime": "2020-01-01T00:00:00Z"
                }]
            }
        })
    }

    fn list_body(items: &[Value]) -> Value {
        json!({"apiVersion": "v1", "kind": "List",
               "metadata": {"resourceVersion": "1"}, "items": items})
    }

    /// # Panics
    /// Panics when the fake API fixture cannot be created or queried.
    async fn reconcile_case(pdb: Value, pods: &[Value]) -> (MockApi, Result<(), Error>) {
        let api = MockApi::start().await;
        api.route("GET", PDB_PATH, 200, pdb.clone());
        api.route("GET", PODS_PATH, 200, list_body(pods));
        api.route("PUT", STATUS_PATH, 200, pdb);
        let result = disruption_once(&api.client, "default", "guard").await;
        (api, result)
    }

    fn put_body(api: &MockApi) -> Value {
        api.requests()
            .into_iter()
            .find(|(method, path, _)| method == "PUT" && path == STATUS_PATH)
            .map(|(_, _, body)| body)
            .unwrap_or(Value::Null)
    }

    /// # Panics
    /// Panics when creating a PDB status does not compute expected counters.
    #[tokio::test]
    async fn disruption_once_computes_initial_status_on_create() {
        let pods = [pod_fixture("one", true), pod_fixture("two", true)];
        let (api, result) = reconcile_case(pdb_fixture(json!({})), &pods).await;
        assert!(result.is_ok(), "create reconcile: {result:?}");
        let body = put_body(&api);
        assert_eq!(
            body.pointer("/status/expectedPods"),
            Some(&json!(2)),
            "expected"
        );
        assert_eq!(
            body.pointer("/status/currentHealthy"),
            Some(&json!(2)),
            "healthy"
        );
        assert_eq!(
            body.pointer("/status/desiredHealthy"),
            Some(&json!(1)),
            "desired"
        );
        assert_eq!(
            body.pointer("/status/disruptionsAllowed"),
            Some(&json!(1)),
            "allowed"
        );
        assert_eq!(
            body.pointer("/status/observedGeneration"),
            Some(&json!(1)),
            "generation"
        );
        assert_eq!(
            body.pointer("/status/conditions/0/status"),
            Some(&json!("True")),
            "condition status"
        );
        assert_eq!(
            body.pointer("/status/conditions/0/reason"),
            Some(&json!("SufficientPods")),
            "condition reason"
        );
    }

    /// # Panics
    /// Panics when status updates ignore stale generation or counters.
    #[tokio::test]
    async fn disruption_once_updates_stale_status() {
        let old = json!({
            "expectedPods": 0,
            "currentHealthy": 0,
            "desiredHealthy": 0,
            "disruptionsAllowed": 0,
            "observedGeneration": 0,
            "conditions": [{
                "type": "DisruptionAllowed",
                "status": "True",
                "observedGeneration": 0,
                "lastTransitionTime": "2020-01-01T00:00:00Z",
                "reason": "SufficientPods",
                "message": "old"
            }]
        });
        let pods = [pod_fixture("one", false)];
        let (api, result) = reconcile_case(pdb_fixture(old), &pods).await;
        assert!(result.is_ok(), "update reconcile: {result:?}");
        let body = put_body(&api);
        assert_eq!(
            body.pointer("/status/expectedPods"),
            Some(&json!(1)),
            "expected"
        );
        assert_eq!(
            body.pointer("/status/currentHealthy"),
            Some(&json!(0)),
            "healthy"
        );
        let condition = body.pointer("/status/conditions/0");
        assert_eq!(
            condition.and_then(|c| c.pointer("/status")),
            Some(&json!("False"))
        );
        assert_eq!(
            condition.and_then(|c| c.pointer("/reason")),
            Some(&json!("InsufficientPods"))
        );
    }

    /// # Panics
    /// Panics when a Pod becoming Ready does not update allowed disruptions.
    #[tokio::test]
    async fn disruption_once_updates_when_pod_becomes_ready() {
        let old = json!({
            "expectedPods": 2,
            "currentHealthy": 1,
            "desiredHealthy": 1,
            "disruptionsAllowed": 0,
            "observedGeneration": 1,
            "conditions": [{
                "type": "DisruptionAllowed",
                "status": "False",
                "observedGeneration": 1,
                "lastTransitionTime": "2020-01-01T00:00:00Z",
                "reason": "InsufficientPods",
                "message": ""
            }]
        });
        let pods = [pod_fixture("one", true), pod_fixture("two", true)];
        let (api, result) = reconcile_case(pdb_fixture(old), &pods).await;
        assert!(result.is_ok(), "pod-ready reconcile: {result:?}");
        let body = put_body(&api);
        assert_eq!(
            body.pointer("/status/currentHealthy"),
            Some(&json!(2)),
            "healthy"
        );
        assert_eq!(
            body.pointer("/status/disruptionsAllowed"),
            Some(&json!(1)),
            "allowed"
        );
        let condition = body.pointer("/status/conditions/0");
        assert_eq!(
            condition.and_then(|c| c.pointer("/status")),
            Some(&json!("True"))
        );
        assert_eq!(
            condition.and_then(|c| c.pointer("/reason")),
            Some(&json!("SufficientPods"))
        );
    }

    /// # Panics
    /// Panics when Pod deletion does not update status counts.
    #[tokio::test]
    async fn disruption_once_updates_when_pod_is_deleted() {
        let old = json!({
            "expectedPods": 2,
            "currentHealthy": 2,
            "desiredHealthy": 1,
            "disruptionsAllowed": 1,
            "observedGeneration": 1,
            "conditions": [{
                "type": "DisruptionAllowed",
                "status": "True",
                "observedGeneration": 1,
                "lastTransitionTime": "2020-01-01T00:00:00Z",
                "reason": "SufficientPods",
                "message": ""
            }]
        });
        let pods = [pod_fixture("one", true)];
        let (api, result) = reconcile_case(pdb_fixture(old), &pods).await;
        assert!(result.is_ok(), "pod-delete reconcile: {result:?}");
        let body = put_body(&api);
        assert_eq!(
            body.pointer("/status/expectedPods"),
            Some(&json!(1)),
            "expected"
        );
        assert_eq!(
            body.pointer("/status/currentHealthy"),
            Some(&json!(1)),
            "healthy"
        );
        assert_eq!(
            body.pointer("/status/disruptionsAllowed"),
            Some(&json!(0)),
            "allowed"
        );
        assert_eq!(
            body.pointer("/status/conditions/0/status"),
            Some(&json!("False")),
            "condition false"
        );
    }

    /// # Panics
    /// Panics when unchanged status still writes or loses preserved fields.
    #[tokio::test]
    async fn disruption_once_noop_when_status_matches() {
        let current = json!({
            "expectedPods": 2,
            "currentHealthy": 2,
            "desiredHealthy": 1,
            "disruptionsAllowed": 1,
            "observedGeneration": 1,
            "conditions": [{
                "type": "DisruptionAllowed",
                "status": "True",
                "observedGeneration": 1,
                "lastTransitionTime": "2020-01-01T00:00:00Z",
                "reason": "SufficientPods",
                "message": ""
            }]
        });
        let pods = [pod_fixture("one", true), pod_fixture("two", true)];
        let (api, result) = reconcile_case(pdb_fixture(current), &pods).await;
        assert!(result.is_ok(), "noop reconcile: {result:?}");
        assert_eq!(put_body(&api), Value::Null, "no status PUT on no-op");
    }

    /// # Panics
    /// Panics when missing PDB or pod listing errors are mishandled.
    #[tokio::test]
    async fn disruption_once_handles_missing_pdb_and_pod_errors() {
        let api = MockApi::start().await;
        assert!(
            disruption_once(&api.client, "default", "guard")
                .await
                .is_ok(),
            "missing PDB is a no-op"
        );
        assert_eq!(api.requests().len(), 1, "only the PDB GET ran");
        let api = MockApi::start().await;
        api.route("GET", PDB_PATH, 200, pdb_fixture(json!({})));
        assert!(
            disruption_once(&api.client, "default", "guard")
                .await
                .is_err(),
            "missing pod list surfaces error"
        );
    }

    /// # Panics
    /// Panics when reconcile_all misses a PDB or propagates empty-list errors.
    #[tokio::test]
    async fn reconcile_all_walks_pdbs_and_propagates_list_errors() {
        let pdb = pdb_fixture(json!({}));
        let api = MockApi::start().await;
        api.route(
            "GET",
            "/apis/policy/v1/poddisruptionbudgets",
            200,
            list_body(std::slice::from_ref(&pdb)),
        );
        api.route("GET", PDB_PATH, 200, pdb.clone());
        api.route(
            "GET",
            PODS_PATH,
            200,
            list_body(&[pod_fixture("one", true)]),
        );
        api.route("PUT", STATUS_PATH, 200, pdb);
        assert!(
            reconcile_all(&api.client).await.is_ok(),
            "reconciles listed PDB"
        );
        assert_ne!(put_body(&api), Value::Null, "status PUT observed");
        let empty = MockApi::start().await;
        assert!(
            reconcile_all(&empty.client).await.is_err(),
            "list failure surfaces"
        );
    }

    /// # Panics
    /// Panics when the watch loop exits early or fails clean cancellation.
    #[tokio::test]
    async fn disruption_controller_stays_pending_and_cancels_cleanly() {
        let api = MockApi::start().await;
        let mut task = tokio::spawn(run_disruption_controller(api.client.clone()));
        let outcome = tokio::time::timeout(Duration::from_millis(80), &mut task).await;
        assert!(outcome.is_err(), "controller loop returned early");
        task.abort();
        let joined = task.await;
        assert!(
            joined.is_err_and(|error| error.is_cancelled()),
            "clean cancellation"
        );
    }
}
