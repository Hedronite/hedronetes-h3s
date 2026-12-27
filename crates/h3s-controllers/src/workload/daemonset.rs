//! Event-driven DaemonSet controller reconciling one Pod per eligible Node.
use crate::workload::{
    active, available, delete, list, owned, owner, ready, status, template_metadata, ValueAt,
};
use crate::Error;
use futures_util::StreamExt;
use k8s_openapi::api::apps::v1::DaemonSet;
use k8s_openapi::api::core::v1::{Node, Pod};
use kube::api::PostParams;
use kube::runtime::controller::Action;
use kube::runtime::reflector::{self, ObjectRef};
use kube::runtime::{watcher, Controller};
use kube::{Api, Client, ResourceExt};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

/// Identity presented by the leader-gated DaemonSet controller.
pub const DAEMONSET_CONTROLLER_ID: &str = "system:h3s:daemonset-controller";

/// Label storing the deterministic `spec.template` digest on owned DaemonSet Pods.
const REVISION_HASH_LABEL: &str = "controller-revision-hash";

/// Standard node-condition taint keys tolerated by DaemonSet Pods unless overridden.
const DEFAULT_TOLERATED_KEYS: &[&str] = &[
    "node.kubernetes.io/not-ready",
    "node.kubernetes.io/unreachable",
    "node.kubernetes.io/disk-pressure",
    "node.kubernetes.io/memory-pressure",
    "node.kubernetes.io/pid-pressure",
    "node.kubernetes.io/unschedulable",
];

struct DsPlan {
    desired: usize,
    current: usize,
    ready: usize,
    misscheduled: usize,
    updated: usize,
    available: usize,
    to_create: Vec<String>,
    to_delete: Vec<Value>,
}

/// Computes a deterministic 10-hex digest of a DaemonSet's `spec.template`.
fn template_hash(ds: &Value) -> String {
    let bytes = serde_json::to_vec(ds.at("spec").at("template")).unwrap_or_default();
    let digest = Sha256::digest(&bytes);
    let mut hex = String::with_capacity(10);
    for byte in digest.iter().take(5) {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

fn node_selector_matches(selector: &Value, labels: &Value) -> bool {
    selector.as_object().is_none_or(|wanted| {
        wanted
            .iter()
            .all(|(k, v)| labels.get(k).is_some_and(|actual| actual == v))
    })
}

fn toleration_effect_matches(tol: &Value, effect: &str) -> bool {
    tol.get("effect")
        .and_then(Value::as_str)
        .is_none_or(|e| e.is_empty() || e == effect)
}

fn toleration_matches_taint(tol: &Value, key: &str, value: &str, effect: &str) -> bool {
    if !toleration_effect_matches(tol, effect) {
        return false;
    }
    let tol_key = tol.get("key").and_then(Value::as_str).unwrap_or("");
    let op = tol
        .get("operator")
        .and_then(Value::as_str)
        .unwrap_or("Equal");
    if op == "Exists" {
        return tol_key.is_empty() || tol_key == key;
    }
    let tol_val = tol.get("value").and_then(Value::as_str).unwrap_or("");
    tol_key == key && tol_val == value
}

fn taint_tolerated(taint: &Value, tolerations: &[Value]) -> bool {
    let effect = taint.get("effect").and_then(Value::as_str).unwrap_or("");
    if !matches!(effect, "NoSchedule" | "NoExecute") {
        return true;
    }
    let key = taint.get("key").and_then(Value::as_str).unwrap_or("");
    if DEFAULT_TOLERATED_KEYS.contains(&key) {
        return true;
    }
    let value = taint.get("value").and_then(Value::as_str).unwrap_or("");
    tolerations
        .iter()
        .any(|tol| toleration_matches_taint(tol, key, value, effect))
}

fn taints_tolerated(node: &Value, ds: &Value) -> bool {
    let taints = node
        .at("spec")
        .at("taints")
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    let tolerations = ds
        .at("spec")
        .at("template")
        .at("spec")
        .at("tolerations")
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    taints
        .iter()
        .all(|taint| taint_tolerated(taint, tolerations))
}

/// Returns `true` when `node` is active, matches `nodeSelector`, and tolerates all taints.
fn node_eligible(ds: &Value, node: &Value) -> bool {
    if !active(node) {
        return false;
    }
    let selector = ds.at("spec").at("template").at("spec").at("nodeSelector");
    node_selector_matches(selector, node.at("metadata").at("labels")) && taints_tolerated(node, ds)
}

fn eligible_node_names(ds: &Value, nodes: &[Value]) -> BTreeSet<String> {
    nodes
        .iter()
        .filter(|node| node_eligible(ds, node))
        .filter_map(|node| node.at("metadata").at("name").as_str().map(str::to_owned))
        .collect()
}

fn pod_revision(pod: &Value) -> &str {
    pod.at("metadata")
        .at("labels")
        .at(REVISION_HASH_LABEL)
        .as_str()
        .unwrap_or("")
}

fn pod_node_name(pod: &Value) -> &str {
    pod.at("spec").at("nodeName").as_str().unwrap_or("")
}

fn is_rolling_update(ds: &Value) -> bool {
    ds.at("spec")
        .at("updateStrategy")
        .at("type")
        .as_str()
        .unwrap_or("RollingUpdate")
        != "OnDelete"
}

fn parse_max_unavailable(ds: &Value, desired: usize) -> usize {
    let raw = ds
        .at("spec")
        .at("updateStrategy")
        .at("rollingUpdate")
        .at("maxUnavailable");
    if let Some(n) = raw.as_i64() {
        return usize::try_from(n.max(1)).unwrap_or(1);
    }
    if let Some(pct) = raw.as_str().and_then(|s| s.strip_suffix('%')) {
        if let Ok(p) = pct.parse::<usize>() {
            return (desired.saturating_mul(p)).div_ceil(100).max(1);
        }
    }
    1
}

fn group_owned_pods<'a>(ds: &Value, pods: &'a [Value]) -> BTreeMap<String, Vec<&'a Value>> {
    let mut by_node: BTreeMap<String, Vec<&'a Value>> = BTreeMap::new();
    for pod in pods.iter().filter(|p| owned(p, ds) && active(p)) {
        by_node
            .entry(pod_node_name(pod).to_owned())
            .or_default()
            .push(pod);
    }
    by_node
}

fn pick_kept_pod<'a>(pods: &[&'a Value], desired_hash: &str) -> Option<&'a Value> {
    pods.iter()
        .copied()
        .find(|p| pod_revision(p) == desired_hash)
        .or_else(|| pods.first().copied())
}

fn collect_node_pods(
    node_pods: Vec<&Value>,
    desired_hash: &str,
    plan: &mut DsPlan,
    stale: &mut Vec<Value>,
) {
    let Some(kept) = pick_kept_pod(&node_pods, desired_hash) else {
        return;
    };
    let kept_uid = kept.at("metadata").at("uid").as_str();
    for pod in node_pods {
        if pod.at("metadata").at("uid").as_str() != kept_uid {
            plan.to_delete.push(pod.clone());
        }
    }
    plan.current += 1;
    plan.ready += usize::from(ready(kept));
    plan.available += usize::from(available(kept, 0));
    if pod_revision(kept) == desired_hash {
        plan.updated += 1;
    } else {
        stale.push(kept.clone());
    }
}

fn compute_plan(ds: &Value, nodes: &[Value], pods: &[Value], hash: &str) -> DsPlan {
    let eligible = eligible_node_names(ds, nodes);
    let mut by_node = group_owned_pods(ds, pods);
    let mut plan = DsPlan {
        desired: eligible.len(),
        current: 0,
        ready: 0,
        misscheduled: 0,
        updated: 0,
        available: 0,
        to_create: Vec::new(),
        to_delete: Vec::new(),
    };
    let mut stale = Vec::new();
    for node_name in &eligible {
        match by_node.remove(node_name) {
            Some(node_pods) => collect_node_pods(node_pods, hash, &mut plan, &mut stale),
            None => plan.to_create.push(node_name.clone()),
        }
    }
    for extra_pods in by_node.into_values() {
        plan.misscheduled += extra_pods.len();
        plan.to_delete.extend(extra_pods.into_iter().cloned());
    }
    if is_rolling_update(ds) {
        let budget = parse_max_unavailable(ds, plan.desired);
        plan.to_delete.extend(stale.into_iter().take(budget));
    }
    plan
}

fn merged_pod_labels(ds: &Value, hash: &str) -> Value {
    let mut labels = serde_json::Map::new();
    if let Some(tpl) = ds
        .at("spec")
        .at("template")
        .at("metadata")
        .at("labels")
        .as_object()
    {
        for (k, v) in tpl {
            labels.insert(k.clone(), v.clone());
        }
    }
    labels.insert(REVISION_HASH_LABEL.to_owned(), json!(hash));
    Value::Object(labels)
}

/// Builds a DaemonSet-owned Pod scheduled directly onto `node_name`.
///
/// # Errors
/// Returns `Error::Invalid` when the DaemonSet lacks name, namespace, uid, or valid template metadata.
fn build_pod(ds: &Value, node_name: &str, hash: &str) -> Result<Value, Error> {
    let ds_name = ds
        .at("metadata")
        .at("name")
        .as_str()
        .ok_or(Error::Invalid("DaemonSet name missing"))?;
    let namespace = ds
        .at("metadata")
        .at("namespace")
        .as_str()
        .ok_or(Error::Invalid("DaemonSet namespace missing"))?;
    let mut meta = template_metadata(ds.at("spec").at("template"))?;
    if let Some(map) = meta.as_object_mut() {
        map.insert("generateName".into(), json!(format!("{ds_name}-")));
        map.insert("namespace".into(), json!(namespace));
        map.insert("labels".into(), merged_pod_labels(ds, hash));
        map.insert("ownerReferences".into(), json!([owner(ds)]));
    }
    let mut spec = ds.at("spec").at("template").at("spec").clone();
    if let Some(map) = spec.as_object_mut() {
        map.insert("nodeName".into(), json!(node_name));
    }
    Ok(json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": meta,
        "spec": spec
    }))
}

fn daemonset_status(ds: &Value, plan: &DsPlan) -> Value {
    json!({
        "desiredNumberScheduled": plan.desired,
        "currentNumberScheduled": plan.current,
        "numberReady": plan.ready,
        "numberMisscheduled": plan.misscheduled,
        "updatedNumberScheduled": plan.updated,
        "numberAvailable": plan.available,
        "observedGeneration": ds.at("metadata").at("generation"),
    })
}

/// # Errors
/// Returns API or serialization errors while reading the DaemonSet.
async fn live_daemonset(api: &Api<DaemonSet>, name: &str) -> Result<Option<Value>, Error> {
    let Some(ds) = api.get_opt(name).await? else {
        return Ok(None);
    };
    let val = serde_json::to_value(ds)?;
    Ok(active(&val).then_some(val))
}

/// # Errors
/// Returns API errors while deleting stale or misscheduled Pods.
async fn delete_pods(pods_api: &Api<Pod>, pods: &[Value]) -> Result<(), Error> {
    for pod in pods {
        delete(pods_api, pod).await?;
    }
    Ok(())
}

/// # Errors
/// Returns API, serialization, or validation errors while creating Pods.
async fn create_pods(
    pods_api: &Api<Pod>,
    ds: &Value,
    nodes: &[String],
    hash: &str,
) -> Result<(), Error> {
    for node_name in nodes {
        let pod: Pod = serde_json::from_value(build_pod(ds, node_name, hash)?)?;
        pods_api.create(&PostParams::default(), &pod).await?;
    }
    Ok(())
}

/// # Errors
/// Returns API, serialization, or validation errors while deleting or creating Pods.
async fn apply_plan(
    pods_api: &Api<Pod>,
    ds: &Value,
    plan: &DsPlan,
    hash: &str,
) -> Result<(), Error> {
    delete_pods(pods_api, &plan.to_delete).await?;
    create_pods(pods_api, ds, &plan.to_create, hash).await
}

/// Reconciles one DaemonSet against current cluster Nodes and namespaced Pods.
///
/// # Errors
/// Returns API, serialization, or validation errors encountered during reconciliation.
pub async fn daemonset_once(client: &Client, namespace: &str, name: &str) -> Result<(), Error> {
    let api = Api::<DaemonSet>::namespaced(client.clone(), namespace);
    let Some(ds) = live_daemonset(&api, name).await? else {
        return Ok(());
    };
    let nodes = list(&Api::<Node>::all(client.clone())).await?;
    let pods_api = Api::<Pod>::namespaced(client.clone(), namespace);
    let pods = list(&pods_api).await?;
    let hash = template_hash(&ds);
    let plan = compute_plan(&ds, &nodes, &pods, &hash);
    apply_plan(&pods_api, &ds, &plan, &hash).await?;
    status(&api, &ds, daemonset_status(&ds, &plan)).await
}

fn all_daemonset_refs(store: &reflector::Store<DaemonSet>) -> Vec<ObjectRef<DaemonSet>> {
    store
        .state()
        .into_iter()
        .map(|ds| ObjectRef::from_obj(&*ds))
        .collect()
}

/// Runs the event-driven DaemonSet controller watching DaemonSets, Pods, and Nodes.
///
/// # Errors
/// Returns `Error::Stopped` if the controller stream terminates unexpectedly.
pub async fn run_daemonset_controller(client: Client) -> Result<(), Error> {
    let controller = Controller::new(
        Api::<DaemonSet>::all(client.clone()),
        watcher::Config::default(),
    );
    let node_reader = controller.store();
    controller
        .owns(Api::<Pod>::all(client.clone()), watcher::Config::default())
        .watches(
            Api::<Node>::all(client.clone()),
            watcher::Config::default(),
            move |_| all_daemonset_refs(&node_reader),
        )
        .run(
            |ds, client: Arc<Client>| async move {
                let ns = ds
                    .namespace()
                    .ok_or(Error::Invalid("DaemonSet namespace missing"))?;
                daemonset_once(&client, &ns, &ds.name_any()).await?;
                Ok(Action::await_change())
            },
            |_, _: &Error, _| Action::requeue(Duration::from_secs(5)),
            Arc::new(client),
        )
        .for_each(|result| async move {
            drop(result);
        })
        .await;
    Err(Error::Stopped)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ds(strategy: &str) -> Value {
        json!({
            "apiVersion": "apps/v1",
            "kind": "DaemonSet",
            "metadata": {"name": "agent", "namespace": "default", "uid": "ds-1", "generation": 2},
            "spec": {
                "selector": {"matchLabels": {"app": "agent"}},
                "updateStrategy": {"type": strategy},
                "template": {
                    "metadata": {"labels": {"app": "agent"}},
                    "spec": {
                        "nodeSelector": {"role": "worker"},
                        "tolerations": [{"key": "dedicated", "operator": "Equal", "value": "gpu", "effect": "NoSchedule"}],
                        "containers": [{"name": "c", "image": "img:v1"}]
                    }
                }
            }
        })
    }

    fn sample_node(name: &str, labels: &Value, taints: &Value) -> Value {
        json!({
            "metadata": {"name": name, "labels": labels},
            "spec": {"taints": taints}
        })
    }

    fn sample_pod(uid: &str, node: &str, hash: &str, is_ready: bool) -> Value {
        let phase = if is_ready { "Running" } else { "Pending" };
        let status = if is_ready {
            json!({"phase": phase, "conditions": [{"type": "Ready", "status": "True"}]})
        } else {
            json!({"phase": phase})
        };
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": format!("agent-{uid}"),
                "namespace": "default",
                "uid": uid,
                "labels": {"app": "agent", REVISION_HASH_LABEL: hash},
                "ownerReferences": [{"apiVersion": "apps/v1", "kind": "DaemonSet", "name": "agent", "uid": "ds-1", "controller": true}]
            },
            "spec": {"nodeName": node},
            "status": status
        })
    }

    /// # Panics
    /// Panics if nodeSelector matching or taint/toleration checks drift.
    #[test]
    fn node_eligibility_checks_selector_taints_and_default_tolerations() {
        let ds = sample_ds("RollingUpdate");
        let ok_node = sample_node(
            "n1",
            &json!({"role": "worker"}),
            &json!([
                {"key": "node.kubernetes.io/unschedulable", "effect": "NoSchedule"},
                {"key": "dedicated", "value": "gpu", "effect": "NoSchedule"},
                {"key": "info", "value": "x", "effect": "PreferNoSchedule"}
            ]),
        );
        assert!(node_eligible(&ds, &ok_node), "matching node eligible");
        let bad_label = sample_node("n2", &json!({"role": "other"}), &json!([]));
        assert!(!node_eligible(&ds, &bad_label), "selector mismatch");
        let bad_taint = sample_node(
            "n3",
            &json!({"role": "worker"}),
            &json!([{"key": "dedicated", "value": "cpu", "effect": "NoSchedule"}]),
        );
        assert!(!node_eligible(&ds, &bad_taint), "untolerated taint");
        let deleting = json!({"metadata": {"name": "n4", "deletionTimestamp": "2025-01-01T00:00:00Z", "labels": {"role": "worker"}}});
        assert!(!node_eligible(&ds, &deleting), "deleting node skipped");
        assert!(toleration_matches_taint(
            &json!({"key": "k", "operator": "Exists"}),
            "k",
            "any",
            "NoExecute"
        ));
        assert!(toleration_matches_taint(
            &json!({"operator": "Exists"}),
            "any",
            "v",
            "NoSchedule"
        ));
        assert!(!toleration_matches_taint(
            &json!({"key": "k", "effect": "NoSchedule"}),
            "k",
            "",
            "NoExecute"
        ));
    }

    /// # Panics
    /// Panics if template hash, maxUnavailable parsing, or plan generation drifts.
    #[test]
    fn template_hash_and_max_unavailable_cover_edge_cases() {
        let mut ds = sample_ds("RollingUpdate");
        let h1 = template_hash(&ds);
        assert_eq!(h1.len(), 10, "10-hex hash");
        assert_eq!(h1, template_hash(&ds), "deterministic hash");
        if let Some(c) = ds.pointer_mut("/spec/template/spec/containers/0/image") {
            *c = json!("img:v2");
        }
        assert_ne!(h1, template_hash(&ds), "image change alters hash");
        assert_eq!(parse_max_unavailable(&ds, 4), 1, "default 1");
        if let Some(strat) = ds.pointer_mut("/spec/updateStrategy") {
            *strat = json!({"type": "RollingUpdate", "rollingUpdate": {"maxUnavailable": 2}});
        }
        assert_eq!(parse_max_unavailable(&ds, 4), 2, "int maxUnavailable");
        if let Some(strat) = ds.pointer_mut("/spec/updateStrategy") {
            *strat = json!({"type": "RollingUpdate", "rollingUpdate": {"maxUnavailable": "50%"}});
        }
        assert_eq!(parse_max_unavailable(&ds, 3), 2, "pct maxUnavailable ceil");
        if let Some(strat) = ds.pointer_mut("/spec/updateStrategy") {
            *strat = json!({"type": "RollingUpdate", "rollingUpdate": {"maxUnavailable": "bad"}});
        }
        assert_eq!(parse_max_unavailable(&ds, 3), 1, "bad pct falls back to 1");
    }

    /// # Panics
    /// Panics if RollingUpdate/OnDelete planning or Pod building drifts.
    #[test]
    fn compute_plan_handles_create_duplicates_misscheduled_and_strategies() {
        let ds = sample_ds("RollingUpdate");
        let hash = template_hash(&ds);
        let nodes = vec![
            sample_node("n1", &json!({"role": "worker"}), &json!([])),
            sample_node("n2", &json!({"role": "worker"}), &json!([])),
        ];
        let pods = vec![
            sample_pod("p1", "n1", "oldhash", true),
            sample_pod("p2", "n1", &hash, true),
            sample_pod("p3", "removed", &hash, false),
        ];
        let plan = compute_plan(&ds, &nodes, &pods, &hash);
        assert_eq!(plan.desired, 2, "desired");
        assert_eq!(plan.current, 1, "current");
        assert_eq!(plan.ready, 1, "ready");
        assert_eq!(plan.updated, 1, "updated");
        assert_eq!(plan.misscheduled, 1, "misscheduled");
        assert_eq!(plan.to_create, vec!["n2"], "create missing node");
        assert_eq!(plan.to_delete.len(), 2, "delete dup + misscheduled");

        let stale = vec![sample_pod("p1", "n1", "old", true)];
        let roll = compute_plan(&ds, &nodes, &stale, &hash);
        assert_eq!(roll.to_delete.len(), 1, "rolling deletes stale");
        let on_del = compute_plan(&sample_ds("OnDelete"), &nodes, &stale, &hash);
        assert!(on_del.to_delete.is_empty(), "onDelete keeps stale");

        let built = build_pod(&ds, "n2", &hash);
        assert!(built.is_ok(), "build_pod ok");
        if let Ok(pod) = built {
            assert_eq!(pod.pointer("/spec/nodeName"), Some(&json!("n2")));
            assert_eq!(
                pod.pointer("/metadata/labels/controller-revision-hash"),
                Some(&json!(hash))
            );
        }
        let st = daemonset_status(&ds, &plan);
        assert_eq!(st.get("desiredNumberScheduled"), Some(&json!(2)));
        assert_eq!(st.get("observedGeneration"), Some(&json!(2)));
    }

    /// # Panics
    /// Panics if `group_owned_pods` includes unowned or terminating pods or `collect_node_pods` drops `available`.
    #[test]
    fn group_owned_pods_and_available_count_filter_strictly() {
        let ds = sample_ds("RollingUpdate");
        let hash = template_hash(&ds);
        let owned_live = sample_pod("u1", "n1", &hash, true);
        let mut owned_term = sample_pod("u2", "n1", &hash, true);
        if let Some(m) = owned_term
            .get_mut("metadata")
            .and_then(Value::as_object_mut)
        {
            m.insert("deletionTimestamp".into(), json!("2026-01-01T00:00:00Z"));
        }
        let mut unowned_live = sample_pod("u3", "n1", &hash, true);
        if let Some(m) = unowned_live
            .get_mut("metadata")
            .and_then(Value::as_object_mut)
        {
            m.remove("ownerReferences");
        }
        let pod_list = [owned_live.clone(), owned_term, unowned_live];
        let grouped = group_owned_pods(&ds, &pod_list);
        assert_eq!(
            grouped.get("n1").map(Vec::len),
            Some(1),
            "only owned active pod should be grouped"
        );
        let nodes = vec![sample_node("n1", &json!({"role": "worker"}), &json!([]))];
        let plan = compute_plan(&ds, &nodes, &[owned_live], &hash);
        assert_eq!(
            plan.available, 1,
            "ready pod must increment available count to 1"
        );
        assert_eq!(
            daemonset_status(&ds, &plan).get("numberAvailable"),
            Some(&json!(1)),
            "status must carry numberAvailable"
        );
    }
}

#[cfg(test)]
mod api_tests {
    use super::*;
    use crate::test_support::MockApi;
    use kube::runtime::reflector::store;

    fn list_body(items: &[Value]) -> Value {
        json!({"apiVersion": "v1", "kind": "List", "metadata": {"resourceVersion": "1"}, "items": items})
    }

    fn ds_obj(name: &str, uid: &str, deleted: bool) -> Value {
        let mut meta = json!({"name": name, "namespace": "default", "uid": uid, "generation": 1, "resourceVersion": "1"});
        if deleted {
            if let Some(m) = meta.as_object_mut() {
                m.insert("deletionTimestamp".into(), json!("2026-01-01T00:00:00Z"));
            }
        }
        json!({
            "apiVersion": "apps/v1",
            "kind": "DaemonSet",
            "metadata": meta,
            "spec": {
                "selector": {"matchLabels": {"app": "agent"}},
                "updateStrategy": {"type": "RollingUpdate"},
                "template": {
                    "metadata": {"labels": {"app": "agent"}},
                    "spec": {
                        "nodeSelector": {"role": "worker"},
                        "containers": [{"name": "c", "image": "img:v1"}]
                    }
                }
            }
        })
    }

    fn pod_obj(name: &str, node: &str, hash: &str) -> Value {
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": name,
                "namespace": "default",
                "uid": format!("u-{name}"),
                "resourceVersion": "2",
                "labels": {"app": "agent", REVISION_HASH_LABEL: hash},
                "ownerReferences": [{"apiVersion": "apps/v1", "kind": "DaemonSet", "name": "agent", "uid": "ds-1", "controller": true}]
            },
            "spec": {"nodeName": node},
            "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]}
        })
    }

    fn seed_reconcile_routes(api: &MockApi, ds: &Value) {
        let stale = pod_obj("agent-old", "n-old", "old-hash");
        let created = pod_obj("agent-new", "n-new", &template_hash(ds));
        let node = json!({"metadata": {"name": "n-new", "labels": {"role": "worker"}}});
        api.route(
            "GET",
            "/apis/apps/v1/namespaces/default/daemonsets/agent",
            200,
            ds.clone(),
        );
        api.route("GET", "/api/v1/nodes", 200, list_body(&[node]));
        api.route(
            "GET",
            "/api/v1/namespaces/default/pods",
            200,
            list_body(&[stale]),
        );
        api.route(
            "DELETE",
            "/api/v1/namespaces/default/pods/agent-old",
            200,
            json!({"kind": "Status", "status": "Success"}),
        );
        api.route("POST", "/api/v1/namespaces/default/pods", 201, created);
        api.route(
            "PUT",
            "/apis/apps/v1/namespaces/default/daemonsets/agent/status",
            200,
            ds.clone(),
        );
    }

    /// # Panics
    /// Panics if `daemonset_once` does not delete stale pods, create missing pods, and update status.
    #[tokio::test]
    async fn daemonset_once_creates_deletes_and_updates_status() {
        let api = MockApi::start().await;
        seed_reconcile_routes(&api, &ds_obj("agent", "ds-1", false));
        assert!(
            daemonset_once(&api.client, "default", "agent")
                .await
                .is_ok(),
            "daemonset_once should succeed"
        );
        let reqs = api.requests();
        assert!(
            reqs.iter()
                .any(|(m, p, _)| m == "DELETE" && p.ends_with("/pods/agent-old")),
            "expected stale pod delete"
        );
        assert!(
            reqs.iter()
                .any(|(m, p, _)| m == "POST" && p.ends_with("/pods")),
            "expected new pod create"
        );
        assert!(
            reqs.iter()
                .any(|(m, p, _)| m == "PUT" && p.ends_with("/daemonsets/agent/status")),
            "expected status update"
        );
    }

    /// # Panics
    /// Panics if missing or terminating DaemonSets trigger pod writes.
    #[tokio::test]
    async fn daemonset_once_skips_missing_and_terminating() {
        let missing = MockApi::start().await;
        assert!(
            daemonset_once(&missing.client, "default", "agent")
                .await
                .is_ok(),
            "404 should return Ok"
        );
        assert_eq!(missing.requests().len(), 1, "only GET daemonset on 404");

        let term = MockApi::start().await;
        term.route(
            "GET",
            "/apis/apps/v1/namespaces/default/daemonsets/agent",
            200,
            ds_obj("agent", "ds-1", true),
        );
        assert!(
            daemonset_once(&term.client, "default", "agent")
                .await
                .is_ok(),
            "terminating should return Ok"
        );
        assert_eq!(
            term.requests().len(),
            1,
            "no pod writes on terminating daemonset"
        );
    }

    /// # Panics
    /// Panics if `all_daemonset_refs` omits cached objects or `run_daemonset_controller` exits early.
    #[tokio::test]
    async fn refs_follow_store_and_controller_stays_pending() {
        let (reader, mut writer) = store::<DaemonSet>();
        let parsed = serde_json::from_value::<DaemonSet>(ds_obj("agent", "ds-1", false));
        assert!(parsed.is_ok(), "valid DaemonSet fixture");
        writer.apply_watcher_event(&watcher::Event::Init);
        if let Ok(ds) = parsed {
            writer.apply_watcher_event(&watcher::Event::InitApply(ds));
        }
        writer.apply_watcher_event(&watcher::Event::InitDone);
        let refs = all_daemonset_refs(&reader);
        assert_eq!(refs.len(), 1, "expected 1 daemonset ref");
        assert_eq!(
            refs.first().map(|r| r.name.as_str()),
            Some("agent"),
            "ref name mismatch"
        );

        let api = MockApi::start().await;
        let mut task = tokio::spawn(run_daemonset_controller(api.client.clone()));
        let outcome = tokio::time::timeout(Duration::from_millis(80), &mut task).await;
        assert!(outcome.is_err(), "daemonset controller returned early");
        task.abort();
        drop(task.await);
    }
}
