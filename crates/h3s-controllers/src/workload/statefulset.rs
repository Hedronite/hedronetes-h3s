//! Event-driven `apps/v1` StatefulSet controller.
use super::{active, delete, list, ready, status, template_metadata, text, values, ValueAt};
use crate::Error;
use futures_util::StreamExt;
use k8s_openapi::api::{
    apps::v1::StatefulSet,
    core::v1::{PersistentVolumeClaim, Pod},
};
use kube::{
    api::PostParams,
    runtime::{controller::Action, watcher, Controller},
    Api, Client, ResourceExt,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, sync::Arc, time::Duration};

/// Leader-gated identity used by the StatefulSet controller.
pub const STATEFULSET_CONTROLLER_ID: &str = "system:h3s:statefulset-controller";

const POD_NAME_LABEL: &str = "statefulset.kubernetes.io/pod-name";
const REVISION_LABEL: &str = "controller-revision-hash";

fn revision_hash(sts: &Value) -> String {
    let bytes = serde_json::to_vec(sts.at("spec").at("template")).unwrap_or_default();
    let digest = Sha256::digest(&bytes);
    let mut out = String::with_capacity(10);
    for b in digest.iter().take(5) {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn sts_replicas(sts: &Value) -> usize {
    sts.at("spec")
        .at("replicas")
        .as_i64()
        .and_then(|v| usize::try_from(v.max(0)).ok())
        .unwrap_or(1)
}

fn is_parallel(sts: &Value) -> bool {
    sts.at("spec").at("podManagementPolicy") == "Parallel"
}

fn is_rolling_update(sts: &Value) -> bool {
    sts.at("spec").at("updateStrategy").at("type") != "OnDelete"
}

fn update_partition(sts: &Value) -> usize {
    sts.at("spec")
        .at("updateStrategy")
        .at("rollingUpdate")
        .at("partition")
        .as_i64()
        .and_then(|v| usize::try_from(v.max(0)).ok())
        .unwrap_or(0)
}

fn delete_pvc_on_scale(sts: &Value) -> bool {
    sts.at("spec")
        .at("persistentVolumeClaimRetentionPolicy")
        .at("whenScaled")
        == "Delete"
}

fn pod_ordinal(sts_name: &str, pod: &Value) -> Option<usize> {
    let name = pod.at("metadata").at("name").as_str()?;
    let prefix = format!("{sts_name}-");
    let suffix = name.strip_prefix(&prefix)?;
    suffix.parse::<usize>().ok()
}

fn is_sts_owned(pod: &Value, sts: &Value) -> bool {
    let Some(uid) = sts.at("metadata").at("uid").as_str() else {
        return false;
    };
    let mut owners = values(pod.at("metadata").at("ownerReferences"));
    let Some(owner) = owners.next() else {
        return false;
    };
    owners.next().is_none()
        && owner.at("apiVersion") == "apps/v1"
        && owner.at("kind") == "StatefulSet"
        && owner.at("controller") == true
        && owner.at("uid").as_str() == Some(uid)
}

fn group_by_ordinal<'a>(sts: &Value, pods: &'a [Value]) -> BTreeMap<usize, &'a Value> {
    let name = sts.at("metadata").at("name").as_str().unwrap_or("");
    let mut by_ord = BTreeMap::new();
    for pod in pods.iter().filter(|p| is_sts_owned(p, sts) && active(p)) {
        if let Some(ord) = pod_ordinal(name, pod) {
            by_ord.insert(ord, pod);
        }
    }
    by_ord
}

fn pvc_name(tpl_name: &str, sts_name: &str, ordinal: usize) -> String {
    format!("{tpl_name}-{sts_name}-{ordinal}")
}

fn sts_owner_ref(sts: &Value) -> Value {
    json!({
        "apiVersion": "apps/v1",
        "kind": "StatefulSet",
        "name": sts.at("metadata").at("name"),
        "uid": sts.at("metadata").at("uid"),
        "controller": true,
        "blockOwnerDeletion": true
    })
}

/// # Errors
/// Returns `Error::Invalid` when StatefulSet or claim template metadata is missing a name.
fn build_pvc(sts: &Value, tpl: &Value, ordinal: usize) -> Result<Value, Error> {
    let sts_name = text(sts.at("metadata"), "name")?;
    let namespace = text(sts.at("metadata"), "namespace")?;
    let tpl_name = text(tpl.at("metadata"), "name")?;
    Ok(json!({
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": {
            "name": pvc_name(tpl_name, sts_name, ordinal),
            "namespace": namespace
        },
        "spec": tpl.at("spec").clone()
    }))
}

fn attach_pvc_volumes(spec: &mut Value, sts: &Value, ordinal: usize) {
    let sts_name = sts.at("metadata").at("name").as_str().unwrap_or("");
    let Some(map) = spec.as_object_mut() else {
        return;
    };
    let entry = map.entry("volumes".to_owned()).or_insert_with(|| json!([]));
    let Some(vols) = entry.as_array_mut() else {
        return;
    };
    for tpl in values(sts.at("spec").at("volumeClaimTemplates")) {
        let Some(tpl_name) = tpl.at("metadata").at("name").as_str() else {
            continue;
        };
        if !vols.iter().any(|v| v.at("name").as_str() == Some(tpl_name)) {
            vols.push(json!({
                "name": tpl_name,
                "persistentVolumeClaim": {"claimName": pvc_name(tpl_name, sts_name, ordinal)}
            }));
        }
    }
}

fn pod_labels(sts: &Value, pod_name: &str, rev: &str) -> Value {
    let mut labels = sts
        .at("spec")
        .at("template")
        .at("metadata")
        .at("labels")
        .as_object()
        .cloned()
        .unwrap_or_default();
    labels.insert(POD_NAME_LABEL.to_owned(), json!(pod_name));
    labels.insert(REVISION_LABEL.to_owned(), json!(rev));
    Value::Object(labels)
}

fn populate_pod_meta(meta: &mut Value, sts: &Value, name: &str, namespace: &str, rev: &str) {
    if let Some(map) = meta.as_object_mut() {
        map.insert("name".into(), json!(name));
        map.insert("namespace".into(), json!(namespace));
        map.insert("labels".into(), pod_labels(sts, name, rev));
        map.insert("ownerReferences".into(), json!([sts_owner_ref(sts)]));
    }
}

fn populate_pod_spec(spec: &mut Value, sts: &Value, name: &str, ordinal: usize) {
    if let Some(map) = spec.as_object_mut() {
        map.insert("hostname".into(), json!(name));
        if let Some(svc) = sts.at("spec").at("serviceName").as_str() {
            map.insert("subdomain".into(), json!(svc));
        }
    }
    attach_pvc_volumes(spec, sts, ordinal);
}

/// # Errors
/// Returns `Error::Invalid` when StatefulSet metadata or template metadata is incomplete.
fn build_sts_pod(sts: &Value, ordinal: usize, rev: &str) -> Result<Value, Error> {
    let sts_name = text(sts.at("metadata"), "name")?;
    let namespace = text(sts.at("metadata"), "namespace")?;
    let name = format!("{sts_name}-{ordinal}");
    let mut meta = template_metadata(sts.at("spec").at("template"))?;
    populate_pod_meta(&mut meta, sts, &name, namespace, rev);
    let mut spec = sts.at("spec").at("template").at("spec").clone();
    populate_pod_spec(&mut spec, sts, &name, ordinal);
    Ok(json!({"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": spec}))
}

fn scale_up_blocks(pod: Option<&&Value>, parallel: bool) -> bool {
    !parallel && pod.is_some_and(|p| !ready(p))
}

fn plan_scale_up(by_ord: &BTreeMap<usize, &Value>, replicas: usize, parallel: bool) -> Vec<usize> {
    let mut create = Vec::new();
    for ord in 0..replicas {
        let existing = by_ord.get(&ord);
        if existing.is_none() {
            create.push(ord);
            if !parallel {
                break;
            }
        } else if scale_up_blocks(existing, parallel) {
            break;
        }
    }
    create
}

fn plan_scale_down(
    by_ord: &BTreeMap<usize, &Value>,
    replicas: usize,
    parallel: bool,
) -> Vec<usize> {
    let excess = by_ord.keys().copied().filter(|&o| o >= replicas).rev();
    if parallel {
        excess.collect()
    } else {
        excess.take(1).collect()
    }
}

enum RollStep {
    Update,
    Wait,
    Done,
}

fn roll_step(pod: &Value, rev: &str) -> RollStep {
    if pod.at("metadata").at("labels").at(REVISION_LABEL).as_str() != Some(rev) {
        RollStep::Update
    } else if !ready(pod) {
        RollStep::Wait
    } else {
        RollStep::Done
    }
}

fn eval_roll_ord(by_ord: &BTreeMap<usize, &Value>, ord: usize, rev: &str) -> Option<RollStep> {
    Some(roll_step(by_ord.get(&ord)?, rev))
}

fn pick_roll_action(
    by_ord: &BTreeMap<usize, &Value>,
    part: usize,
    replicas: usize,
    rev: &str,
) -> Option<usize> {
    for ord in (part..replicas).rev() {
        let step = eval_roll_ord(by_ord, ord, rev)?;
        if matches!(step, RollStep::Update) {
            return Some(ord);
        }
        if matches!(step, RollStep::Wait) {
            return None;
        }
    }
    None
}

fn plan_rolling_update(
    sts: &Value,
    by_ord: &BTreeMap<usize, &Value>,
    replicas: usize,
    rev: &str,
) -> Option<usize> {
    if !is_rolling_update(sts) {
        return None;
    }
    pick_roll_action(by_ord, update_partition(sts), replicas, rev)
}

fn sts_status(sts: &Value, by_ord: &BTreeMap<usize, &Value>, rev: &str) -> Value {
    let ready_count = by_ord.values().filter(|p| ready(p)).count();
    let updated = by_ord
        .values()
        .filter(|p| p.at("metadata").at("labels").at(REVISION_LABEL).as_str() == Some(rev))
        .count();
    json!({
        "replicas": by_ord.len(),
        "readyReplicas": ready_count,
        "currentReplicas": by_ord.len(),
        "updatedReplicas": updated,
        "currentRevision": rev,
        "updateRevision": rev,
        "observedGeneration": sts.at("metadata").at("generation")
    })
}

/// # Errors
/// Returns API or serialization errors while reading the StatefulSet.
async fn live_sts(api: &Api<StatefulSet>, name: &str) -> Result<Option<Value>, Error> {
    let Some(sts) = api.get_opt(name).await? else {
        return Ok(None);
    };
    let val = serde_json::to_value(sts)?;
    Ok(active(&val).then_some(val))
}

/// # Errors
/// Returns any non-409 API error from PVC creation.
fn ignore_pvc_conflict(res: Result<PersistentVolumeClaim, kube::Error>) -> Result<(), Error> {
    match res {
        Ok(_) => Ok(()),
        Err(kube::Error::Api(e)) if e.code == 409 => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// # Errors
/// Returns API or validation errors while creating claim-template PVCs for `ordinal`.
async fn ensure_pvcs(
    pvcs_api: &Api<PersistentVolumeClaim>,
    sts: &Value,
    ordinal: usize,
) -> Result<(), Error> {
    for tpl in values(sts.at("spec").at("volumeClaimTemplates")) {
        let pvc: PersistentVolumeClaim = serde_json::from_value(build_pvc(sts, tpl, ordinal)?)?;
        ignore_pvc_conflict(pvcs_api.create(&PostParams::default(), &pvc).await)?;
    }
    Ok(())
}

/// # Errors
/// Returns API errors while deleting one PVC if it exists.
async fn delete_pvc_if_present(
    pvcs_api: &Api<PersistentVolumeClaim>,
    name: &str,
) -> Result<(), Error> {
    if let Some(pvc) = pvcs_api.get_opt(name).await? {
        delete(pvcs_api, &serde_json::to_value(pvc)?).await?;
    }
    Ok(())
}

fn scaled_pvc_ordinal(pname: &str, sts: &Value) -> Option<usize> {
    let sts_name = sts.at("metadata").at("name").as_str().unwrap_or("");
    values(sts.at("spec").at("volumeClaimTemplates")).find_map(|tpl| {
        let tpl_name = tpl.at("metadata").at("name").as_str().unwrap_or("");
        let prefix = format!("{tpl_name}-{sts_name}-");
        pname.strip_prefix(&prefix)?.parse::<usize>().ok()
    })
}

fn should_delete_pvc(
    pname: &str,
    sts: &Value,
    by_ord: &BTreeMap<usize, &Value>,
    replicas: usize,
) -> bool {
    scaled_pvc_ordinal(pname, sts).is_some_and(|ord| ord >= replicas && !by_ord.contains_key(&ord))
}

/// # Errors
/// Returns API errors while deleting one PVC if it belongs to a scaled-down ordinal.
async fn prune_pvc_if_scaled(
    pvcs_api: &Api<PersistentVolumeClaim>,
    pvc: &Value,
    sts: &Value,
    by_ord: &BTreeMap<usize, &Value>,
    replicas: usize,
) -> Result<(), Error> {
    let pname = pvc.at("metadata").at("name").as_str().unwrap_or("");
    if should_delete_pvc(pname, sts, by_ord, replicas) {
        delete_pvc_if_present(pvcs_api, pname).await?;
    }
    Ok(())
}

/// # Errors
/// Returns API errors while deleting PVCs for scaled-down ordinals under `whenScaled: Delete`.
async fn delete_scaled_pvcs(
    pvcs_api: &Api<PersistentVolumeClaim>,
    sts: &Value,
    by_ord: &BTreeMap<usize, &Value>,
    replicas: usize,
) -> Result<(), Error> {
    if !delete_pvc_on_scale(sts) {
        return Ok(());
    }
    for pvc in list(pvcs_api).await? {
        prune_pvc_if_scaled(pvcs_api, &pvc, sts, by_ord, replicas).await?;
    }
    Ok(())
}

/// # Errors
/// Returns API or validation errors while creating one Pod and its claim-template PVCs.
async fn create_one_ordinal(
    pods_api: &Api<Pod>,
    pvcs_api: &Api<PersistentVolumeClaim>,
    sts: &Value,
    ord: usize,
    rev: &str,
) -> Result<(), Error> {
    ensure_pvcs(pvcs_api, sts, ord).await?;
    let pod: Pod = serde_json::from_value(build_sts_pod(sts, ord, rev)?)?;
    pods_api.create(&PostParams::default(), &pod).await?;
    Ok(())
}

/// # Errors
/// Returns API or validation errors while creating Pods and their claim-template PVCs.
async fn create_ordinals(
    pods_api: &Api<Pod>,
    pvcs_api: &Api<PersistentVolumeClaim>,
    sts: &Value,
    ordinals: &[usize],
    rev: &str,
) -> Result<(), Error> {
    for &ord in ordinals {
        create_one_ordinal(pods_api, pvcs_api, sts, ord, rev).await?;
    }
    Ok(())
}

/// # Errors
/// Returns API errors while deleting excess or rolled Pods.
async fn delete_ordinals(
    pods_api: &Api<Pod>,
    by_ord: &BTreeMap<usize, &Value>,
    ordinals: &[usize],
) -> Result<(), Error> {
    for ord in ordinals {
        if let Some(pod) = by_ord.get(ord) {
            delete(pods_api, pod).await?;
        }
    }
    Ok(())
}

/// # Errors
/// Returns API, serialization, or validation errors for scale-up or rolling-update steps.
async fn apply_up_or_roll(
    pods_api: &Api<Pod>,
    pvcs_api: &Api<PersistentVolumeClaim>,
    sts: &Value,
    by_ord: &BTreeMap<usize, &Value>,
    rev: &str,
) -> Result<(), Error> {
    let replicas = sts_replicas(sts);
    let up = plan_scale_up(by_ord, replicas, is_parallel(sts));
    if !up.is_empty() {
        return create_ordinals(pods_api, pvcs_api, sts, &up, rev).await;
    }
    if let Some(ord) = plan_rolling_update(sts, by_ord, replicas, rev) {
        return delete_ordinals(pods_api, by_ord, &[ord]).await;
    }
    Ok(())
}

/// # Errors
/// Returns API, serialization, or validation errors while applying StatefulSet actions.
async fn apply_sts_plan(
    pods_api: &Api<Pod>,
    pvcs_api: &Api<PersistentVolumeClaim>,
    sts: &Value,
    by_ord: &BTreeMap<usize, &Value>,
    rev: &str,
) -> Result<(), Error> {
    let replicas = sts_replicas(sts);
    let down = plan_scale_down(by_ord, replicas, is_parallel(sts));
    if !down.is_empty() {
        return delete_ordinals(pods_api, by_ord, &down).await;
    }
    delete_scaled_pvcs(pvcs_api, sts, by_ord, replicas).await?;
    apply_up_or_roll(pods_api, pvcs_api, sts, by_ord, rev).await
}

/// Reconciles one StatefulSet against its owned Pods and claim-template PVCs.
///
/// # Errors
/// Returns API, serialization, or validation errors encountered during reconciliation.
pub async fn statefulset_once(client: &Client, namespace: &str, name: &str) -> Result<(), Error> {
    let api = Api::<StatefulSet>::namespaced(client.clone(), namespace);
    let Some(sts) = live_sts(&api, name).await? else {
        return Ok(());
    };
    let pods_api = Api::<Pod>::namespaced(client.clone(), namespace);
    let pvcs_api = Api::<PersistentVolumeClaim>::namespaced(client.clone(), namespace);
    let pods = list(&pods_api).await?;
    let by_ord = group_by_ordinal(&sts, &pods);
    let rev = revision_hash(&sts);
    apply_sts_plan(&pods_api, &pvcs_api, &sts, &by_ord, &rev).await?;
    status(&api, &sts, sts_status(&sts, &by_ord, &rev)).await
}

/// Runs the event-driven StatefulSet controller watching StatefulSets and owned Pods.
///
/// # Errors
/// Returns `Error::Stopped` if the controller stream terminates unexpectedly.
pub async fn run_statefulset_controller(client: Client) -> Result<(), Error> {
    Controller::new(
        Api::<StatefulSet>::all(client.clone()),
        watcher::Config::default(),
    )
    .owns(Api::<Pod>::all(client.clone()), watcher::Config::default())
    .run(
        |sts, client: Arc<Client>| async move {
            let ns = sts
                .namespace()
                .ok_or(Error::Invalid("StatefulSet namespace missing"))?;
            statefulset_once(&client, &ns, &sts.name_any()).await?;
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
    use crate::test_support::MockApi;

    fn sample_sts(
        replicas: i64,
        policy: &str,
        strategy: &str,
        partition: i64,
        when_scaled: &str,
    ) -> Value {
        json!({
            "apiVersion": "apps/v1",
            "kind": "StatefulSet",
            "metadata": {"name": "db", "namespace": "default", "uid": "s-1", "generation": 1, "resourceVersion": "1"},
            "spec": {
                "serviceName": "db-hs",
                "replicas": replicas,
                "podManagementPolicy": policy,
                "updateStrategy": {"type": strategy, "rollingUpdate": {"partition": partition}},
                "persistentVolumeClaimRetentionPolicy": {"whenScaled": when_scaled},
                "volumeClaimTemplates": [{"metadata": {"name": "data"}, "spec": {"accessModes": ["ReadWriteOnce"]}}],
                "template": {"metadata": {"labels": {"app": "db"}}, "spec": {"containers": [{"name": "c", "image": "img:v1"}]}}
            },
            "status": {}
        })
    }

    fn sample_pod(ord: usize, rev: &str, is_ready: bool) -> Value {
        let conds = if is_ready {
            json!([{"type": "Ready", "status": "True"}])
        } else {
            json!([])
        };
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": format!("db-{ord}"),
                "namespace": "default",
                "uid": format!("p-{ord}"),
                "resourceVersion": "2",
                "labels": {POD_NAME_LABEL: format!("db-{ord}"), REVISION_LABEL: rev},
                "ownerReferences": [{"apiVersion": "apps/v1", "kind": "StatefulSet", "name": "db", "uid": "s-1", "controller": true}]
            },
            "status": {"phase": "Running", "conditions": conds}
        })
    }

    fn list_body(items: &[Value]) -> Value {
        json!({"apiVersion": "v1", "kind": "List", "metadata": {"resourceVersion": "1"}, "items": items})
    }

    /// # Panics
    /// Panics if `OrderedReady` vs `Parallel` scale-up/down plans drift.
    #[test]
    fn ordered_and_parallel_scale_plans_hold() {
        let p0_not = sample_pod(0, "r1", false);
        let p0_ok = sample_pod(0, "r1", true);
        let p2_ok = sample_pod(2, "r1", true);
        let p3_ok = sample_pod(3, "r1", true);
        let mut ord_map = BTreeMap::new();
        ord_map.insert(0, &p0_not);
        assert_eq!(
            plan_scale_up(&ord_map, 2, false),
            Vec::<usize>::new(),
            "waits for 0"
        );
        assert_eq!(
            plan_scale_up(&ord_map, 2, true),
            vec![1],
            "parallel creates 1"
        );
        ord_map.insert(0, &p0_ok);
        assert_eq!(
            plan_scale_up(&ord_map, 3, false),
            vec![1],
            "ordered creates only 1"
        );
        ord_map.insert(2, &p2_ok);
        ord_map.insert(3, &p3_ok);
        assert_eq!(
            plan_scale_down(&ord_map, 1, false),
            vec![3],
            "reverse single"
        );
        assert_eq!(
            plan_scale_down(&ord_map, 1, true),
            vec![3, 2],
            "parallel all"
        );
    }

    /// # Panics
    /// Panics if `RollingUpdate` partition or `OnDelete` planning drifts.
    #[test]
    fn rolling_update_partition_and_on_delete_hold() {
        let sts = sample_sts(2, "OrderedReady", "RollingUpdate", 1, "Retain");
        let rev = revision_hash(&sts);
        let p0 = sample_pod(0, "old", true);
        let p1 = sample_pod(1, "old", true);
        let mut map = BTreeMap::from([(0, &p0), (1, &p1)]);
        assert_eq!(
            plan_rolling_update(&sts, &map, 2, &rev),
            Some(1),
            "updates 1"
        );
        let p1_new = sample_pod(1, &rev, false);
        map.insert(1, &p1_new);
        assert_eq!(
            plan_rolling_update(&sts, &map, 2, &rev),
            None,
            "waits on unready"
        );
        let p1_ok = sample_pod(1, &rev, true);
        map.insert(1, &p1_ok);
        assert_eq!(
            plan_rolling_update(&sts, &map, 2, &rev),
            None,
            "partition 1"
        );
        let roll = sample_sts(2, "OrderedReady", "RollingUpdate", 0, "Retain");
        assert_eq!(
            plan_rolling_update(&roll, &map, 2, &rev),
            Some(0),
            "advances to 0"
        );
        let ondel = sample_sts(2, "OrderedReady", "OnDelete", 0, "Retain");
        assert_eq!(plan_rolling_update(&ondel, &map, 2, &rev), None, "OnDelete");
    }

    /// # Panics
    /// Panics if `build_sts_pod`, `pod_ordinal`, or `group_by_ordinal` drift.
    #[test]
    fn pod_identity_and_ordinal_grouping_hold() {
        let sts = sample_sts(2, "OrderedReady", "RollingUpdate", 1, "Retain");
        let rev = revision_hash(&sts);
        let pod = build_sts_pod(&sts, 1, &rev).unwrap();
        assert_eq!(pod.pointer("/metadata/name"), Some(&json!("db-1")), "name");
        assert_eq!(
            pod.pointer("/spec/hostname"),
            Some(&json!("db-1")),
            "hostname"
        );
        assert_eq!(
            pod.pointer("/spec/subdomain"),
            Some(&json!("db-hs")),
            "subdomain"
        );
        assert_eq!(
            pod.pointer("/spec/volumes/0/persistentVolumeClaim/claimName"),
            Some(&json!("data-db-1")),
            "pvc"
        );
        let p0 = sample_pod(0, &rev, true);
        let other = sample_pod(1, &rev, true);
        assert_eq!(pod_ordinal("db", &p0), Some(0), "ord 0");
        assert_eq!(pod_ordinal("other", &p0), None, "wrong prefix");
        assert_eq!(group_by_ordinal(&sts, &[p0, other]).len(), 2, "grouped 2");
    }

    /// # Panics
    /// Panics if the sample StatefulSet lacks a claim template.
    async fn mock_sts_create_api(sts: &Value, rev: &str) -> MockApi {
        let api = MockApi::start().await;
        api.route(
            "GET",
            "/apis/apps/v1/namespaces/default/statefulsets/db",
            200,
            sts.clone(),
        );
        api.route(
            "GET",
            "/api/v1/namespaces/default/pods",
            200,
            list_body(&[]),
        );
        let pvc = build_pvc(
            sts,
            sts.at("spec").at("volumeClaimTemplates").get(0).unwrap(),
            0,
        )
        .unwrap();
        api.route(
            "POST",
            "/api/v1/namespaces/default/persistentvolumeclaims",
            201,
            pvc,
        );
        api.route(
            "POST",
            "/api/v1/namespaces/default/pods",
            201,
            sample_pod(0, rev, false),
        );
        api.route(
            "PUT",
            "/apis/apps/v1/namespaces/default/statefulsets/db/status",
            200,
            sts.clone(),
        );
        api
    }

    /// # Panics
    /// Panics if `statefulset_once` skips PVC/Pod creation or controller exits early.
    #[tokio::test]
    async fn statefulset_once_creates_pvc_then_pod_and_controller_stays_pending() {
        let sts = sample_sts(1, "OrderedReady", "RollingUpdate", 0, "Retain");
        let rev = revision_hash(&sts);
        let api = mock_sts_create_api(&sts, &rev).await;
        assert!(statefulset_once(&api.client, "default", "db").await.is_ok());
        let reqs = api.requests();
        assert!(
            reqs.iter()
                .any(|(m, p, _)| m == "POST" && p.ends_with("/persistentvolumeclaims")),
            "pvc"
        );
        assert!(
            reqs.iter()
                .any(|(m, p, _)| m == "POST" && p.ends_with("/pods")),
            "pod"
        );
        let mut task = tokio::spawn(run_statefulset_controller(api.client.clone()));
        assert!(tokio::time::timeout(Duration::from_millis(80), &mut task)
            .await
            .is_err());
        task.abort();
        drop(task.await);
    }

    /// # Panics
    /// Panics if `apply_sts_plan` skips scale-down or rolling-update deletion.
    #[tokio::test]
    async fn apply_sts_plan_deletes_excess_and_rolled_pods() {
        let sts = sample_sts(1, "OrderedReady", "RollingUpdate", 0, "Retain");
        let p0 = sample_pod(0, "old", true);
        let p1 = sample_pod(1, "old", true);
        let api = MockApi::start().await;
        api.route(
            "DELETE",
            "/api/v1/namespaces/default/pods/db-1",
            200,
            json!({"kind":"Status","status":"Success"}),
        );
        api.route(
            "DELETE",
            "/api/v1/namespaces/default/pods/db-0",
            200,
            json!({"kind":"Status","status":"Success"}),
        );
        let pods = Api::<Pod>::namespaced(api.client.clone(), "default");
        let pvcs = Api::<PersistentVolumeClaim>::namespaced(api.client.clone(), "default");
        let down_map = BTreeMap::from([(0, &p0), (1, &p1)]);
        assert!(apply_sts_plan(&pods, &pvcs, &sts, &down_map, "new")
            .await
            .is_ok());
        let roll_map = BTreeMap::from([(0, &p0)]);
        assert!(apply_sts_plan(&pods, &pvcs, &sts, &roll_map, "new")
            .await
            .is_ok());
        let reqs = api.requests();
        assert!(
            reqs.iter()
                .any(|(m, p, _)| m == "DELETE" && p.ends_with("/db-1")),
            "del db-1"
        );
        assert!(
            reqs.iter()
                .any(|(m, p, _)| m == "DELETE" && p.ends_with("/db-0")),
            "roll db-0"
        );
    }

    /// # Panics
    /// Panics if `whenScaled: Delete` does not delete scaled-down PVCs.
    #[tokio::test]
    async fn delete_scaled_pvcs_deletes_under_delete_policy() {
        let sts_del = sample_sts(1, "OrderedReady", "RollingUpdate", 0, "Delete");
        let tpl = sts_del
            .at("spec")
            .at("volumeClaimTemplates")
            .get(0)
            .unwrap();
        let pvc1 = build_pvc(&sts_del, tpl, 1).unwrap();
        let api = MockApi::start().await;
        let p = "/api/v1/namespaces/default/persistentvolumeclaims";
        api.route("GET", p, 200, list_body(std::slice::from_ref(&pvc1)));
        let item = json!({"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{"name":"data-db-1","namespace":"default","uid":"u1","resourceVersion":"1"}});
        api.route("GET", &format!("{p}/data-db-1"), 200, item);
        api.route(
            "DELETE",
            &format!("{p}/data-db-1"),
            200,
            json!({"kind":"Status","status":"Success"}),
        );
        let pvcs = Api::<PersistentVolumeClaim>::namespaced(api.client.clone(), "default");
        assert!(delete_scaled_pvcs(&pvcs, &sts_del, &BTreeMap::new(), 1)
            .await
            .is_ok());
        assert!(
            api.requests()
                .iter()
                .any(|(m, path, _)| m == "DELETE" && path.ends_with("/data-db-1")),
            "deleted"
        );
    }

    /// # Panics
    /// Panics if `Retain` makes API requests or `should_delete_pvc` drops active PVCs.
    #[tokio::test]
    async fn should_delete_pvc_and_retain_policy_hold() {
        let sts_del = sample_sts(1, "OrderedReady", "RollingUpdate", 0, "Delete");
        assert!(
            !should_delete_pvc("data-db-0", &sts_del, &BTreeMap::new(), 1),
            "keep 0"
        );
        assert!(
            !should_delete_pvc("other-1", &sts_del, &BTreeMap::new(), 1),
            "keep other"
        );
        let p1 = sample_pod(1, "r", true);
        assert!(
            !should_delete_pvc("data-db-1", &sts_del, &BTreeMap::from([(1, &p1)]), 1),
            "keep active"
        );
        let sts_ret = sample_sts(1, "OrderedReady", "RollingUpdate", 0, "Retain");
        let ret_api = MockApi::start().await;
        let ret_pvcs = Api::<PersistentVolumeClaim>::namespaced(ret_api.client.clone(), "default");
        assert!(delete_scaled_pvcs(&ret_pvcs, &sts_ret, &BTreeMap::new(), 1)
            .await
            .is_ok());
        assert!(ret_api.requests().is_empty(), "Retain makes no requests");
    }

    /// # Panics
    /// Panics if `ignore_pvc_conflict` mishandles 409/500 or `sts_status` counts drift.
    #[test]
    fn conflict_status_and_owner_checks_hold() {
        let e409 = kube::Error::Api(kube::core::ErrorResponse {
            status: "Failure".into(),
            message: "e".into(),
            reason: "AlreadyExists".into(),
            code: 409,
        });
        let e500 = kube::Error::Api(kube::core::ErrorResponse {
            status: "Failure".into(),
            message: "e".into(),
            reason: "Err".into(),
            code: 500,
        });
        assert!(ignore_pvc_conflict(Err(e409)).is_ok(), "409 ignored");
        assert!(ignore_pvc_conflict(Err(e500)).is_err(), "500 surfaced");
        let sts = sample_sts(1, "OrderedReady", "RollingUpdate", 0, "Retain");
        let p0 = sample_pod(0, "r1", true);
        let map = BTreeMap::from([(0, &p0)]);
        let st = sts_status(&sts, &map, "r1");
        assert_eq!(st.get("readyReplicas"), Some(&json!(1)), "ready 1");
        assert_eq!(st.get("updatedReplicas"), Some(&json!(1)), "updated 1");
        assert!(is_sts_owned(&p0, &sts), "owned");
    }

    /// # Panics
    /// Panics if `revision_hash`, `sts_replicas`, `is_parallel`, or `pod_labels` drift.
    #[test]
    fn helpers_hash_replicas_parallel_and_labels_hold() {
        let sts = sample_sts(3, "Parallel", "RollingUpdate", 0, "Retain");
        let mut sts2 = sts.clone();
        *sts2
            .pointer_mut("/spec/template/spec/containers/0/image")
            .unwrap() = json!("img:v2");
        let r1 = revision_hash(&sts);
        let r2 = revision_hash(&sts2);
        assert!(r1.len() == 10 && r1 != r2, "distinct 10-hex hash");
        assert_eq!(sts_replicas(&sts), 3, "replicas 3");
        assert_eq!(
            sts_replicas(&sample_sts(0, "OrderedReady", "RollingUpdate", 0, "Retain")),
            0,
            "replicas 0"
        );
        assert!(is_parallel(&sts), "parallel true");
        assert!(
            !is_parallel(&sample_sts(1, "OrderedReady", "RollingUpdate", 0, "Retain")),
            "parallel false"
        );
        let labels = pod_labels(&sts, "db-0", &r1);
        assert_eq!(labels.get("app"), Some(&json!("db")), "template label");
        assert_eq!(
            labels.get(POD_NAME_LABEL),
            Some(&json!("db-0")),
            "pod name label"
        );
        assert_eq!(
            labels.get(REVISION_LABEL),
            Some(&json!(r1)),
            "revision label"
        );
    }

    /// # Panics
    /// Panics if `is_sts_owned`, `group_by_ordinal`, or `attach_pvc_volumes` accept bad cases.
    #[test]
    fn ownership_terminating_filter_and_existing_volume_hold() {
        let sts = sample_sts(2, "OrderedReady", "RollingUpdate", 0, "Retain");
        let mut no_uid = sts.clone();
        no_uid
            .pointer_mut("/metadata")
            .and_then(Value::as_object_mut)
            .unwrap()
            .remove("uid");
        assert!(
            !is_sts_owned(&sample_pod(0, "r", true), &no_uid),
            "missing uid"
        );
        for (field, bad) in [
            ("apiVersion", json!("v1")),
            ("kind", json!("Job")),
            ("controller", json!(false)),
            ("uid", json!("other")),
        ] {
            let mut p = sample_pod(0, "r", true);
            p.pointer_mut("/metadata/ownerReferences/0")
                .and_then(Value::as_object_mut)
                .unwrap()
                .insert(field.into(), bad);
            assert!(!is_sts_owned(&p, &sts), "rejects bad {field}");
        }
        let mut term = sample_pod(1, "r", true);
        term.pointer_mut("/metadata")
            .and_then(Value::as_object_mut)
            .unwrap()
            .insert("deletionTimestamp".into(), json!("2026-01-01T00:00:00Z"));
        assert_eq!(
            group_by_ordinal(&sts, &[sample_pod(0, "r", true), term]).len(),
            1,
            "skips terminating"
        );
    }

    /// # Panics
    /// Panics if `attach_pvc_volumes` duplicates an existing volume with the same name.
    #[test]
    fn attach_pvc_volumes_does_not_duplicate_existing_volume() {
        let sts = sample_sts(2, "OrderedReady", "RollingUpdate", 0, "Retain");
        let mut spec = json!({"volumes": [{"name": "data", "emptyDir": {}}]});
        attach_pvc_volumes(&mut spec, &sts, 0);
        assert_eq!(
            spec.get("volumes").and_then(Value::as_array).map(Vec::len),
            Some(1),
            "does not duplicate data volume"
        );
    }
}
