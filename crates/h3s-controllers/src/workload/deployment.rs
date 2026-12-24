use super::*;
use futures_util::StreamExt;
use kube::runtime::{controller::Action, watcher, Controller};
use sha2::{Digest, Sha256};
use std::sync::Arc;
const HASH: &str = "pod-template-hash";
const REVISION: &str = "deployment.kubernetes.io/revision";
type RolloutStep = (usize, i64);
type SyncSpec = (i64, i64);
type ProgressPhase = (&'static str, &'static str);
type ReplicaCount = i64;
type SetIndex = usize;

/// # Errors
pub async fn run_deployment_controller(client: Client) -> Result<(), Error> {
    Controller::new(
        Api::<Deployment>::all(client.clone()),
        watcher::Config::default(),
    )
    .owns(
        Api::<ReplicaSet>::all(client.clone()),
        watcher::Config::default(),
    )
    .run(
        |d, client: Arc<Client>| async move {
            deployment_once(
                (*client).clone(),
                &d.namespace()
                    .ok_or(Error::Invalid("Deployment namespace missing"))?,
                &d.name_any(),
            )
            .await?;
            Ok(Action::requeue(Duration::from_secs(300)))
        },
        |_, _: &Error, _| Action::requeue(Duration::from_secs(5)),
        Arc::new(client),
    )
    .for_each(|r| async move {
        if let Err(e) = r {
            eprintln!("Deployment controller: {e}");
        }
    })
    .await;
    Err(Error::Stopped)
}
fn template_without_hash(t: &Value) -> Value {
    let mut t = t.clone();
    if let Some(labels) = t["metadata"]["labels"].as_object_mut() {
        labels.remove(HASH);
    }
    t
}
fn current(sets: &[Value], deployment: &Value) -> Option<usize> {
    sets.iter().position(|r| {
        template_without_hash(&r["spec"]["template"])
            == template_without_hash(&deployment["spec"]["template"])
    })
}
fn observed(rs: &Value) -> bool {
    rs["status"]["observedGeneration"] == rs["metadata"]["generation"]
}
fn count(rs: &Value, field: &str) -> i64 {
    rs["status"][field].as_i64().unwrap_or(0).max(0)
}
/// # Errors
fn fraction(v: &Value, desired: i64, ceil: bool) -> Result<i64, Error> {
    if let Some(n) = v.as_i64().filter(|n| *n >= 0) {
        return Ok(n);
    }
    let percent = v
        .as_str()
        .and_then(|s| s.strip_suffix('%'))
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|n| *n >= 0)
        .ok_or(Error::Invalid("invalid rollout percentage"))?;
    let product = desired
        .checked_mul(percent)
        .ok_or(Error::Invalid("rollout percentage overflow"))?;
    Ok(product / 100 + i64::from(ceil && product % 100 != 0))
}
/// # Errors
fn bounds(d: &Value) -> Result<SyncSpec, Error> {
    let desired = replicas(d)?;
    let update = &d["spec"]["strategy"]["rollingUpdate"];
    let surge = fraction(&update["maxSurge"], desired, true)?;
    let unavailable = fraction(&update["maxUnavailable"], desired, false)?.min(desired);
    if desired > 0 && surge == 0 && unavailable == 0 {
        return Err(Error::Invalid(
            "rollout requires nonzero maxSurge or maxUnavailable",
        ));
    }
    desired
        .checked_add(surge)
        .ok_or(Error::Invalid("rollout capacity overflow"))?;
    Ok((surge, unavailable))
}
fn plan_waiting(d: &Value, sets: &[Value]) -> bool {
    d.at("spec").at("paused") == true || sets.iter().any(|r| !observed(r))
}
/// # Errors
fn old_with_replicas(sets: &[Value], new: usize) -> Result<Option<SetIndex>, Error> {
    for (index, set) in sets.iter().enumerate() {
        if index != new && replicas(set)? > 0 {
            return Ok(Some(index));
        }
    }
    Ok(None)
}
fn old_with_counted_replicas(sets: &[Value], new: usize) -> bool {
    sets.iter()
        .enumerate()
        .any(|(index, set)| index != new && count(set, "replicas") > 0)
}
/// # Errors
fn plan_recreate(desired: i64, sets: &[Value], new: usize) -> Result<Option<RolloutStep>, Error> {
    if let Some(index) = old_with_replicas(sets, new)? {
        return Ok(Some((index, 0)));
    }
    if old_with_counted_replicas(sets, new) {
        return Ok(None);
    }
    Ok((replicas(&sets.get(new).unwrap_or(&Value::Null))? != desired).then_some((new, desired)))
}
/// # Errors
fn total_replicas(sets: &[Value]) -> Result<ReplicaCount, Error> {
    sets.iter().try_fold(0i64, |sum, set| {
        sum.checked_add(replicas(set)?)
            .ok_or(Error::Invalid("replica sum overflow"))
    })
}
/// # Errors
fn plan_scale_up(
    sets: &[Value],
    new: usize,
    new_desired: i64,
    desired: i64,
    surge: i64,
) -> Result<Option<RolloutStep>, Error> {
    if new_desired > desired {
        return Ok(Some((new, desired)));
    }
    let total = total_replicas(sets)?;
    if new_desired < desired && total < desired + surge {
        let step = (desired - new_desired).min(desired + surge - total);
        return Ok(Some((new, new_desired + step)));
    }
    Ok(None)
}
/// # Errors
fn plan_scale_down(
    sets: &[Value],
    new: usize,
    desired: i64,
    unavailable: i64,
) -> Result<Option<RolloutStep>, Error> {
    let available = sets
        .iter()
        .map(|set| count(set, "availableReplicas"))
        .sum::<i64>();
    let excess = (available - (desired - unavailable)).max(0);
    for (index, set) in sets.iter().enumerate() {
        if index == new {
            continue;
        }
        let old = replicas(set)?;
        let unhealthy = (old - count(set, "availableReplicas")).max(0);
        let remove = old.min(unhealthy + excess);
        if remove > 0 {
            return Ok(Some((index, old - remove)));
        }
    }
    Ok(None)
}
/// # Errors
fn plan_rolling(
    d: &Value,
    sets: &[Value],
    new: usize,
    desired: i64,
) -> Result<Option<RolloutStep>, Error> {
    let (surge, unavailable) = bounds(d)?;
    let new_desired = replicas(&sets.get(new).unwrap_or(&Value::Null))?;
    if let Some(step) = plan_scale_up(sets, new, new_desired, desired, surge)? {
        return Ok(Some(step));
    }
    plan_scale_down(sets, new, desired, unavailable)
}
/// One change at a time, waiting for the ReplicaSet's generation to be observed.
/// Unavailable old replicas can be removed; available replicas are retained until
/// the aggregate availability budget permits their removal.
/// # Errors
fn plan(d: &Value, sets: &[Value], new: usize) -> Result<Option<RolloutStep>, Error> {
    let desired = replicas(d)?;
    if plan_waiting(d, sets) {
        return Ok(None);
    }
    if d.at("spec").at("strategy").at("type") == "Recreate" {
        return plan_recreate(desired, sets, new);
    }
    plan_rolling(d, sets, new, desired)
}
/// # Errors
pub async fn deployment_once(client: Client, namespace: &str, name: &str) -> Result<(), Error> {
    let api = Api::<Deployment>::namespaced(client.clone(), namespace);
    let Some(d) = api.get_opt(name).await? else {
        return Ok(());
    };
    let d = serde_json::to_value(d)?;
    if !active(&d) {
        return Ok(());
    }
    let sets_api = Api::<ReplicaSet>::namespaced(client.clone(), namespace);
    let all = list(&sets_api).await?;
    let result = sync(
        &api,
        &sets_api,
        &Api::<Pod>::namespaced(client, namespace),
        &d,
        all,
    )
    .await;
    let sets: Vec<_> = list(&sets_api)
        .await?
        .into_iter()
        .filter(|r| owned(r, &d))
        .collect();
    let desired = deployment_status(&d, &sets, result.as_ref().err());
    status(&api, &d, desired).await?;
    result
}
fn hash_conflict(d: &Value) -> bool {
    d.at("spec")
        .at("template")
        .at("metadata")
        .at("labels")
        .get(HASH)
        .is_some()
        || d.at("spec")
            .at("selector")
            .at("matchLabels")
            .get(HASH)
            .is_some()
        || values(&d.at("spec").at("selector").at("matchExpressions"))
            .any(|rule| rule.at("key") == HASH)
}
/// # Errors
fn prepare_sync(d: &Value) -> Result<SyncSpec, Error> {
    let desired = replicas(d)?;
    let minimum = minimum_ready(d)?;
    template_metadata(&d.at("spec").at("template"))?;
    if hash_conflict(d) {
        return Err(Error::Invalid(
            "Deployment cannot supply the controller-owned pod-template-hash label",
        ));
    }
    Ok((desired, minimum))
}
fn orphan_set(set: &Value) -> bool {
    !values(&set.at("metadata").at("ownerReferences")).any(|owner| owner.at("controller") == true)
}
fn ownership_needed(ours: bool, matching: bool, orphan: bool) -> bool {
    (ours && !matching) || (orphan && matching)
}
fn updated_set_owners(d: &Value, set: &Value, orphan: bool, matching: bool) -> Value {
    let mut refs = set
        .at("metadata")
        .at("ownerReferences")
        .as_array()
        .cloned()
        .unwrap_or_default();
    refs.retain(|owner| owner.at("uid") != d.at("metadata").at("uid"));
    if orphan && matching {
        refs.push(owner(d));
    }
    let mut updated = set.clone();
    if let Some(metadata) = updated.get_mut("metadata").and_then(Value::as_object_mut) {
        metadata.insert("ownerReferences".into(), refs.into());
    }
    updated
}
fn set_ownership_change(d: &Value, set: &Value) -> MaybeValue {
    let matching = matches(
        &d.at("spec").at("selector"),
        &set.at("metadata").at("labels"),
    );
    let ours = owned(set, d);
    let orphan = orphan_set(set);
    if !ownership_needed(ours, matching, orphan) {
        return None;
    }
    Some(updated_set_owners(d, set, orphan, matching))
}
/// # Errors
async fn reconcile_set_ownership(
    api: &Api<Deployment>,
    sets_api: &Api<ReplicaSet>,
    d: &Value,
    all: &[Value],
) -> Result<bool, Error> {
    for set in all.iter().filter(|set| active(set)) {
        let Some(updated) = set_ownership_change(d, set) else {
            continue;
        };
        if !live(api, d).await? {
            return Ok(true);
        }
        replace(sets_api, &updated).await?;
        return Ok(true);
    }
    Ok(false)
}
fn sorted_owned_sets(all: Vec<Value>, d: &Value) -> ValueList {
    let mut sets: Vec<_> = all
        .into_iter()
        .filter(|set| owned(set, d) && active(set))
        .collect();
    sets.sort_by_key(|set| {
        (
            set.at("metadata")
                .at("creationTimestamp")
                .as_str()
                .unwrap_or("")
                .to_owned(),
            set.at("metadata")
                .at("uid")
                .as_str()
                .unwrap_or("")
                .to_owned(),
        )
    });
    sets
}
/// # Errors
fn template_hash(d: &Value) -> Result<String, Error> {
    let uid = text(&d["metadata"], "uid")?;
    let template = &d.at("spec").at("template");
    let hash = format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&json!([uid, template]))?)
    );
    Ok(hash.chars().take(16).collect())
}
/// # Errors
fn next_revision(sets: &[Value]) -> Result<ReplicaCount, Error> {
    sets.iter()
        .filter_map(|set| {
            set.at("metadata")
                .at("annotations")
                .at(REVISION)
                .as_str()
                .and_then(|value| value.parse::<i64>().ok())
        })
        .max()
        .unwrap_or(0)
        .checked_add(1)
        .ok_or(Error::Invalid("Deployment revision overflow"))
}
/// # Errors
fn labelled_template(d: &Value, hash: &str) -> Value {
    let mut template = d.at("spec").at("template").clone();
    if let Some(labels) = template
        .pointer_mut("/metadata/labels")
        .and_then(Value::as_object_mut)
    {
        labels.insert(HASH.into(), hash.into());
    }
    template
}
fn labelled_selector(d: &Value, hash: &str) -> Value {
    let mut selector = d.at("spec").at("selector").clone();
    if let Some(labels) = selector
        .pointer_mut("/matchLabels")
        .and_then(Value::as_object_mut)
    {
        labels.insert(HASH.into(), hash.into());
    }
    selector
}
/// # Errors
fn new_replicaset(d: &Value, sets: &[Value], minimum: i64) -> Result<ReplicaSet, Error> {
    let hash = template_hash(d)?;
    let base_name = text(&d["metadata"], "name")?;
    let name = format!("{}-{hash}", &base_name[..base_name.len().min(46)]);
    let template = labelled_template(d, &hash);
    let selector = labelled_selector(d, &hash);
    let revision = next_revision(sets)?;
    Ok(serde_json::from_value(
        json!({"metadata":{"name":name,"namespace":d.at("metadata").at("namespace"),"labels":template.at("metadata").at("labels"),"annotations":{REVISION:revision.to_string()},"ownerReferences":[owner(d)]},"spec":{"replicas":0,"minReadySeconds":minimum,"selector":selector,"template":template}}),
    )?)
}
/// # Errors
async fn create_new_set(
    api: &Api<Deployment>,
    sets_api: &Api<ReplicaSet>,
    d: &Value,
    sets: &[Value],
    minimum: i64,
) -> Result<(), Error> {
    if !live(api, d).await? {
        return Ok(());
    }
    let set = new_replicaset(d, sets, minimum)?;
    sets_api.create(&PostParams::default(), &set).await?;
    Ok(())
}
/// # Errors
fn min_ready_current(sets: &[Value], new: usize) -> ReplicaCount {
    sets.get(new)
        .and_then(|set| set.pointer("/spec/minReadySeconds"))
        .and_then(Value::as_i64)
        .unwrap_or(0)
}
fn set_min_ready(set: &mut Value, minimum: i64) {
    if let Some(spec) = set.pointer_mut("/spec").and_then(Value::as_object_mut) {
        spec.insert("minReadySeconds".into(), minimum.into());
    }
}
/// # Errors
async fn update_min_ready(
    api: &Api<Deployment>,
    sets_api: &Api<ReplicaSet>,
    d: &Value,
    set: &mut Value,
    minimum: i64,
) -> Result<(), Error> {
    if live(api, d).await? {
        set_min_ready(set, minimum);
        replace(sets_api, set).await?;
    }
    Ok(())
}
/// # Errors
async fn ensure_min_ready(
    api: &Api<Deployment>,
    sets_api: &Api<ReplicaSet>,
    d: &Value,
    sets: &mut [Value],
    new: usize,
    minimum: i64,
) -> Result<bool, Error> {
    if min_ready_current(sets, new) == minimum {
        return Ok(false);
    }
    if let Some(set) = sets.get_mut(new) {
        update_min_ready(api, sets_api, d, set, minimum).await?;
    }
    Ok(true)
}
/// # Errors
async fn recreate_delay(
    pods_api: &Api<Pod>,
    d: &Value,
    sets: &[Value],
    new: usize,
    replicas: i64,
) -> Result<bool, Error> {
    if d.at("spec").at("strategy").at("type") != "Recreate" || replicas <= 0 {
        return Ok(false);
    }
    let pods = list(pods_api).await?;
    Ok(pods.iter().any(|pod| {
        active(pod)
            && sets
                .iter()
                .enumerate()
                .any(|(index, set)| index != new && owned(pod, set))
    }))
}
/// # Errors
fn set_replicas(set: &mut Value, desired: i64) {
    if let Some(spec) = set.pointer_mut("/spec").and_then(Value::as_object_mut) {
        spec.insert("replicas".into(), desired.into());
    }
}
/// # Errors
async fn persist_plan(
    api: &Api<Deployment>,
    sets_api: &Api<ReplicaSet>,
    d: &Value,
    sets: &mut [Value],
    index: usize,
    desired: i64,
) -> Result<(), Error> {
    if live(api, d).await? {
        if let Some(set) = sets.get_mut(index) {
            set_replicas(set, desired);
            replace(sets_api, set).await?;
        }
    }
    Ok(())
}
/// # Errors
async fn apply_plan(
    api: &Api<Deployment>,
    sets_api: &Api<ReplicaSet>,
    pods_api: &Api<Pod>,
    d: &Value,
    sets: &mut [Value],
    new: usize,
) -> Result<bool, Error> {
    let Some((index, desired)) = plan(d, sets, new)? else {
        return Ok(false);
    };
    if recreate_delay(pods_api, d, sets, new, desired).await? {
        return Ok(true);
    }
    persist_plan(api, sets_api, d, sets, index, desired).await?;
    Ok(true)
}
/// # Errors
fn history_ready(d: &Value, sets: &[Value], new: usize) -> Result<bool, Error> {
    let desired = replicas(d)?;
    let new_ready = count(&sets.get(new).unwrap_or(&Value::Null), "availableReplicas") >= desired
        && replicas(&sets.get(new).unwrap_or(&Value::Null))? == desired;
    let old_zero = sets
        .iter()
        .enumerate()
        .all(|(index, set)| index == new || replicas(set).ok() == Some(0));
    Ok(new_ready && old_zero)
}
fn old_zero_sets(sets: &[Value], new: usize) -> Vec<&Value> {
    sets.iter()
        .enumerate()
        .filter(|(index, set)| *index != new && observed(set) && count(set, "replicas") == 0)
        .map(|(_, set)| set)
        .collect()
}
/// # Errors
async fn delete_unused_set(
    api: &Api<Deployment>,
    sets_api: &Api<ReplicaSet>,
    pods: &[Value],
    d: &Value,
    set: &Value,
) -> Result<(), Error> {
    if !pods.iter().any(|pod| owned(pod, set)) && live(api, d).await? {
        delete(sets_api, set).await?;
    }
    Ok(())
}
/// # Errors
async fn delete_old_sets(
    api: &Api<Deployment>,
    sets_api: &Api<ReplicaSet>,
    pods_api: &Api<Pod>,
    d: &Value,
    old: &[&Value],
) -> Result<(), Error> {
    let pods = list(pods_api).await?;
    for set in old {
        delete_unused_set(api, sets_api, &pods, d, set).await?;
    }
    Ok(())
}
/// # Errors
async fn cleanup_history(
    api: &Api<Deployment>,
    sets_api: &Api<ReplicaSet>,
    pods_api: &Api<Pod>,
    d: &Value,
    sets: &[Value],
    new: usize,
) -> Result<(), Error> {
    if !history_ready(d, sets, new)? {
        return Ok(());
    }
    let keep = d
        .at("spec")
        .at("revisionHistoryLimit")
        .as_u64()
        .and_then(|limit| usize::try_from(limit).ok())
        .unwrap_or(10);
    let old = old_zero_sets(sets, new);
    if old.len() <= keep {
        return Ok(());
    }
    delete_old_sets(
        api,
        sets_api,
        pods_api,
        d,
        old.get(..old.len() - keep).unwrap_or_default(),
    )
    .await
}
/// # Errors
async fn sync_existing(
    api: &Api<Deployment>,
    sets_api: &Api<ReplicaSet>,
    pods_api: &Api<Pod>,
    d: &Value,
    sets: &mut [Value],
    new: usize,
) -> Result<(), Error> {
    let minimum = minimum_ready(d)?;
    if ensure_min_ready(api, sets_api, d, sets, new, minimum).await? {
        return Ok(());
    }
    sync_after_min_ready(api, sets_api, pods_api, d, sets, new).await
}
/// # Errors
async fn sync_after_min_ready(
    api: &Api<Deployment>,
    sets_api: &Api<ReplicaSet>,
    pods_api: &Api<Pod>,
    d: &Value,
    sets: &mut [Value],
    new: usize,
) -> Result<(), Error> {
    if apply_plan(api, sets_api, pods_api, d, sets, new).await? {
        return Ok(());
    }
    cleanup_history(api, sets_api, pods_api, d, sets, new).await
}
/// # Errors
async fn sync_after_ownership(
    api: &Api<Deployment>,
    sets_api: &Api<ReplicaSet>,
    pods_api: &Api<Pod>,
    d: &Value,
    all: Vec<Value>,
    minimum: i64,
) -> Result<(), Error> {
    let mut sets = sorted_owned_sets(all, d);
    if d.at("spec").at("paused") == true {
        return Ok(());
    }
    let Some(new) = current(&sets, d) else {
        return create_new_set(api, sets_api, d, &sets, minimum).await;
    };
    sync_existing(api, sets_api, pods_api, d, &mut sets, new).await
}
/// # Errors
async fn sync(
    api: &Api<Deployment>,
    sets_api: &Api<ReplicaSet>,
    pods_api: &Api<Pod>,
    d: &Value,
    all: Vec<Value>,
) -> Result<(), Error> {
    let (_, minimum) = prepare_sync(d)?;
    if reconcile_set_ownership(api, sets_api, d, &all).await? {
        return Ok(());
    }
    sync_after_ownership(api, sets_api, pods_api, d, all, minimum).await
}
struct StatusCounts {
    total: i64,
    ready: i64,
    available: i64,
    updated: i64,
}
fn status_counts(sets: &[Value], new: Option<usize>) -> StatusCounts {
    StatusCounts {
        total: sets.iter().map(|set| count(set, "replicas")).sum(),
        ready: sets.iter().map(|set| count(set, "readyReplicas")).sum(),
        available: sets.iter().map(|set| count(set, "availableReplicas")).sum(),
        updated: new.map_or(0, |index| {
            sets.get(index).map_or(0, |set| count(set, "replicas"))
        }),
    }
}
fn deployment_progressed(d: &Value, old: &Value, counts: &StatusCounts) -> bool {
    old.at("observedGeneration") != d.at("metadata").at("generation")
        || counts.updated > old["updatedReplicas"].as_i64().unwrap_or(0)
        || counts.available > old["availableReplicas"].as_i64().unwrap_or(0)
        || counts.ready > old["readyReplicas"].as_i64().unwrap_or(0)
        || counts.total - counts.updated
            < old["replicas"].as_i64().unwrap_or(0) - old["updatedReplicas"].as_i64().unwrap_or(0)
}
fn deadline_shape(previous: Option<&Value>, deadline: i64) -> bool {
    previous.is_some_and(|condition| {
        condition["reason"] == "ProgressDeadlineExceeded"
            || condition["lastUpdateTime"]
                .as_str()
                .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
                .is_some_and(|time| now().signed_duration_since(time).num_seconds() >= deadline)
    })
}
fn deployment_expired(d: &Value, old: &Value, progressed: bool, complete: bool) -> bool {
    if progressed || complete {
        return false;
    }
    let previous = values(&old["conditions"]).find(|condition| condition["type"] == "Progressing");
    deadline_shape(
        previous,
        d.at("spec")
            .at("progressDeadlineSeconds")
            .as_i64()
            .unwrap_or(600),
    )
}
fn progress_phase(d: &Value, complete: bool, expired: bool) -> ProgressPhase {
    if d.at("spec").at("paused") == true {
        ("Unknown", "DeploymentPaused")
    } else if complete {
        ("True", "NewReplicaSetAvailable")
    } else if expired {
        ("False", "ProgressDeadlineExceeded")
    } else {
        ("True", "ReplicaSetUpdated")
    }
}
fn available_condition(old: &Value, desired: i64, unavailable: i64, available: i64) -> Value {
    let enough = available >= desired - unavailable;
    let (status, reason) = if enough {
        ("True", "MinimumReplicasAvailable")
    } else {
        ("False", "MinimumReplicasUnavailable")
    };
    condition(
        old,
        ConditionSpec {
            kind: "Available",
            status,
            reason,
            message: "observed ReplicaSet availability",
            update: false,
            deployment: true,
        },
    )
}
fn progressing_condition(old: &Value, state: &str, reason: &str, progressed: bool) -> Value {
    condition(
        old,
        ConditionSpec {
            kind: "Progressing",
            status: state,
            reason,
            message: "native Deployment reconciliation",
            update: progressed,
            deployment: true,
        },
    )
}
fn failure_condition(old: &Value, sets: &[Value], error: Option<&Error>) -> MaybeValue {
    if let Some(error) = error {
        return Some(condition(
            old,
            ConditionSpec {
                kind: "ReplicaFailure",
                status: "True",
                reason: "FailedManageReplicaSets",
                message: &failure(error),
                update: false,
                deployment: true,
            },
        ));
    }
    let failed = sets
        .iter()
        .flat_map(|set| values(&set.at("status").at("conditions")))
        .find(|condition| condition["type"] == "ReplicaFailure" && condition["status"] == "True")?;
    Some(condition(
        old,
        ConditionSpec {
            kind: "ReplicaFailure",
            status: "True",
            reason: "FailedCreate",
            message: failed["message"]
                .as_str()
                .unwrap_or("ReplicaSet reconciliation failed"),
            update: false,
            deployment: true,
        },
    ))
}
fn deployment_status(d: &Value, sets: &[Value], error: Option<&Error>) -> Value {
    let desired = replicas(d).unwrap_or(0);
    let old = &d["status"];
    let new = current(sets, d);
    let counts = status_counts(sets, new);
    let complete =
        counts.updated == desired && counts.total == desired && counts.available >= desired;
    let unavailable = if d.at("spec").at("strategy").at("type") == "Recreate" {
        0
    } else {
        bounds(d).map_or(0, |bounds| bounds.1)
    };
    let progressed = deployment_progressed(d, old, &counts);
    let expired = deployment_expired(d, old, progressed, complete);
    let (state, reason) = progress_phase(d, complete, expired);
    let mut conditions = vec![
        available_condition(old, desired, unavailable, counts.available),
        progressing_condition(old, state, reason, progressed),
    ];
    if let Some(failure) = failure_condition(old, sets, error) {
        conditions.push(failure);
    }
    json!({"observedGeneration":d.at("metadata").at("generation"),"replicas":counts.total,"updatedReplicas":counts.updated,"readyReplicas":counts.ready,"availableReplicas":counts.available,"unavailableReplicas":(desired-counts.available).max(0),"conditions":conditions})
}
#[cfg(test)]
mod tests {
    use super::*;
    fn set(desired: i64, available: i64) -> Value {
        json!({"metadata":{"generation":1},"spec":{"replicas":desired},"status":{"observedGeneration":1,"replicas":desired,"availableReplicas":available}})
    }
    fn deployment() -> Value {
        json!({"spec":{"replicas":2,"strategy":{"type":"RollingUpdate","rollingUpdate":{"maxSurge":1,"maxUnavailable":0}}}})
    }
    #[test]
    /// # Panics
    fn rollout_preserves_availability_and_waits_for_observation() {
        let d = deployment();
        assert_eq!(plan(&d, &[set(2, 2), set(0, 0)], 1).unwrap(), Some((1, 1)));
        assert_eq!(plan(&d, &[set(2, 2), set(1, 0)], 1).unwrap(), None);
        assert_eq!(plan(&d, &[set(2, 2), set(1, 1)], 1).unwrap(), Some((0, 1)));
        assert_eq!(plan(&d, &[set(1, 1), set(1, 1)], 1).unwrap(), Some((1, 2)));
        assert_eq!(plan(&d, &[set(1, 1), set(2, 1)], 1).unwrap(), None);
        assert_eq!(plan(&d, &[set(1, 1), set(2, 2)], 1).unwrap(), Some((0, 0)));
        let mut pending = set(1, 1);
        pending["metadata"]["generation"] = 2.into();
        assert_eq!(plan(&d, &[set(2, 2), pending], 1).unwrap(), None);
    }
    #[test]
    /// # Panics
    fn percentage_rounding_unhealthy_cleanup_and_zero_scale() {
        assert_eq!(fraction(&json!("25%"), 1, true).unwrap(), 1);
        assert_eq!(fraction(&json!("25%"), 1, false).unwrap(), 0);
        let mut d = deployment();
        assert_eq!(plan(&d, &[set(2, 1), set(1, 0)], 1).unwrap(), Some((0, 1)));
        d["spec"]["replicas"] = 0.into();
        assert_eq!(plan(&d, &[set(2, 2), set(0, 0)], 1).unwrap(), Some((0, 0)));
        d["spec"]["replicas"] = 1.into();
        d["spec"]["strategy"]["rollingUpdate"] = json!({"maxSurge":0,"maxUnavailable":0});
        assert!(bounds(&d).is_err());
    }
    #[test]
    /// # Panics
    fn progress_deadline_remains_failed_until_actual_progress() {
        let mut d = deployment();
        d["metadata"] = json!({"generation":1});
        d["status"] = json!({"observedGeneration":1,"replicas":0,"updatedReplicas":0,"availableReplicas":0,"readyReplicas":0,"conditions":[{"type":"Progressing","status":"False","reason":"ProgressDeadlineExceeded","lastUpdateTime":timestamp(),"lastTransitionTime":timestamp()}]});
        let status = deployment_status(&d, &[], None);
        assert!(
            values(&status["conditions"]).any(|c| c["type"] == "Progressing"
                && c["status"] == "False"
                && c["reason"] == "ProgressDeadlineExceeded")
        );
        d["metadata"]["generation"] = 2.into();
        let status = deployment_status(&d, &[], None);
        assert!(values(&status["conditions"])
            .any(|c| c["type"] == "Progressing" && c["status"] == "True"));
    }
}

#[cfg(test)]
mod api_tests {
    use super::*;
    use crate::test_support::{list, set_path, MockApi};
    use serde_json::{json, Value};

    fn deployment() -> Value {
        json!({
            "apiVersion":"apps/v1","kind":"Deployment",
            "metadata":{"name":"web","namespace":"default","uid":"dep-uid","resourceVersion":"1","generation":1},
            "spec":{"replicas":1,"selector":{"matchLabels":{"app":"web"}},"strategy":{"type":"RollingUpdate","rollingUpdate":{"maxSurge":1,"maxUnavailable":0}},"template":{"metadata":{"labels":{"app":"web"}},"spec":{"containers":[]}}}
        })
    }
    fn set(name: &str, replicas: i64, observed: bool) -> Value {
        json!({
            "apiVersion":"apps/v1","kind":"ReplicaSet",
            "metadata":{"name":name,"namespace":"default","uid":format!("{name}-uid"),"resourceVersion":"1","generation":1,"labels":{"app":"web"},"creationTimestamp":"2026-01-01T00:00:00Z"},
            "spec":{"replicas":replicas,"selector":{"matchLabels":{"app":"web"}},"template":{"metadata":{"labels":{"app":"web"}}}},
            "status":{"observedGeneration":if observed {1} else {0},"replicas":replicas,"availableReplicas":if observed {replicas} else {0}}
        })
    }
    #[test]
    /// # Panics
    fn recreate_and_ownership_history_helpers_cover_edges() {
        let old = set("old", 2, true);
        let new = set("new", 0, true);
        assert_eq!(
            plan_recreate(2, &[old, new.clone()], 1).unwrap(),
            Some((0, 0))
        );
        let mut counted_old = set("old", 0, true);
        set_path(&mut counted_old, "/status/replicas", json!(1));
        assert_eq!(
            plan_recreate(2, &[counted_old, new.clone()], 1).unwrap(),
            None
        );
        let mut old_zero = set("old", 0, false);
        set_path(&mut old_zero, "/status/replicas", json!(0));
        assert_eq!(
            plan_recreate(2, &[old_zero, new.clone()], 1).unwrap(),
            Some((1, 2))
        );
        let mut old_zero_observed = set("old", 0, true);
        set_path(&mut old_zero_observed, "/spec/replicas", json!(0));
        set_path(&mut old_zero_observed, "/status/replicas", json!(0));
        assert_eq!(
            plan_recreate(2, &[old_zero_observed.clone(), new.clone()], 1).unwrap(),
            Some((1, 2))
        );
        assert_eq!(
            plan_recreate(0, &[old_zero_observed, new], 1).unwrap(),
            None
        );
        let deployment = deployment();
        let orphan = json!({
            "apiVersion":"apps/v1","kind":"ReplicaSet",
            "metadata":{"name":"orphan","namespace":"default","uid":"orphan-uid","labels":{"app":"web"},"ownerReferences":[]}
        });
        let changed = set_ownership_change(&deployment, &orphan).unwrap();
        assert_eq!(
            changed
                .get("metadata")
                .unwrap_or(&Value::Null)
                .get("ownerReferences")
                .unwrap_or(&Value::Null)
                .get(0)
                .unwrap_or(&Value::Null)
                .get("uid")
                .unwrap_or(&Value::Null),
            "dep-uid"
        );
        assert!(
            set_ownership_change(&deployment, &json!({"metadata":{"labels":{"app":"other"}}}))
                .is_none()
        );
        let mut ours_mismatch = set("ours", 0, true);
        set_path(
            &mut ours_mismatch,
            "/metadata/ownerReferences",
            json!([owner(&deployment)]),
        );
        set_path(
            &mut ours_mismatch,
            "/metadata/labels",
            json!({"app":"other"}),
        );
        let changed = set_ownership_change(&deployment, &ours_mismatch).unwrap();
        assert!(changed
            .get("metadata")
            .unwrap_or(&Value::Null)
            .get("ownerReferences")
            .unwrap_or(&Value::Null)
            .as_array()
            .unwrap()
            .is_empty());
        let old = set("old", 0, true);
        let current = set("new", 1, true);
        let mut sets = vec![old, current];
        set_path(sets.get_mut(0).unwrap(), "/status/replicas", json!(0));
        assert!(history_ready(&deployment, &sets, 1).unwrap());
        assert_eq!(old_zero_sets(&sets, 1).len(), 1);
        set_path(sets.get_mut(1).unwrap(), "/status/replicas", json!(0));
        set_path(
            sets.get_mut(1).unwrap(),
            "/status/availableReplicas",
            json!(0),
        );
        assert!(!history_ready(&deployment, &sets, 1).unwrap());
        let mut revision = set("new", 0, true);
        set_path(
            &mut revision,
            "/metadata/annotations",
            json!({REVISION:"4"}),
        );
        assert_eq!(next_revision(&[revision]).unwrap(), 5);
        let mut overflow = set("new", 0, true);
        set_path(
            &mut overflow,
            "/metadata/annotations",
            json!({REVISION:"9223372036854775807"}),
        );
        assert!(next_revision(&[overflow]).is_err());
    }
    #[test]
    /// # Panics
    fn status_phases_failures_and_deadlines_cover_edges() {
        let mut d = deployment();
        set_path(
            &mut d,
            "/status",
            json!({"observedGeneration":1,"conditions":[{"type":"Progressing","status":"False","reason":"ProgressDeadlineExceeded"}]}),
        );
        let failed = deployment_status(&d, &[], None);
        let condition = values(failed.get("conditions").unwrap_or(&Value::Null))
            .find(|condition| condition.get("type").unwrap_or(&Value::Null) == "Progressing")
            .unwrap();
        assert_eq!(
            condition.get("reason").unwrap_or(&Value::Null),
            "ProgressDeadlineExceeded"
        );
        let error = Error::Invalid("failed");
        let failed = deployment_status(&deployment(), &[], Some(&error));
        assert!(
            values(failed.get("conditions").unwrap_or(&Value::Null)).any(|condition| condition
                .get("type")
                .unwrap_or(&Value::Null)
                == "ReplicaFailure"
                && condition.get("reason").unwrap_or(&Value::Null) == "FailedManageReplicaSets")
        );
        let mut with_failed = set("new", 0, true);
        set_path(
            &mut with_failed,
            "/status/conditions",
            json!([{"type":"ReplicaFailure","status":"True","message":"quota"}]),
        );
        let failed = deployment_status(&deployment(), &[with_failed], None);
        assert!(
            values(failed.get("conditions").unwrap_or(&Value::Null)).any(|condition| condition
                .get("type")
                .unwrap_or(&Value::Null)
                == "ReplicaFailure"
                && condition.get("reason").unwrap_or(&Value::Null) == "FailedCreate")
        );
        let mut paused = deployment();
        set_path(&mut paused, "/spec/paused", true.into());
        assert_eq!(
            progress_phase(&paused, false, false),
            ("Unknown", "DeploymentPaused")
        );
        assert_eq!(
            progress_phase(&deployment(), true, false),
            ("True", "NewReplicaSetAvailable")
        );
        assert_eq!(
            progress_phase(&deployment(), false, true),
            ("False", "ProgressDeadlineExceeded")
        );
        let old = json!({"conditions":[{"type":"Progressing","status":"False","reason":"ProgressDeadlineExceeded"}]});
        assert!(deployment_expired(&deployment(), &old, false, false));
        assert!(!deployment_expired(&deployment(), &old, true, false));
        assert!(deadline_shape(
            Some(&json!({"reason":"ProgressDeadlineExceeded"})),
            1
        ));
        assert!(!deadline_shape(Some(&json!({"lastUpdateTime":"bad"})), 1));
    }
    #[tokio::test]
    /// # Panics
    async fn deployment_once_creates_replicaset_and_writes_status() {
        let api = MockApi::start().await;
        let d = deployment();
        api.route(
            "GET",
            "/apis/apps/v1/namespaces/default/deployments/web",
            200,
            d.clone(),
        );
        api.route(
            "GET",
            "/apis/apps/v1/namespaces/default/replicasets",
            200,
            list(vec![], "1"),
        );
        api.route(
            "POST",
            "/apis/apps/v1/namespaces/default/replicasets",
            201,
            set("created", 0, true),
        );
        api.route(
            "PUT",
            "/apis/apps/v1/namespaces/default/deployments/web/status",
            200,
            d.clone(),
        );
        deployment_once(api.client.clone(), "default", "web")
            .await
            .unwrap();
        let requests = api.requests();
        assert!(requests
            .iter()
            .any(|(method, path, _)| method == "POST" && path.ends_with("/replicasets")));
        assert!(requests
            .iter()
            .any(|(method, path, _)| method == "PUT" && path.ends_with("/deployments/web/status")));
        let missing = MockApi::start().await;
        deployment_once(missing.client, "default", "web")
            .await
            .unwrap();
    }
    #[tokio::test]
    /// # Panics
    async fn ensure_min_ready_and_history_cleanup_mutate_replicasets() {
        let api = MockApi::start().await;
        let d = deployment();
        api.route(
            "GET",
            "/apis/apps/v1/namespaces/default/deployments/web",
            200,
            d.clone(),
        );
        let mut current = set("current", 1, true);
        set_path(&mut current, "/spec/minReadySeconds", json!(0));
        api.route(
            "PUT",
            "/apis/apps/v1/namespaces/default/replicasets/current",
            200,
            current.clone(),
        );
        let sets_api = Api::<ReplicaSet>::namespaced(api.client.clone(), "default");
        let api_d = Api::<Deployment>::namespaced(api.client.clone(), "default");
        let mut sets = vec![current.clone()];
        assert!(ensure_min_ready(&api_d, &sets_api, &d, &mut sets, 0, 5)
            .await
            .unwrap());
        assert!(!ensure_min_ready(&api_d, &sets_api, &d, &mut sets, 0, 5)
            .await
            .unwrap());
        let mut old = set("old", 0, true);
        set_path(&mut old, "/status/replicas", json!(0));
        let mut d_two = d.clone();
        set_path(&mut d_two, "/spec/revisionHistoryLimit", json!(0));
        api.route(
            "GET",
            "/api/v1/namespaces/default/pods",
            200,
            list(vec![], "1"),
        );
        api.route(
            "DELETE",
            "/apis/apps/v1/namespaces/default/replicasets/old",
            200,
            json!({"kind":"Status","status":"Success","code":200}),
        );
        let pods_api = Api::<Pod>::namespaced(api.client.clone(), "default");
        cleanup_history(&api_d, &sets_api, &pods_api, &d_two, &[old, current], 1)
            .await
            .unwrap();
        assert!(api
            .requests()
            .iter()
            .any(|(method, path, _)| method == "DELETE" && path.ends_with("/old")));
    }
    #[tokio::test]
    /// # Panics
    async fn ownership_reconciliation_claims_orphan_replicaset() {
        let api = MockApi::start().await;
        let d = deployment();
        api.route(
            "GET",
            "/apis/apps/v1/namespaces/default/deployments/web",
            200,
            d.clone(),
        );
        let mut orphan = set("orphan", 0, true);
        set_path(&mut orphan, "/metadata/ownerReferences", json!([]));
        api.route(
            "PUT",
            "/apis/apps/v1/namespaces/default/replicasets/orphan",
            200,
            orphan.clone(),
        );
        let api_d = Api::<Deployment>::namespaced(api.client.clone(), "default");
        let sets_api = Api::<ReplicaSet>::namespaced(api.client.clone(), "default");
        assert!(reconcile_set_ownership(&api_d, &sets_api, &d, &[orphan])
            .await
            .unwrap());
        let requests = api.requests();
        assert!(requests
            .iter()
            .any(|(method, path, _)| method == "PUT" && path.ends_with("/orphan")));
    }
}

#[cfg(test)]
mod mutation_tests {
    use super::*;
    use crate::test_support::{list, set_path, MockApi};
    use serde_json::json;

    fn deployment_fixture() -> Value {
        json!({
            "apiVersion":"apps/v1","kind":"Deployment",
            "metadata":{"name":"web","namespace":"default","uid":"dep-uid","resourceVersion":"1","generation":1},
            "spec":{"replicas":2,"selector":{"matchLabels":{"app":"web"}},"strategy":{"type":"RollingUpdate","rollingUpdate":{"maxSurge":1,"maxUnavailable":0}},"template":{"metadata":{"labels":{"app":"web"}},"spec":{"containers":[]}}}
        })
    }
    fn rs_fixture(name: &str, replicas: i64, observed: bool) -> Value {
        json!({
            "apiVersion":"apps/v1","kind":"ReplicaSet",
            "metadata":{"name":name,"namespace":"default","uid":format!("{name}-uid"),"resourceVersion":"1","generation":1,"labels":{"app":"web"},"creationTimestamp":"2026-01-01T00:00:00Z"},
            "spec":{"replicas":replicas,"selector":{"matchLabels":{"app":"web"}},"template":{"metadata":{"labels":{"app":"web"}},"spec":{"containers":[]}}},
            "status":{"observedGeneration":if observed {1} else {0},"replicas":replicas,"availableReplicas":if observed {replicas} else {0}}
        })
    }
    fn owned_pod(name: &str, set: &Value) -> Value {
        json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":name,"namespace":"default","uid":format!("{name}-uid"),"resourceVersion":"1","labels":{"app":"web"},"ownerReferences":[owner(set)]},"spec":{"containers":[]}})
    }
    fn condition_field(status: &Value, kind: &str, field: &str) -> Value {
        values(status.get("conditions").unwrap_or(&Value::Null))
            .find(|condition| condition.get("type") == Some(&json!(kind)))
            .and_then(|condition| condition.get(field))
            .cloned()
            .unwrap_or(Value::Null)
    }
    fn live_deployment(api: &MockApi, d: &Value) {
        api.route(
            "GET",
            "/apis/apps/v1/namespaces/default/deployments/web",
            200,
            d.clone(),
        );
    }
    fn put_new_set(api: &MockApi, replicas: i64) {
        api.route(
            "PUT",
            "/apis/apps/v1/namespaces/default/replicasets/new",
            200,
            rs_fixture("new", replicas, true),
        );
    }

    #[test]
    /// # Panics
    fn rollout_plan_arithmetic_and_bounds_edges() {
        let sets = vec![rs_fixture("old", 0, true), rs_fixture("new", 1, true)];
        assert_eq!(plan_scale_up(&sets, 1, 1, 1, 1).unwrap(), None);
        assert_eq!(plan_scale_up(&sets, 1, 1, 3, 2).unwrap(), Some((1, 3)));
        let old = rs_fixture("old", 1, true);
        let new = rs_fixture("new", 0, true);
        assert_eq!(plan_scale_down(&[old, new], 1, 1, 1).unwrap(), Some((0, 0)));
    }

    #[test]
    /// # Panics
    fn hash_conflict_detects_each_source() {
        let d = deployment_fixture();
        assert!(!hash_conflict(&d));
        let mut template_hash_value = d.clone();
        set_path(
            &mut template_hash_value,
            "/spec/template/metadata/labels/pod-template-hash",
            json!("x"),
        );
        assert!(hash_conflict(&template_hash_value));
        let mut selector_hash = d.clone();
        set_path(
            &mut selector_hash,
            "/spec/selector/matchLabels/pod-template-hash",
            json!("x"),
        );
        assert!(hash_conflict(&selector_hash));
        let mut expression_hash = d.clone();
        set_path(
            &mut expression_hash,
            "/spec/selector/matchExpressions",
            json!([{"key":HASH}]),
        );
        assert!(hash_conflict(&expression_hash));
        let mut expression_other = d;
        set_path(
            &mut expression_other,
            "/spec/selector/matchExpressions",
            json!([{"key":"other"}]),
        );
        assert!(!hash_conflict(&expression_other));
    }

    #[test]
    /// # Panics
    fn prepare_sync_returns_expected_pair_and_rejects_hash_conflict() {
        let d = deployment_fixture();
        assert_eq!(prepare_sync(&d).unwrap(), (2, 0));
        let mut conflicted = d;
        set_path(
            &mut conflicted,
            "/spec/selector/matchLabels/pod-template-hash",
            json!("x"),
        );
        assert!(prepare_sync(&conflicted).is_err());
    }

    #[test]
    /// # Panics
    fn orphan_and_owner_update_matrix_cover_edges() {
        let d = deployment_fixture();
        assert!(orphan_set(&json!({"metadata":{"ownerReferences":[]}})));
        assert!(orphan_set(
            &json!({"metadata":{"ownerReferences":[{"controller":false}]}})
        ));
        assert!(!orphan_set(
            &json!({"metadata":{"ownerReferences":[{"controller":true}]}})
        ));
        let set = json!({"metadata":{"ownerReferences":[{"uid":"other"}]}});
        let orphan_only = updated_set_owners(&d, &set, true, false);
        assert_eq!(
            orphan_only
                .pointer("/metadata/ownerReferences")
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(1)
        );
        let matching_only = updated_set_owners(&d, &set, false, true);
        assert_eq!(
            matching_only
                .pointer("/metadata/ownerReferences")
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(1)
        );
        let both = updated_set_owners(&d, &set, true, true);
        assert_eq!(
            both.pointer("/metadata/ownerReferences/1/uid"),
            Some(&json!("dep-uid"))
        );
    }

    #[test]
    /// # Panics
    fn sorted_owned_sets_keep_only_active_owned_sets() {
        let d = deployment_fixture();
        let mut good = rs_fixture("good", 1, true);
        set_path(&mut good, "/metadata/ownerReferences", json!([owner(&d)]));
        let mut dead = rs_fixture("dead", 1, true);
        set_path(&mut dead, "/metadata/ownerReferences", json!([owner(&d)]));
        set_path(
            &mut dead,
            "/metadata/deletionTimestamp",
            json!("2026-01-01T00:00:00Z"),
        );
        let unowned = rs_fixture("unowned", 1, true);
        let sorted = sorted_owned_sets(vec![dead, unowned, good], &d);
        assert_eq!(sorted.len(), 1);
        assert_eq!(
            sorted.first().and_then(|set| set.pointer("/metadata/name")),
            Some(&json!("good"))
        );
    }

    #[test]
    /// # Panics
    fn new_replicaset_carries_hash_labels_selector_and_revision() {
        let d = deployment_fixture();
        let digest = template_hash(&d).unwrap();
        assert_eq!(digest.len(), 16);
        let created = new_replicaset(&d, &[], 3).unwrap();
        let created = serde_json::to_value(created).unwrap();
        assert_eq!(
            created.pointer("/metadata/name"),
            Some(&json!(format!("web-{digest}")))
        );
        assert_eq!(
            created.pointer("/metadata/labels/pod-template-hash"),
            Some(&json!(digest))
        );
        assert_eq!(
            created.pointer("/spec/selector/matchLabels/pod-template-hash"),
            Some(&json!(digest))
        );
        assert_eq!(
            created.pointer("/spec/template/metadata/labels/pod-template-hash"),
            Some(&json!(digest))
        );
        assert_eq!(
            created.pointer("/metadata/annotations/deployment.kubernetes.io~1revision"),
            Some(&json!("1"))
        );
        assert_eq!(created.pointer("/spec/replicas"), Some(&json!(0)));
        assert_eq!(created.pointer("/spec/minReadySeconds"), Some(&json!(3)));
    }

    #[tokio::test]
    /// # Panics
    async fn recreate_delay_early_returns_without_listing_pods() {
        let api = MockApi::start().await;
        let pods_api = Api::<Pod>::namespaced(api.client.clone(), "default");
        let d = deployment_fixture();
        let old = rs_fixture("old", 1, true);
        let new = rs_fixture("new", 1, true);
        assert!(
            !recreate_delay(&pods_api, &d, &[old.clone(), new.clone()], 1, 1)
                .await
                .unwrap()
        );
        let mut recreate = d;
        set_path(&mut recreate, "/spec/strategy/type", json!("Recreate"));
        assert!(!recreate_delay(&pods_api, &recreate, &[old, new], 1, 0)
            .await
            .unwrap());
    }

    #[tokio::test]
    /// # Panics
    async fn recreate_delay_waits_for_active_old_pods() {
        let api = MockApi::start().await;
        let pods_api = Api::<Pod>::namespaced(api.client.clone(), "default");
        let mut recreate = deployment_fixture();
        set_path(&mut recreate, "/spec/strategy/type", json!("Recreate"));
        let old = rs_fixture("old", 1, true);
        let new = rs_fixture("new", 1, true);
        let old_pod = owned_pod("old-pod", &old);
        api.route(
            "GET",
            "/api/v1/namespaces/default/pods",
            200,
            list(vec![old_pod.clone()], "1"),
        );
        assert!(
            recreate_delay(&pods_api, &recreate, &[old.clone(), new.clone()], 1, 1)
                .await
                .unwrap()
        );
        api.route(
            "GET",
            "/api/v1/namespaces/default/pods",
            200,
            list(vec![owned_pod("new-pod", &new)], "2"),
        );
        assert!(
            !recreate_delay(&pods_api, &recreate, &[old.clone(), new.clone()], 1, 1)
                .await
                .unwrap()
        );
        let mut inactive = old_pod;
        set_path(
            &mut inactive,
            "/metadata/deletionTimestamp",
            json!("2026-01-01T00:00:00Z"),
        );
        api.route(
            "GET",
            "/api/v1/namespaces/default/pods",
            200,
            list(vec![inactive], "3"),
        );
        assert!(!recreate_delay(&pods_api, &recreate, &[old, new], 1, 1)
            .await
            .unwrap());
    }

    #[tokio::test]
    /// # Panics
    async fn set_replicas_and_persist_plan_mutate_target() {
        let mut target = rs_fixture("new", 0, true);
        set_replicas(&mut target, 4);
        assert_eq!(target.pointer("/spec/replicas"), Some(&json!(4)));
        let api = MockApi::start().await;
        let d = deployment_fixture();
        live_deployment(&api, &d);
        put_new_set(&api, 3);
        let deployments = Api::<Deployment>::namespaced(api.client.clone(), "default");
        let sets_api = Api::<ReplicaSet>::namespaced(api.client.clone(), "default");
        let mut sets = vec![rs_fixture("new", 0, true)];
        persist_plan(&deployments, &sets_api, &d, &mut sets, 0, 3)
            .await
            .unwrap();
        assert_eq!(
            sets.first().and_then(|set| set.pointer("/spec/replicas")),
            Some(&json!(3))
        );
        assert!(api.requests().iter().any(|(method, path, _)| {
            method == "PUT" && path == "/apis/apps/v1/namespaces/default/replicasets/new"
        }));
    }

    #[tokio::test]
    /// # Panics
    async fn apply_plan_returns_false_when_paused() {
        let api = MockApi::start().await;
        let mut paused = deployment_fixture();
        set_path(&mut paused, "/spec/paused", json!(true));
        let deployments = Api::<Deployment>::namespaced(api.client.clone(), "default");
        let sets_api = Api::<ReplicaSet>::namespaced(api.client.clone(), "default");
        let pods_api = Api::<Pod>::namespaced(api.client.clone(), "default");
        let mut sets = vec![rs_fixture("new", 0, true)];
        assert!(
            !apply_plan(&deployments, &sets_api, &pods_api, &paused, &mut sets, 0)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    /// # Panics
    async fn apply_plan_returns_true_and_persists_step() {
        let api = MockApi::start().await;
        let d = deployment_fixture();
        live_deployment(&api, &d);
        put_new_set(&api, 1);
        let deployments = Api::<Deployment>::namespaced(api.client.clone(), "default");
        let sets_api = Api::<ReplicaSet>::namespaced(api.client.clone(), "default");
        let pods_api = Api::<Pod>::namespaced(api.client.clone(), "default");
        let mut sets = vec![rs_fixture("old", 2, true), rs_fixture("new", 0, true)];
        assert!(
            apply_plan(&deployments, &sets_api, &pods_api, &d, &mut sets, 1)
                .await
                .unwrap()
        );
        assert!(api.requests().iter().any(|(method, path, _)| {
            method == "PUT" && path == "/apis/apps/v1/namespaces/default/replicasets/new"
        }));
    }

    #[test]
    /// # Panics
    fn old_zero_sets_filter_matrix_requires_observed_zero_and_old_index() {
        let old_unobserved = rs_fixture("old-unobs", 0, false);
        let old_zero = rs_fixture("old-zero", 0, true);
        let new_zero = rs_fixture("new-zero", 0, true);
        let sets = [old_unobserved, old_zero, new_zero];
        let zeros = old_zero_sets(&sets, 2);
        assert_eq!(zeros.len(), 1);
        assert_eq!(
            zeros.first().and_then(|set| set.pointer("/metadata/name")),
            Some(&json!("old-zero"))
        );
    }

    #[tokio::test]
    /// # Panics
    async fn cleanup_history_deletes_exact_excess() {
        let api = MockApi::start().await;
        let mut d = deployment_fixture();
        set_path(&mut d, "/spec/revisionHistoryLimit", json!(1));
        let sets = vec![
            rs_fixture("old1", 0, true),
            rs_fixture("old2", 0, true),
            rs_fixture("old3", 0, true),
            rs_fixture("new", 2, true),
        ];
        live_deployment(&api, &d);
        api.route(
            "GET",
            "/api/v1/namespaces/default/pods",
            200,
            list(vec![], "1"),
        );
        for name in ["old1", "old2"] {
            api.route(
                "DELETE",
                &format!("/apis/apps/v1/namespaces/default/replicasets/{name}"),
                200,
                json!({"kind":"Status","status":"Success","code":200}),
            );
        }
        let deployments = Api::<Deployment>::namespaced(api.client.clone(), "default");
        let sets_api = Api::<ReplicaSet>::namespaced(api.client.clone(), "default");
        let pods_api = Api::<Pod>::namespaced(api.client.clone(), "default");
        cleanup_history(&deployments, &sets_api, &pods_api, &d, &sets, 3)
            .await
            .unwrap();
        let deletions: Vec<_> = api
            .requests()
            .into_iter()
            .filter(|(method, _, _)| method == "DELETE")
            .map(|(_, path, _)| path)
            .collect();
        assert_eq!(deletions.len(), 2);
        assert!(deletions.iter().any(|path| path.ends_with("/old1")));
        assert!(deletions.iter().any(|path| path.ends_with("/old2")));
    }

    #[tokio::test]
    /// # Panics
    async fn delete_unused_set_skips_when_pod_owned_or_owner_stale() {
        let api = MockApi::start().await;
        let d = deployment_fixture();
        let set = rs_fixture("old", 0, true);
        let deployments = Api::<Deployment>::namespaced(api.client.clone(), "default");
        let sets_api = Api::<ReplicaSet>::namespaced(api.client.clone(), "default");
        live_deployment(&api, &d);
        api.route(
            "DELETE",
            "/apis/apps/v1/namespaces/default/replicasets/old",
            200,
            json!({"kind":"Status","status":"Success","code":200}),
        );
        delete_unused_set(
            &deployments,
            &sets_api,
            &[owned_pod("child", &set)],
            &d,
            &set,
        )
        .await
        .unwrap();
        assert!(!api
            .requests()
            .iter()
            .any(|(method, _, _)| method == "DELETE"));
        api.route(
            "GET",
            "/apis/apps/v1/namespaces/default/deployments/web",
            404,
            json!({"kind":"Status","status":"Failure","code":404,"reason":"NotFound","message":"missing"}),
        );
        delete_unused_set(&deployments, &sets_api, &[], &d, &set)
            .await
            .unwrap();
        assert!(!api
            .requests()
            .iter()
            .any(|(method, _, _)| method == "DELETE"));
    }

    #[tokio::test]
    /// # Panics
    async fn delete_unused_set_deletes_live_unused_set() {
        let api = MockApi::start().await;
        let d = deployment_fixture();
        let set = rs_fixture("old", 0, true);
        let deployments = Api::<Deployment>::namespaced(api.client.clone(), "default");
        let sets_api = Api::<ReplicaSet>::namespaced(api.client.clone(), "default");
        live_deployment(&api, &d);
        api.route(
            "DELETE",
            "/apis/apps/v1/namespaces/default/replicasets/old",
            200,
            json!({"kind":"Status","status":"Success","code":200}),
        );
        delete_unused_set(&deployments, &sets_api, &[], &d, &set)
            .await
            .unwrap();
        assert!(api.requests().iter().any(|(method, path, _)| {
            method == "DELETE" && path == "/apis/apps/v1/namespaces/default/replicasets/old"
        }));
    }

    #[tokio::test]
    /// # Panics
    async fn sync_existing_updates_min_ready_and_reports_action() {
        let api = MockApi::start().await;
        let mut d = deployment_fixture();
        set_path(&mut d, "/spec/minReadySeconds", json!(1));
        live_deployment(&api, &d);
        put_new_set(&api, 2);
        let deployments = Api::<Deployment>::namespaced(api.client.clone(), "default");
        let sets_api = Api::<ReplicaSet>::namespaced(api.client.clone(), "default");
        let pods_api = Api::<Pod>::namespaced(api.client.clone(), "default");
        let mut sets = vec![rs_fixture("new", 2, true)];
        sync_existing(&deployments, &sets_api, &pods_api, &d, &mut sets, 0)
            .await
            .unwrap();
        assert!(api.requests().iter().any(|(method, path, _)| {
            method == "PUT" && path == "/apis/apps/v1/namespaces/default/replicasets/new"
        }));
    }

    #[tokio::test]
    /// # Panics
    async fn sync_after_min_ready_applies_plan() {
        let api = MockApi::start().await;
        let d = deployment_fixture();
        live_deployment(&api, &d);
        put_new_set(&api, 1);
        let deployments = Api::<Deployment>::namespaced(api.client.clone(), "default");
        let sets_api = Api::<ReplicaSet>::namespaced(api.client.clone(), "default");
        let pods_api = Api::<Pod>::namespaced(api.client.clone(), "default");
        let mut sets = vec![rs_fixture("old", 2, true), rs_fixture("new", 0, true)];
        sync_after_min_ready(&deployments, &sets_api, &pods_api, &d, &mut sets, 1)
            .await
            .unwrap();
        assert!(api.requests().iter().any(|(method, path, _)| {
            method == "PUT" && path == "/apis/apps/v1/namespaces/default/replicasets/new"
        }));
    }

    #[tokio::test]
    /// # Panics
    async fn deployment_controller_stays_pending_until_cancelled() {
        let api = MockApi::start().await;
        let mut task = tokio::spawn(run_deployment_controller(api.client.clone()));
        let outcome = tokio::time::timeout(Duration::from_millis(80), &mut task).await;
        assert!(outcome.is_err(), "deployment controller returned early");
        task.abort();
        drop(task.await);
    }

    #[test]
    /// # Panics
    fn deployment_progressed_generation_and_count_clauses() {
        let d = deployment_fixture();
        let base_old = json!({"observedGeneration":1,"replicas":1,"updatedReplicas":1,"availableReplicas":1,"readyReplicas":1});
        let base = StatusCounts {
            total: 1,
            ready: 1,
            available: 1,
            updated: 1,
        };
        assert!(!deployment_progressed(&d, &base_old, &base));
        let mut generation = base_old;
        set_path(&mut generation, "/observedGeneration", json!(0));
        assert!(deployment_progressed(&d, &generation, &base));
        let old = json!({"observedGeneration":1,"replicas":0,"updatedReplicas":0,"availableReplicas":1,"readyReplicas":1});
        assert!(deployment_progressed(&d, &old, &base));
        let old = json!({"observedGeneration":1,"replicas":2,"updatedReplicas":2,"availableReplicas":1,"readyReplicas":1});
        assert!(!deployment_progressed(&d, &old, &base));
        let old = json!({"observedGeneration":1,"replicas":1,"updatedReplicas":1,"availableReplicas":0,"readyReplicas":1});
        assert!(deployment_progressed(&d, &old, &base));
        let old = json!({"observedGeneration":1,"replicas":1,"updatedReplicas":1,"availableReplicas":2,"readyReplicas":1});
        assert!(!deployment_progressed(&d, &old, &base));
        let old = json!({"observedGeneration":1,"replicas":1,"updatedReplicas":1,"availableReplicas":1,"readyReplicas":0});
        assert!(deployment_progressed(&d, &old, &base));
        let old = json!({"observedGeneration":1,"replicas":1,"updatedReplicas":1,"availableReplicas":1,"readyReplicas":2});
        assert!(!deployment_progressed(&d, &old, &base));
    }

    #[test]
    /// # Panics
    fn deployment_progressed_replica_delta_and_ordering() {
        let d = deployment_fixture();
        let old = json!({"observedGeneration":1,"replicas":3,"updatedReplicas":0,"availableReplicas":1,"readyReplicas":1});
        let counts = StatusCounts {
            total: 2,
            ready: 1,
            available: 1,
            updated: 0,
        };
        assert!(deployment_progressed(&d, &old, &counts));
        let old = json!({"observedGeneration":1,"replicas":3,"updatedReplicas":1,"availableReplicas":1,"readyReplicas":1});
        let counts = StatusCounts {
            total: 1,
            ready: 1,
            available: 1,
            updated: 1,
        };
        assert!(deployment_progressed(&d, &old, &counts));
        let old = json!({"observedGeneration":1,"replicas":1,"updatedReplicas":-1,"availableReplicas":1,"readyReplicas":1});
        let counts = StatusCounts {
            total: 0,
            ready: 1,
            available: 1,
            updated: -1,
        };
        assert!(deployment_progressed(&d, &old, &counts));
        let old = json!({"observedGeneration":1,"replicas":1,"updatedReplicas":1,"availableReplicas":1,"readyReplicas":1});
        let counts = StatusCounts {
            total: 2,
            ready: 1,
            available: 1,
            updated: 1,
        };
        let d = deployment_fixture();
        assert!(!deployment_progressed(&d, &old, &counts));
    }

    #[test]
    /// # Panics
    fn deadline_shape_compares_timestamps() {
        assert!(deadline_shape(
            Some(&json!({"lastUpdateTime":"2020-01-01T00:00:00Z"})),
            1
        ));
        let recent = timestamp();
        assert!(!deadline_shape(
            Some(&json!({"lastUpdateTime":recent})),
            600
        ));
    }

    #[test]
    /// # Panics
    fn available_condition_boundary_and_shape() {
        let available = available_condition(&json!({}), 2, 1, 1);
        assert_eq!(available.pointer("/status"), Some(&json!("True")));
        assert_eq!(
            available.pointer("/reason"),
            Some(&json!("MinimumReplicasAvailable"))
        );
        assert_eq!(
            available_condition(&json!({}), 2, 1, 0).pointer("/status"),
            Some(&json!("False"))
        );
    }

    #[test]
    /// # Panics
    fn failure_condition_requires_matching_type_and_status() {
        let sets = vec![
            json!({"status":{"conditions":[{"type":"ReplicaFailure","status":"False"},{"type":"Other","status":"True"}]}}),
        ];
        assert!(failure_condition(&json!({}), &sets, None).is_none());
    }

    #[test]
    /// # Panics
    fn deployment_status_complete_when_all_counts_match() {
        let mut d = deployment_fixture();
        set_path(&mut d, "/spec/replicas", json!(1));
        let status = deployment_status(&d, &[rs_fixture("new", 1, true)], None);
        assert_eq!(
            condition_field(&status, "Progressing", "reason"),
            json!("NewReplicaSetAvailable")
        );
    }

    #[test]
    /// # Panics
    fn deployment_status_incomplete_when_total_mismatches() {
        let d = deployment_fixture();
        let status = deployment_status(
            &d,
            &[rs_fixture("old", 1, true), rs_fixture("new", 1, true)],
            None,
        );
        assert_ne!(
            condition_field(&status, "Progressing", "reason"),
            json!("NewReplicaSetAvailable")
        );
    }

    #[test]
    /// # Panics
    fn deployment_status_incomplete_when_available_lags() {
        let mut d = deployment_fixture();
        set_path(&mut d, "/spec/replicas", json!(2));
        let mut new = rs_fixture("new", 2, true);
        set_path(&mut new, "/status/availableReplicas", json!(0));
        let status = deployment_status(&d, &[new], None);
        assert_ne!(
            condition_field(&status, "Progressing", "reason"),
            json!("NewReplicaSetAvailable")
        );
    }

    #[test]
    /// # Panics
    fn deployment_status_recreate_ignores_rolling_unavailable() {
        let mut d = deployment_fixture();
        set_path(&mut d, "/spec/strategy/type", json!("Recreate"));
        set_path(
            &mut d,
            "/spec/strategy/rollingUpdate/maxUnavailable",
            json!(1),
        );
        set_path(&mut d, "/spec/strategy/rollingUpdate/maxSurge", json!(0));
        let mut new = rs_fixture("new", 2, true);
        set_path(&mut new, "/status/availableReplicas", json!(1));
        let status = deployment_status(&d, &[new], None);
        assert_eq!(
            condition_field(&status, "Available", "status"),
            json!("False")
        );
    }
}
