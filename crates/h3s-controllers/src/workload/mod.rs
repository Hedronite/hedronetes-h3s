//! API-only workload ownership, rollout and background collection.
mod cron;
mod cronjob;
mod daemonset;
mod deployment;
mod disruption;
mod endpoints;
mod job;
mod replicaset;
mod statefulset;
use crate::{Error, ResourceCount};
use chrono::{DateTime, Utc};
pub use cron::CronSchedule;
pub use cronjob::{
    cronjob_once, cronjob_once_at_epoch, run_cronjob_controller, CRONJOB_CONTROLLER_ID,
};
pub use daemonset::{daemonset_once, run_daemonset_controller, DAEMONSET_CONTROLLER_ID};
pub use deployment::{deployment_once, run_deployment_controller};
pub use disruption::{disruption_once, run_disruption_controller, DISRUPTION_CONTROLLER_ID};
pub use endpoints::{
    endpoint_gc_once, endpoints_once, mirror_endpoints_once, run_endpoint_controller,
    ENDPOINT_CONTROLLER_ID,
};
use futures_util::StreamExt;
pub use job::{job_once, run_job_controller, JOB_CONTROLLER_ID};
use k8s_openapi::api::{
    apps::v1::{DaemonSet, Deployment, ReplicaSet, StatefulSet},
    batch::v1::{CronJob, Job},
    core::v1::Pod,
};
use kube::{
    api::{DeleteParams, ListParams, PostParams, Preconditions, PropagationPolicy},
    runtime::{watcher, WatchStreamExt},
    Api, Client, Resource, ResourceExt,
};
pub use replicaset::{replicaset_once, run_replicaset_controller};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};
pub use statefulset::{run_statefulset_controller, statefulset_once, STATEFULSET_CONTROLLER_ID};
use std::{fmt::Debug, time::Duration};
pub const DEPLOYMENT_CONTROLLER_ID: &str = "system:h3s:deployment-controller";
pub const REPLICASET_CONTROLLER_ID: &str = "system:h3s:replicaset-controller";
pub const WORKLOAD_GC_ID: &str = "system:h3s:workload-gc";
const LIMIT: u32 = 4096;
const BURST: usize = 8;
type ValueList = Vec<Value>;
type MaybeValue = Option<Value>;
trait ValueAt {
    fn at(&self, key: &str) -> &Value;
}
impl ValueAt for Value {
    fn at(&self, key: &str) -> &Value {
        self.get(key).unwrap_or(&Value::Null)
    }
}
fn now() -> DateTime<Utc> {
    std::time::SystemTime::now().into()
}
fn timestamp() -> String {
    now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}
fn values(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}
/// # Errors
fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str, Error> {
    v[k].as_str()
        .filter(|s| !s.is_empty())
        .ok_or(Error::Invalid("workload identity is incomplete"))
}
/// # Errors
fn identity(v: &Value) -> Result<(&str, &str, &str), Error> {
    Ok((
        text(&v["metadata"], "namespace")?,
        text(&v["metadata"], "name")?,
        text(&v["metadata"], "uid")?,
    ))
}
fn active(p: &Value) -> bool {
    p["metadata"]["deletionTimestamp"].is_null()
        && !matches!(p["status"]["phase"].as_str(), Some("Succeeded" | "Failed"))
}
fn ready(p: &Value) -> bool {
    active(p)
        && values(&p["status"]["conditions"]).any(|c| c["type"] == "Ready" && c["status"] == "True")
}
fn available(p: &Value, seconds: i64) -> bool {
    ready(p)
        && (seconds == 0
            || values(&p["status"]["conditions"])
                .find(|c| c["type"] == "Ready" && c["status"] == "True")
                .and_then(|c| c["lastTransitionTime"].as_str())
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .is_some_and(|t| now().signed_duration_since(t).num_seconds() >= seconds))
}
fn controller(v: &Value) -> Option<&Value> {
    let mut owners = values(&v["metadata"]["ownerReferences"]).filter(|o| o["controller"] == true);
    let first = owners.next()?;
    if owners.next().is_some() {
        None
    } else {
        Some(first)
    }
}
fn owned(child: &Value, parent: &Value) -> bool {
    controller(child).is_some_and(|o| {
        o["uid"] == parent["metadata"]["uid"]
            && o["name"] == parent["metadata"]["name"]
            && o["kind"] == parent["kind"]
            && o["apiVersion"] == parent["apiVersion"]
    }) && child["metadata"]["namespace"] == parent["metadata"]["namespace"]
}
fn owner(parent: &Value) -> Value {
    json!({"apiVersion":parent["apiVersion"],"kind":parent["kind"],"name":parent["metadata"]["name"],"uid":parent["metadata"]["uid"],"controller":true,"blockOwnerDeletion":true})
}
fn matches(selector: &Value, labels: &Value) -> bool {
    let label_count = selector["matchLabels"].as_object().map_or(0, |m| m.len());
    let expr_count = values(&selector["matchExpressions"]).count();
    label_count + expr_count > 0
        && selector["matchLabels"]
            .as_object()
            .is_none_or(|m| m.iter().all(|(k, v)| labels[k] == *v))
        && values(&selector["matchExpressions"]).all(|r| {
            let Some(key) = r["key"].as_str().filter(|k| !k.is_empty()) else {
                return false;
            };
            let present = labels.get(key).is_some();
            let vals: Vec<_> = values(&r["values"]).collect();
            match r["operator"].as_str() {
                Some("In") => !vals.is_empty() && present && vals.contains(&&labels[key]),
                Some("NotIn") => !vals.is_empty() && (!present || !vals.contains(&&labels[key])),
                Some("Exists") => vals.is_empty() && present,
                Some("DoesNotExist") => vals.is_empty() && !present,
                _ => false,
            }
        })
}
/// # Errors
fn replicas(v: &Value) -> Result<i64, Error> {
    v["spec"]["replicas"]
        .as_i64()
        .filter(|n| (0..=i64::from(LIMIT)).contains(n))
        .ok_or(Error::Invalid(
            "replica count exceeds the current bounded controller range",
        ))
}
/// # Errors
fn minimum_ready(v: &Value) -> Result<i64, Error> {
    v["spec"]["minReadySeconds"]
        .as_i64()
        .unwrap_or(0)
        .try_into()
        .map(|n: u32| i64::from(n))
        .map_err(|_| Error::Invalid("invalid minReadySeconds"))
}
/// # Errors
fn template_metadata(template: &Value) -> Result<Value, Error> {
    if template["metadata"].as_object().is_some_and(|m| {
        m.iter()
            .any(|(k, v)| !v.is_null() && !matches!(k.as_str(), "labels" | "annotations"))
    }) {
        return Err(Error::Invalid("unsupported Pod template metadata"));
    }
    Ok(
        json!({"labels":template["metadata"]["labels"],"annotations":template["metadata"]["annotations"]}),
    )
}
struct ConditionSpec<'a> {
    kind: &'a str,
    status: &'a str,
    reason: &'a str,
    message: &'a str,
    update: bool,
    deployment: bool,
}
fn condition(old: &Value, spec: ConditionSpec<'_>) -> Value {
    let ConditionSpec {
        kind,
        status,
        reason,
        message,
        update,
        deployment,
    } = spec;
    let previous = values(&old["conditions"]).find(|c| c["type"] == kind);
    let time = timestamp();
    let transition = previous
        .filter(|c| c["status"] == status)
        .and_then(|c| c["lastTransitionTime"].as_str())
        .unwrap_or(&time);
    let mut c = json!({"type":kind,"status":status,"reason":reason,"message":message,"lastTransitionTime":transition});
    if deployment {
        c["lastUpdateTime"] = previous
            .filter(|c| !update && c["status"] == status && c["reason"] == reason)
            .and_then(|c| c["lastUpdateTime"].as_str())
            .unwrap_or(&time)
            .into();
    }
    c
}
/// # Errors
async fn list<K>(api: &Api<K>) -> Result<Vec<Value>, Error>
where
    K: Clone + Debug + DeserializeOwned + Serialize,
{
    let list = api.list(&ListParams::default().limit(LIMIT)).await?;
    if list.items.len() > LIMIT as usize
        || list
            .metadata
            .continue_
            .as_deref()
            .is_some_and(|c| !c.is_empty())
    {
        return Err(Error::Invalid(
            "workload controller requires complete bounded LIST",
        ));
    }
    list.items
        .iter()
        .map(|v| serde_json::to_value(v).map_err(Into::into))
        .collect()
}
/// # Errors
async fn live<K>(api: &Api<K>, object: &Value) -> Result<bool, Error>
where
    K: Clone + Debug + DeserializeOwned + Resource<DynamicType = ()>,
{
    let (_, name, uid) = identity(object)?;
    Ok(api.get_opt(name).await?.is_some_and(|p| {
        p.uid().as_deref() == Some(uid)
            && p.meta().deletion_timestamp.is_none()
            && p.meta().generation == object["metadata"]["generation"].as_i64()
    }))
}
/// # Errors
async fn status<K>(api: &Api<K>, object: &Value, desired: Value) -> Result<(), Error>
where
    K: Clone + Debug + DeserializeOwned,
{
    if object["status"] == desired {
        return Ok(());
    }
    let mut value = object.clone();
    value["status"] = desired;
    match api
        .replace_status(
            text(&value["metadata"], "name")?,
            &PostParams::default(),
            serde_json::to_vec(&value)?,
        )
        .await
    {
        Ok(_) => Ok(()),
        Err(kube::Error::Api(e)) if matches!(e.code, 404 | 409) => Ok(()),
        Err(e) => Err(e.into()),
    }
}
/// # Errors
async fn replace<K>(api: &Api<K>, object: &Value) -> Result<(), Error>
where
    K: Clone + Debug + DeserializeOwned + Serialize,
{
    let value: K = serde_json::from_value(object.clone())?;
    api.replace(
        text(&object["metadata"], "name")?,
        &PostParams::default(),
        &value,
    )
    .await?;
    Ok(())
}
/// # Errors
async fn delete<K>(api: &Api<K>, object: &Value) -> Result<bool, Error>
where
    K: Clone + Debug + DeserializeOwned,
{
    let dp = DeleteParams {
        propagation_policy: Some(PropagationPolicy::Background),
        preconditions: Some(Preconditions {
            uid: Some(text(&object["metadata"], "uid")?.into()),
            resource_version: Some(text(&object["metadata"], "resourceVersion")?.into()),
        }),
        ..Default::default()
    };
    match api.delete(text(&object["metadata"], "name")?, &dp).await {
        Ok(_) => Ok(true),
        Err(kube::Error::Api(e)) if matches!(e.code, 404 | 409) => Ok(false),
        Err(e) => Err(e.into()),
    }
}
fn failure(error: &Error) -> String {
    match error {
        Error::Api(kube::Error::Api(e)) => {
            format!("workload API operation failed with status {}", e.code)
        }
        Error::Invalid(m) => (*m).into(),
        _ => "workload API operation did not complete".into(),
    }
}

/// # Errors
async fn fetch_owner_uid<K>(
    client: &Client,
    namespace: &str,
    name: &str,
) -> Result<Option<String>, Error>
where
    K: Clone
        + Debug
        + DeserializeOwned
        + Resource<DynamicType = (), Scope = k8s_openapi::NamespaceResourceScope>,
{
    Ok(Api::<K>::namespaced(client.clone(), namespace)
        .get_opt(name)
        .await?
        .and_then(|object| object.uid()))
}

/// # Errors
async fn fetch_rs_or_job_uid(
    client: &Client,
    kind: &str,
    namespace: &str,
    name: &str,
) -> Result<Option<String>, Error> {
    match kind {
        "Job" => fetch_owner_uid::<Job>(client, namespace, name).await,
        "CronJob" => fetch_owner_uid::<CronJob>(client, namespace, name).await,
        _ => fetch_owner_uid::<ReplicaSet>(client, namespace, name).await,
    }
}

/// # Errors
async fn fetch_apps_uid(
    client: &Client,
    kind: &str,
    namespace: &str,
    name: &str,
) -> Result<Option<String>, Error> {
    match kind {
        "Deployment" => fetch_owner_uid::<Deployment>(client, namespace, name).await,
        "DaemonSet" => fetch_owner_uid::<DaemonSet>(client, namespace, name).await,
        _ => fetch_owner_uid::<StatefulSet>(client, namespace, name).await,
    }
}

/// # Errors
async fn owner_exists(
    client: &Client,
    kind: &str,
    namespace: &str,
    name: &str,
    uid: &str,
) -> Result<bool, Error> {
    let found = if matches!(kind, "Deployment" | "DaemonSet" | "StatefulSet") {
        fetch_apps_uid(client, kind, namespace, name).await?
    } else {
        fetch_rs_or_job_uid(client, kind, namespace, name).await?
    };
    Ok(found.as_deref() == Some(uid))
}
/// # Errors
async fn delete_orphan(
    client: &Client,
    object: &Value,
    kind: &str,
    namespace: &str,
) -> Result<bool, Error> {
    match kind {
        "Deployment" => {
            delete(
                &Api::<ReplicaSet>::namespaced(client.clone(), namespace),
                object,
            )
            .await
        }
        "CronJob" => delete(&Api::<Job>::namespaced(client.clone(), namespace), object).await,
        _ => delete(&Api::<Pod>::namespaced(client.clone(), namespace), object).await,
    }
}
fn eligible_owner<'a>(object: &'a Value, kind: &str) -> Option<&'a Value> {
    // Additional owner references require a general GC graph; preserve them.
    if values(object.at("metadata").at("ownerReferences")).count() != 1 {
        return None;
    }
    let group = if matches!(kind, "Job" | "CronJob") {
        "batch/v1"
    } else {
        "apps/v1"
    };
    controller(object).filter(|owner| owner["apiVersion"] == group && owner["kind"] == kind)
}
/// # Errors
async fn owner_missing(
    client: &Client,
    kind: &str,
    namespace: &str,
    owner: &Value,
) -> Result<bool, Error> {
    let name = text(owner, "name")?;
    let uid = text(owner, "uid")?;
    Ok(!owner_exists(client, kind, namespace, name, uid).await?)
}
/// # Errors
async fn collect_orphan(client: &Client, object: &Value, kind: &str) -> Result<bool, Error> {
    let Some(owner) = eligible_owner(object, kind) else {
        return Ok(false);
    };
    let (namespace, _, _) = identity(object)?;
    if !owner_missing(client, kind, namespace, owner).await? {
        return Ok(false);
    }
    delete_orphan(client, object, kind, namespace).await
}
/// # Errors
async fn collect_orphans(
    client: &Client,
    objects: &[Value],
    kind: &str,
) -> Result<ResourceCount, Error> {
    let mut deleted = 0;
    for object in objects {
        deleted += usize::from(collect_orphan(client, object, kind).await?);
    }
    Ok(deleted)
}

/// # Errors
async fn collect_pod_orphans(client: &Client, pods: &[Value]) -> Result<ResourceCount, Error> {
    let rs = collect_orphans(client, pods, "ReplicaSet").await?;
    let dsets = collect_orphans(client, pods, "DaemonSet").await?;
    let sts = collect_orphans(client, pods, "StatefulSet").await?;
    let jobs = collect_orphans(client, pods, "Job").await?;
    Ok(rs + dsets + sts + jobs)
}
/// # Errors
async fn collect_job_orphans(client: &Client) -> Result<ResourceCount, Error> {
    let jobs = list(&Api::<Job>::all(client.clone())).await?;
    collect_orphans(client, &jobs, "CronJob").await
}
/// Only Pod -> ReplicaSet/DaemonSet/Job, Job -> CronJob, and ReplicaSet -> Deployment ownership.
/// Re-read the actual owner; errors never authorize collection.
/// # Errors
pub async fn gc_once(client: Client) -> Result<ResourceCount, Error> {
    let sets = list(&Api::<ReplicaSet>::all(client.clone())).await?;
    let pods = list(&Api::<Pod>::all(client.clone())).await?;
    let ds = collect_orphans(&client, &sets, "Deployment").await?;
    let cj = collect_job_orphans(&client).await?;
    let pod_total = collect_pod_orphans(&client, &pods).await?;
    Ok(ds + cj + pod_total)
}
/// # Errors
async fn run_gc_cycle(client: &Client) -> Result<(), Error> {
    let outcome = tokio::time::timeout(Duration::from_secs(60), gc_once(client.clone()))
        .await
        .map_err(|error| {
            let _ = error;
            Error::Invalid("workload GC cycle timed out")
        })?;
    if let Err(error) = outcome {
        eprintln!("workload GC: {}", failure(&error));
    }
    Ok(())
}

/// # Errors
pub async fn run_workload_gc(client: Client) -> Result<(), Error> {
    let cfg = watcher::Config::default;
    let mut sets =
        Box::pin(watcher(Api::<ReplicaSet>::all(client.clone()), cfg()).default_backoff());
    let mut daemonsets =
        Box::pin(watcher(Api::<DaemonSet>::all(client.clone()), cfg()).default_backoff());
    let mut statefulsets =
        Box::pin(watcher(Api::<StatefulSet>::all(client.clone()), cfg()).default_backoff());
    let mut jobs = Box::pin(watcher(Api::<Job>::all(client.clone()), cfg()).default_backoff());
    let mut cronjobs =
        Box::pin(watcher(Api::<CronJob>::all(client.clone()), cfg()).default_backoff());
    let mut pods = Box::pin(watcher(Api::<Pod>::all(client.clone()), cfg()).default_backoff());
    let mut tick = tokio::time::interval(Duration::from_secs(45));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = sets.next() => {}
            _ = daemonsets.next() => {}
            _ = statefulsets.next() => {}
            _ = jobs.next() => {}
            _ = cronjobs.next() => {}
            _ = pods.next() => {}
            _ = tick.tick() => {}
        }
        run_gc_cycle(&client).await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{list, MockApi};
    use serde_json::{json, Value};

    #[test]
    /// # Panics
    fn ownership_selection_and_status_helpers_cover_edges() {
        let parent = json!({"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web","namespace":"default","uid":"d1"}});
        let child = json!({
            "apiVersion":"apps/v1","kind":"ReplicaSet",
            "metadata":{"name":"web-1","namespace":"default","uid":"rs1","labels":{"app":"web"},"ownerReferences":[{"apiVersion":"apps/v1","kind":"Deployment","name":"web","uid":"d1","controller":true}]},
            "spec":{"replicas":3},
            "status":{"conditions":[{"type":"Ready","status":"True","lastTransitionTime":"2020-01-01T00:00:00Z"}]}
        });
        assert!(active(&child));
        assert!(ready(&child));
        assert!(available(&child, 1));
        assert!(owned(&child, &parent));
        assert_eq!(
            controller(&child)
                .unwrap()
                .get("uid")
                .unwrap_or(&Value::Null),
            "d1"
        );
        let mut multiple = child;
        multiple
            .pointer_mut("/metadata/ownerReferences")
            .unwrap()
            .as_array_mut()
            .unwrap()
            .push(json!({"controller":true}));
        assert!(controller(&multiple).is_none());
    }
    #[test]
    /// # Panics
    fn selector_and_numeric_helpers_cover_edges() {
        let selector = json!({"matchLabels":{"app":"web"},"matchExpressions":[
            {"key":"tier","operator":"In","values":["front"]},
            {"key":"missing","operator":"DoesNotExist"},
            {"key":"present","operator":"Exists"},
            {"key":"bad","operator":"In","values":[]}
        ]});
        let labels = json!({"app":"web","tier":"front","present":"yes"});
        assert!(!matches(&selector, &labels));
        let mut ok_selector = selector;
        ok_selector
            .pointer_mut("/matchExpressions")
            .unwrap()
            .as_array_mut()
            .unwrap()
            .pop();
        assert!(matches(&ok_selector, &labels));
        assert!(matches(
            &json!({"matchExpressions":[{"key":"tier","operator":"NotIn","values":["back"]}]}),
            &labels
        ));
        assert!(!matches(&json!({"operator":"Bad"}), &labels));
        assert!(!matches(&json!({}), &labels));
        let child = json!({"spec":{"replicas":3}});
        assert_eq!(replicas(&child).unwrap(), 3);
        assert!(replicas(&json!({"spec":{"replicas":-1}})).is_err());
        assert_eq!(minimum_ready(&child).unwrap(), 0);
        assert!(minimum_ready(&json!({"spec":{"minReadySeconds":-1}})).is_err());
        assert!(template_metadata(&json!({"metadata":{"ownerReferences":[]}})).is_err());
    }
    #[test]
    /// # Panics
    fn condition_and_failure_helpers_cover_edges() {
        let old = json!({"conditions":[{"type":"Available","status":"True","reason":"MinimumReplicasAvailable","lastTransitionTime":"2020-01-01T00:00:00Z"}]});
        let condition = condition(
            &old,
            ConditionSpec {
                kind: "Available",
                status: "True",
                reason: "MinimumReplicasAvailable",
                message: "ok",
                update: false,
                deployment: true,
            },
        );
        assert_eq!(
            condition.get("lastTransitionTime").unwrap_or(&Value::Null),
            "2020-01-01T00:00:00Z"
        );
        assert!(failure(&Error::Invalid("bad")).contains("bad"));
    }

    #[tokio::test]
    /// # Panics
    async fn gc_once_deletes_orphaned_sets_and_pods_and_preserves_others() {
        let api = MockApi::start().await;
        let orphan_set = json!({"apiVersion":"apps/v1","kind":"ReplicaSet","metadata":{"name":"orphan","namespace":"default","uid":"rs-orphan","resourceVersion":"1","ownerReferences":[{"apiVersion":"apps/v1","kind":"Deployment","name":"gone","uid":"d-gone","controller":true}]}});
        let kept_set = json!({"apiVersion":"apps/v1","kind":"ReplicaSet","metadata":{"name":"kept","namespace":"default","uid":"rs-kept","resourceVersion":"2","ownerReferences":[{"apiVersion":"apps/v1","kind":"Deployment","name":"alive","uid":"d-alive","controller":true}]}});
        let orphan_pod = json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"orphan-pod","namespace":"default","uid":"p-orphan","resourceVersion":"3","ownerReferences":[{"apiVersion":"apps/v1","kind":"ReplicaSet","name":"gone-set","uid":"rs-gone","controller":true}]}});
        let kept_pod = json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"kept-pod","namespace":"default","uid":"p-kept","resourceVersion":"4","ownerReferences":[{"apiVersion":"apps/v1","kind":"ReplicaSet","name":"alive-set","uid":"rs-alive","controller":true},{"apiVersion":"v1","kind":"Secret","name":"extra","uid":"s1"}]}});
        api.route(
            "GET",
            "/apis/apps/v1/replicasets",
            200,
            list(vec![orphan_set.clone(), kept_set], "5"),
        );
        api.route("GET", "/apis/batch/v1/jobs", 200, list(vec![], "5"));
        api.route(
            "GET",
            "/api/v1/pods",
            200,
            list(vec![orphan_pod.clone(), kept_pod], "5"),
        );
        api.route("GET", "/apis/apps/v1/namespaces/default/deployments/alive", 200, json!({"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"alive","uid":"d-alive"}}));
        api.route("GET", "/apis/apps/v1/namespaces/default/replicasets/alive-set", 200, json!({"apiVersion":"apps/v1","kind":"ReplicaSet","metadata":{"name":"alive-set","uid":"rs-alive"}}));
        api.route(
            "DELETE",
            "/apis/apps/v1/namespaces/default/replicasets/orphan",
            200,
            json!({"kind":"Status","status":"Success","code":200}),
        );
        api.route(
            "DELETE",
            "/api/v1/namespaces/default/pods/orphan-pod",
            200,
            json!({"kind":"Status","status":"Success","code":200}),
        );
        let removed = gc_once(api.client.clone()).await.unwrap();
        assert_eq!(removed, 2);
        let requests = api.requests();
        assert!(requests.iter().any(|(method, path, _)| method == "DELETE"
            && path == "/apis/apps/v1/namespaces/default/replicasets/orphan"));
        assert!(requests.iter().any(|(method, path, _)| method == "DELETE"
            && path == "/api/v1/namespaces/default/pods/orphan-pod"));
        assert!(!requests.iter().any(|(_, path, _)| path.contains("kept")));
    }
}

#[cfg(test)]
mod mutation_tests {
    use super::*;
    use crate::test_support::MockApi;
    use serde_json::json;

    #[test]
    /// # Panics
    fn eligible_owner_requires_both_api_version_and_kind() {
        let valid = json!({"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d","namespace":"default","uid":"d1","ownerReferences":[{"apiVersion":"apps/v1","kind":"Deployment","name":"top","uid":"u","controller":true}]}});
        assert!(eligible_owner(&valid, "Deployment").is_some());
        let wrong_api = json!({"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d","namespace":"default","uid":"d1","ownerReferences":[{"apiVersion":"v1","kind":"Deployment","name":"top","uid":"u","controller":true}]}});
        assert!(eligible_owner(&wrong_api, "Deployment").is_none());
        let wrong_kind = json!({"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d","namespace":"default","uid":"d1","ownerReferences":[{"apiVersion":"apps/v1","kind":"ReplicaSet","name":"top","uid":"u","controller":true}]}});
        assert!(eligible_owner(&wrong_kind, "Deployment").is_none());
    }

    /// # Panics
    /// Panics if DaemonSet orphan ownership verification fails.
    #[tokio::test]
    async fn owner_exists_checks_daemonset_uid() {
        let api = MockApi::start().await;
        api.route(
            "GET",
            "/apis/apps/v1/namespaces/default/daemonsets/agent",
            200,
            json!({"apiVersion":"apps/v1","kind":"DaemonSet","metadata":{"name":"agent","namespace":"default","uid":"ds-1"}}),
        );
        assert!(
            owner_exists(&api.client, "DaemonSet", "default", "agent", "ds-1")
                .await
                .unwrap()
        );
        assert!(
            !owner_exists(&api.client, "DaemonSet", "default", "agent", "ds-2")
                .await
                .unwrap()
        );
    }

    /// # Panics
    /// Panics if `gc_once` fails to sum Deployment, ReplicaSet, and DaemonSet orphan counts.
    #[tokio::test]
    async fn gc_once_sums_all_orphan_kinds() {
        let api = MockApi::start().await;
        let orphan_rs = json!({"apiVersion":"apps/v1","kind":"ReplicaSet","metadata":{"name":"ors","namespace":"default","uid":"u-ors","resourceVersion":"1","ownerReferences":[{"apiVersion":"apps/v1","kind":"Deployment","name":"gone-d","uid":"u-gd","controller":true}]}});
        let orphan_rs_pod = json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"op-rs","namespace":"default","uid":"u-oprs","resourceVersion":"1","ownerReferences":[{"apiVersion":"apps/v1","kind":"ReplicaSet","name":"gone-rs","uid":"u-grs","controller":true}]}});
        let orphan_ds_pod = json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"op-ds","namespace":"default","uid":"u-opds","resourceVersion":"1","ownerReferences":[{"apiVersion":"apps/v1","kind":"DaemonSet","name":"gone-ds","uid":"u-gds","controller":true}]}});
        api.route("GET", "/apis/apps/v1/replicasets", 200, json!({"apiVersion":"apps/v1","kind":"ReplicaSetList","metadata":{"resourceVersion":"1"},"items":[orphan_rs]}));
        api.route("GET", "/api/v1/pods", 200, json!({"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"1"},"items":[orphan_rs_pod, orphan_ds_pod]}));
        api.route(
            "DELETE",
            "/apis/apps/v1/namespaces/default/replicasets/ors",
            200,
            json!({"kind":"Status","status":"Success","code":200}),
        );
        api.route(
            "DELETE",
            "/api/v1/namespaces/default/pods/op-rs",
            200,
            json!({"kind":"Status","status":"Success","code":200}),
        );
        api.route(
            "DELETE",
            "/api/v1/namespaces/default/pods/op-ds",
            200,
            json!({"kind":"Status","status":"Success","code":200}),
        );
        let orphan_job = json!({"apiVersion":"batch/v1","kind":"Job","metadata":{"name":"ojob","namespace":"default","uid":"u-oj","resourceVersion":"1","ownerReferences":[{"apiVersion":"batch/v1","kind":"CronJob","name":"gone-cj","uid":"u-gcj","controller":true}]}});
        api.route("GET", "/apis/batch/v1/jobs", 200, json!({"apiVersion":"batch/v1","kind":"JobList","metadata":{"resourceVersion":"1"},"items":[orphan_job]}));
        api.route(
            "DELETE",
            "/apis/batch/v1/namespaces/default/jobs/ojob",
            200,
            json!({"kind":"Status","status":"Success","code":200}),
        );
        let removed = gc_once(api.client.clone()).await.unwrap();
        assert_eq!(
            removed, 4,
            "expected 1 RS + 1 CJ job + 1 RS pod + 1 DS pod deleted, got {removed}"
        );
    }

    /// # Panics
    /// Panics if `fetch_rs_or_job_uid` resolves wrong kind UIDs.
    #[tokio::test]
    async fn fetch_rs_or_job_uid_resolves_job_and_rs() {
        let api = MockApi::start().await;
        api.route("GET", "/apis/batch/v1/namespaces/default/jobs/j1", 200, json!({"apiVersion":"batch/v1","kind":"Job","metadata":{"name":"j1","namespace":"default","uid":"j-uid"}}));
        api.route("GET", "/apis/batch/v1/namespaces/default/cronjobs/c1", 200, json!({"apiVersion":"batch/v1","kind":"CronJob","metadata":{"name":"c1","namespace":"default","uid":"c-uid"}}));
        api.route("GET", "/apis/apps/v1/namespaces/default/replicasets/r1", 200, json!({"apiVersion":"apps/v1","kind":"ReplicaSet","metadata":{"name":"r1","namespace":"default","uid":"r-uid"}}));
        assert_eq!(
            fetch_rs_or_job_uid(&api.client, "Job", "default", "j1")
                .await
                .unwrap()
                .as_deref(),
            Some("j-uid")
        );
        assert_eq!(
            fetch_rs_or_job_uid(&api.client, "ReplicaSet", "default", "r1")
                .await
                .unwrap()
                .as_deref(),
            Some("r-uid")
        );
        assert_eq!(
            fetch_rs_or_job_uid(&api.client, "CronJob", "default", "c1")
                .await
                .unwrap()
                .as_deref(),
            Some("c-uid")
        );
        assert_eq!(
            fetch_rs_or_job_uid(&api.client, "Job", "default", "missing")
                .await
                .unwrap(),
            None
        );
    }

    /// # Panics
    /// Panics if `collect_pod_orphans` or `run_gc_cycle` drops Job orphans.
    #[tokio::test]
    async fn collect_pod_orphans_and_run_gc_cycle_cover_job_orphans() {
        let op_rs = json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"op-rs","namespace":"default","uid":"u-1","resourceVersion":"1","ownerReferences":[{"apiVersion":"apps/v1","kind":"ReplicaSet","name":"gone-rs","uid":"u-grs","controller":true}]}});
        let op_ds = json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"op-ds","namespace":"default","uid":"u-2","resourceVersion":"1","ownerReferences":[{"apiVersion":"apps/v1","kind":"DaemonSet","name":"gone-ds","uid":"u-gds","controller":true}]}});
        let op_sts = json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"op-sts","namespace":"default","uid":"u-4","resourceVersion":"1","ownerReferences":[{"apiVersion":"apps/v1","kind":"StatefulSet","name":"gone-sts","uid":"u-gsts","controller":true}]}});
        let op_jb = json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"op-jb","namespace":"default","uid":"u-3","resourceVersion":"1","ownerReferences":[{"apiVersion":"batch/v1","kind":"Job","name":"gone-jb","uid":"u-gjb","controller":true}]}});
        let ok = json!({"kind":"Status","status":"Success","code":200});
        let gc = MockApi::start().await;
        for path in [
            "/api/v1/namespaces/default/pods/op-rs",
            "/api/v1/namespaces/default/pods/op-ds",
            "/api/v1/namespaces/default/pods/op-sts",
            "/api/v1/namespaces/default/pods/op-jb",
        ] {
            gc.route("DELETE", path, 200, ok.clone());
        }
        assert_eq!(
            collect_pod_orphans(&gc.client, &[op_rs, op_ds, op_sts, op_jb.clone()])
                .await
                .unwrap(),
            4
        );
        let cycle = MockApi::start().await;
        cycle.route("GET", "/apis/apps/v1/replicasets", 200, json!({"apiVersion":"apps/v1","kind":"ReplicaSetList","metadata":{"resourceVersion":"1"},"items":[]}));
        cycle.route("GET", "/apis/batch/v1/jobs", 200, json!({"apiVersion":"batch/v1","kind":"JobList","metadata":{"resourceVersion":"1"},"items":[]}));
        cycle.route("GET", "/api/v1/pods", 200, json!({"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"1"},"items":[op_jb]}));
        cycle.route("DELETE", "/api/v1/namespaces/default/pods/op-jb", 200, ok);
        assert!(run_gc_cycle(&cycle.client).await.is_ok());
        assert!(cycle
            .requests()
            .iter()
            .any(|(m, path, _)| m == "DELETE" && path.ends_with("/pods/op-jb")));
    }

    #[tokio::test]
    /// # Panics
    async fn workload_gc_controller_stays_pending_until_cancelled() {
        let api = MockApi::start().await;
        let mut task = tokio::spawn(run_workload_gc(api.client.clone()));
        let outcome = tokio::time::timeout(Duration::from_millis(80), &mut task).await;
        assert!(outcome.is_err(), "workload GC loop returned early");
        task.abort();
        drop(task.await);
    }
}
