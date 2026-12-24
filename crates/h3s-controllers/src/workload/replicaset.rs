use super::*;
use futures_util::StreamExt;
use kube::runtime::{controller::Action, watcher, Controller};
use std::sync::Arc;
type DeletionKey = (bool, bool, std::cmp::Reverse<String>, String);
type ReplicaSetSpec = (usize, Value);

/// # Errors
pub async fn run_replicaset_controller(client: Client) -> Result<(), Error> {
    Controller::new(
        Api::<ReplicaSet>::all(client.clone()),
        watcher::Config::default(),
    )
    .owns(Api::<Pod>::all(client.clone()), watcher::Config::default())
    .run(
        |rs, client: Arc<Client>| async move {
            replicaset_once(
                (*client).clone(),
                &rs.namespace()
                    .ok_or(Error::Invalid("ReplicaSet namespace missing"))?,
                &rs.name_any(),
            )
            .await?;
            Ok(Action::requeue(Duration::from_secs(300)))
        },
        |_, _: &Error, _| Action::requeue(Duration::from_secs(5)),
        Arc::new(client),
    )
    .for_each(|r| async move {
        if let Err(e) = r {
            eprintln!("ReplicaSet controller: {e}");
        }
    })
    .await;
    Err(Error::Stopped)
}
fn fully_labeled(rs: &Value, p: &Value) -> bool {
    rs.at("spec")
        .at("template")
        .at("metadata")
        .at("labels")
        .as_object()
        .is_none_or(|labels| {
            labels
                .iter()
                .all(|(k, v)| p.at("metadata").at("labels").at(k) == v)
        })
}
fn replicaset_status(rs: &Value, selected: &[&Value], minimum: i64) -> Value {
    json!({
        "observedGeneration": rs.at("metadata").at("generation"),
        "replicas": selected.len(),
        "fullyLabeledReplicas": selected.iter().filter(|p| fully_labeled(rs, p)).count(),
        "readyReplicas": selected.iter().filter(|p| ready(p)).count(),
        "availableReplicas": selected.iter().filter(|p| available(p, minimum)).count()
    })
}
fn failure_status(rs: &Value, error: &Error) -> Value {
    json!([condition(
        &rs["status"],
        ConditionSpec {
            kind: "ReplicaFailure",
            status: "True",
            reason: "FailedManageReplicas",
            message: &failure(error),
            update: false,
            deployment: false,
        }
    )])
}
/// # Errors
async fn live_set(api: &Api<ReplicaSet>, name: &str) -> Result<Option<Value>, Error> {
    let Some(rs) = api.get_opt(name).await? else {
        return Ok(None);
    };
    let rs = serde_json::to_value(rs)?;
    Ok(if active(&rs) { Some(rs) } else { None })
}
/// # Errors
pub async fn replicaset_once(client: Client, namespace: &str, name: &str) -> Result<(), Error> {
    let api = Api::<ReplicaSet>::namespaced(client.clone(), namespace);
    let Some(rs) = live_set(&api, name).await? else {
        return Ok(());
    };
    let pods_api = Api::<Pod>::namespaced(client, namespace);
    let mut pods = list(&pods_api).await?;
    let result = sync(&api, &pods_api, &rs, &mut pods).await;
    let selected: Vec<_> = pods.iter().filter(|p| owned(p, &rs) && active(p)).collect();
    let minimum = minimum_ready(&rs).unwrap_or(0);
    let mut desired = replicaset_status(&rs, &selected, minimum);
    if let Err(error) = &result {
        if let Value::Object(map) = &mut desired {
            map.insert("conditions".into(), failure_status(&rs, error));
        }
    }
    status(&api, &rs, desired).await?;
    result
}
fn orphan_pod(p: &Value) -> bool {
    !values(&p.at("metadata").at("ownerReferences")).any(|o| o.at("controller") == true)
}
fn ownership_needed(ours: bool, matching: bool, orphan: bool) -> bool {
    (ours && !matching) || (orphan && matching)
}
fn updated_pod_owners(rs: &Value, p: &Value, orphan: bool, matching: bool) -> Value {
    let mut refs = p
        .at("metadata")
        .at("ownerReferences")
        .as_array()
        .cloned()
        .unwrap_or_default();
    refs.retain(|o| o.at("uid") != rs.at("metadata").at("uid"));
    if orphan && matching {
        refs.push(owner(rs));
    }
    let mut updated = p.clone();
    if let Some(metadata) = updated.get_mut("metadata").and_then(Value::as_object_mut) {
        metadata.insert("ownerReferences".into(), refs.into());
    }
    updated
}
fn ownership_change(rs: &Value, p: &Value) -> Option<Value> {
    let matching = matches(
        &rs.at("spec").at("selector"),
        &p.at("metadata").at("labels"),
    );
    let ours = owned(p, rs);
    let orphan = orphan_pod(p);
    if !ownership_needed(ours, matching, orphan) {
        return None;
    }
    Some(updated_pod_owners(rs, p, orphan, matching))
}
/// # Errors
async fn reconcile_pod_ownership(
    api: &Api<ReplicaSet>,
    pods_api: &Api<Pod>,
    rs: &Value,
    pods: &mut [Value],
) -> Result<bool, Error> {
    // Claim matching orphans and release our mismatches with CAS; never steal another controller's Pod.
    for p in pods.iter_mut().filter(|p| active(p)) {
        let Some(updated) = ownership_change(rs, p) else {
            continue;
        };
        if !live(api, rs).await? {
            return Ok(true);
        }
        replace(pods_api, &updated).await?;
        // Re-list next cycle before acting on adoption/release results.
        return Ok(true);
    }
    Ok(false)
}
/// # Errors
fn new_pod(rs: &Value, meta: &Value, template: &Value) -> Result<Pod, Error> {
    let name = text(&rs["metadata"], "name")?;
    let mut metadata = meta.clone();
    if let Value::Object(map) = &mut metadata {
        map.insert(
            "generateName".into(),
            format!("{}-", name.get(..name.len().min(54)).unwrap_or(name)).into(),
        );
        map.insert(
            "namespace".into(),
            rs.at("metadata").at("namespace").clone(),
        );
        map.insert("ownerReferences".into(), json!([owner(rs)]));
    }
    Ok(serde_json::from_value(
        json!({"metadata":metadata,"spec":template["spec"]}),
    )?)
}
/// # Errors
async fn create_one_pod(
    api: &Api<ReplicaSet>,
    pods_api: &Api<Pod>,
    rs: &Value,
    pods: &mut Vec<Value>,
    meta: &Value,
) -> Result<bool, Error> {
    if !live(api, rs).await? {
        return Ok(false);
    }
    create_pod_now(pods_api, rs, pods, meta).await?;
    Ok(true)
}
/// # Errors
async fn create_pod_now(
    pods_api: &Api<Pod>,
    rs: &Value,
    pods: &mut Vec<Value>,
    meta: &Value,
) -> Result<(), Error> {
    let pod = new_pod(rs, meta, &rs.at("spec").at("template"))?;
    let created = pods_api.create(&PostParams::default(), &pod).await?;
    pods.push(serde_json::to_value(created)?);
    Ok(())
}
/// # Errors
async fn create_missing_pods(
    api: &Api<ReplicaSet>,
    pods_api: &Api<Pod>,
    rs: &Value,
    pods: &mut Vec<Value>,
    desired: usize,
    meta: &Value,
) -> Result<(), Error> {
    let selected = pods.iter().filter(|p| owned(p, rs) && active(p)).count();
    let count = desired.saturating_sub(selected).min(BURST);
    for _ in 0..count {
        if !create_one_pod(api, pods_api, rs, pods, meta).await? {
            break;
        }
    }
    Ok(())
}
fn deletion_key(p: &Value) -> DeletionKey {
    (
        ready(p),
        p.at("spec")
            .at("nodeName")
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        std::cmp::Reverse(
            p.at("metadata")
                .at("creationTimestamp")
                .as_str()
                .unwrap_or("")
                .to_owned(),
        ),
        p.at("metadata").at("uid").as_str().unwrap_or("").to_owned(),
    )
}
fn excess_pods(rs: &Value, pods: &[Value], desired: usize) -> Vec<Value> {
    let mut selected: Vec<_> = pods
        .iter()
        .filter(|p| owned(p, rs) && active(p))
        .cloned()
        .collect();
    selected.sort_by_key(deletion_key);
    let count = selected.len().saturating_sub(desired).min(BURST);
    selected.into_iter().take(count).collect()
}
/// # Errors
async fn delete_excess_one(
    api: &Api<ReplicaSet>,
    pods_api: &Api<Pod>,
    rs: &Value,
    pod: &Value,
) -> Result<bool, Error> {
    if !live(api, rs).await? {
        return Ok(false);
    }
    delete(pods_api, pod).await?;
    Ok(true)
}
/// # Errors
async fn delete_excess_pods(
    api: &Api<ReplicaSet>,
    pods_api: &Api<Pod>,
    rs: &Value,
    pods: &mut Vec<Value>,
    desired: usize,
) -> Result<(), Error> {
    for pod in excess_pods(rs, pods, desired) {
        if !delete_excess_one(api, pods_api, rs, &pod).await? {
            break;
        }
    }
    *pods = list(pods_api).await?;
    Ok(())
}
/// # Errors
/// # Errors
fn prepare_sync(rs: &Value) -> Result<ReplicaSetSpec, Error> {
    let desired = usize::try_from(replicas(rs)?).map_err(|error| {
        drop(error);
        Error::Invalid("replica count exceeds the current bounded controller range")
    })?;
    minimum_ready(rs)?;
    let meta = template_metadata(&rs.at("spec").at("template"))?;
    Ok((desired, meta))
}
/// # Errors
async fn adjust_replicas(
    api: &Api<ReplicaSet>,
    pods_api: &Api<Pod>,
    rs: &Value,
    pods: &mut Vec<Value>,
    desired: usize,
    meta: &Value,
) -> Result<(), Error> {
    let selected = pods.iter().filter(|p| owned(p, rs) && active(p)).count();
    match selected.cmp(&desired) {
        std::cmp::Ordering::Less => {
            create_missing_pods(api, pods_api, rs, pods, desired, meta).await?;
        }
        std::cmp::Ordering::Greater => {
            delete_excess_pods(api, pods_api, rs, pods, desired).await?;
        }
        std::cmp::Ordering::Equal => {}
    }
    Ok(())
}
/// # Errors
async fn sync(
    api: &Api<ReplicaSet>,
    pods_api: &Api<Pod>,
    rs: &Value,
    pods: &mut Vec<Value>,
) -> Result<(), Error> {
    let (desired, meta) = prepare_sync(rs)?;
    if reconcile_pod_ownership(api, pods_api, rs, pods).await? {
        return Ok(());
    }
    adjust_replicas(api, pods_api, rs, pods, desired, &meta).await
}

#[cfg(test)]
mod api_tests {
    use super::*;
    use crate::test_support::{list, set_path, MockApi};
    use serde_json::{json, Value};

    fn replicaset(replicas: i64) -> Value {
        json!({
            "apiVersion":"apps/v1","kind":"ReplicaSet",
            "metadata":{"name":"web","namespace":"default","uid":"rs-uid","resourceVersion":"1","generation":1,"labels":{"app":"web"}},
            "spec":{"replicas":replicas,"selector":{"matchLabels":{"app":"web"}},"template":{"metadata":{"labels":{"app":"web"}},"spec":{"containers":[]}}}
        })
    }
    fn pod(name: &str, owner: bool) -> Value {
        let owners = if owner {
            json!([{"apiVersion":"apps/v1","kind":"ReplicaSet","name":"web","uid":"rs-uid","controller":true}])
        } else {
            json!([])
        };
        json!({
            "apiVersion":"v1","kind":"Pod",
            "metadata":{"name":name,"namespace":"default","uid":format!("{name}-uid"),"resourceVersion":"1","labels":{"app":"web"},"ownerReferences":owners,"creationTimestamp":"2026-01-01T00:00:00Z"},
            "spec":{"nodeName":"worker"},
            "status":{"phase":"Running","conditions":[{"type":"Ready","status":"True","lastTransitionTime":"2020-01-01T00:00:00Z"}]}
        })
    }
    #[test]
    /// # Panics
    fn ownership_status_and_new_pod_helpers_cover_branches() {
        let rs = replicaset(1);
        let orphan = pod("orphan", false);
        assert!(orphan_pod(&orphan));
        let changed = ownership_change(&rs, &orphan).unwrap();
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
            "rs-uid"
        );
        let mut mismatch = pod("mismatch", true);
        set_path(&mut mismatch, "/metadata/labels", json!({"app":"other"}));
        let changed = ownership_change(&rs, &mismatch).unwrap();
        assert!(changed
            .get("metadata")
            .unwrap_or(&Value::Null)
            .get("ownerReferences")
            .unwrap_or(&Value::Null)
            .as_array()
            .unwrap()
            .is_empty());
        let mut foreign = pod("other", true);
        set_path(&mut foreign, "/metadata/labels", json!({"app":"other"}));
        set_path(
            &mut foreign,
            "/metadata/ownerReferences/0/uid",
            json!("other-uid"),
        );
        assert!(ownership_change(&rs, &foreign).is_none());
        let mut selected = vec![&orphan];
        let status = replicaset_status(&rs, &selected, 0);
        assert_eq!(status.get("replicas").unwrap_or(&Value::Null), 1);
        assert_eq!(status.get("readyReplicas").unwrap_or(&Value::Null), 1);
        assert_eq!(status.get("availableReplicas").unwrap_or(&Value::Null), 1);
        selected.clear();
        let status = replicaset_status(&rs, &selected, 0);
        assert_eq!(status.get("replicas").unwrap_or(&Value::Null), 0);
        assert!(deletion_key(&orphan).0);
        assert!(deletion_key(&orphan).1);
        let meta = json!({});
        let created = new_pod(
            &rs,
            &meta,
            rs.get("spec")
                .unwrap_or(&Value::Null)
                .get("template")
                .unwrap_or(&Value::Null),
        )
        .unwrap();
        assert_eq!(created.metadata.generate_name.as_deref(), Some("web-"));
        assert!(
            failure_status(&rs, &Error::Invalid("boom"))
                .get(0)
                .unwrap_or(&Value::Null)
                .get("message")
                .unwrap_or(&Value::Null)
                == "boom"
        );
    }
    #[tokio::test]
    /// # Panics
    async fn replicaset_once_creates_missing_pods_and_rejects_missing_set() {
        let api = MockApi::start().await;
        let rs = replicaset(1);
        api.route(
            "GET",
            "/apis/apps/v1/namespaces/default/replicasets/web",
            200,
            rs.clone(),
        );
        api.route(
            "GET",
            "/api/v1/namespaces/default/pods",
            200,
            list(vec![], "1"),
        );
        api.route(
            "POST",
            "/api/v1/namespaces/default/pods",
            201,
            pod("created", true),
        );
        api.route(
            "PUT",
            "/apis/apps/v1/namespaces/default/replicasets/web/status",
            200,
            rs.clone(),
        );
        replicaset_once(api.client.clone(), "default", "web")
            .await
            .unwrap();
        let requests = api.requests();
        assert!(requests
            .iter()
            .any(|(method, path, _)| method == "POST" && path.ends_with("/pods")));
        assert!(requests
            .iter()
            .any(|(method, path, _)| method == "PUT" && path.ends_with("/replicasets/web/status")));
        let missing = MockApi::start().await;
        replicaset_once(missing.client, "default", "web")
            .await
            .unwrap();
    }
    #[tokio::test]
    /// # Panics
    async fn replicaset_once_claims_orphans_and_deletes_excess_pods() {
        let api = MockApi::start().await;
        let rs = replicaset(0);
        let orphan = pod("orphan", false);
        api.route(
            "GET",
            "/apis/apps/v1/namespaces/default/replicasets/web",
            200,
            rs.clone(),
        );
        api.route(
            "GET",
            "/api/v1/namespaces/default/pods",
            200,
            list(vec![orphan.clone()], "1"),
        );
        api.route(
            "PUT",
            "/api/v1/namespaces/default/pods/orphan",
            200,
            orphan.clone(),
        );
        api.route(
            "PUT",
            "/apis/apps/v1/namespaces/default/replicasets/web/status",
            200,
            rs.clone(),
        );
        replicaset_once(api.client.clone(), "default", "web")
            .await
            .unwrap();
        assert!(api
            .requests()
            .iter()
            .any(|(method, path, _)| method == "PUT" && path.ends_with("/pods/orphan")));

        let api = MockApi::start().await;
        let excess = pod("excess", true);
        api.route(
            "GET",
            "/apis/apps/v1/namespaces/default/replicasets/web",
            200,
            rs.clone(),
        );
        api.route(
            "GET",
            "/api/v1/namespaces/default/pods",
            200,
            list(vec![excess.clone()], "1"),
        );
        api.route(
            "DELETE",
            "/api/v1/namespaces/default/pods/excess",
            200,
            json!({"kind":"Status","status":"Success","code":200}),
        );
        api.route(
            "PUT",
            "/apis/apps/v1/namespaces/default/replicasets/web/status",
            200,
            rs.clone(),
        );
        replicaset_once(api.client, "default", "web").await.unwrap();
    }
    #[tokio::test]
    /// # Panics
    async fn replicaset_once_reports_failure_status_when_pod_create_fails() {
        let api = MockApi::start().await;
        let rs = replicaset(1);
        api.route(
            "GET",
            "/apis/apps/v1/namespaces/default/replicasets/web",
            200,
            rs.clone(),
        );
        api.route(
            "GET",
            "/api/v1/namespaces/default/pods",
            200,
            list(vec![], "1"),
        );
        api.route(
            "PUT",
            "/apis/apps/v1/namespaces/default/replicasets/web/status",
            200,
            rs,
        );
        assert!(replicaset_once(api.client.clone(), "default", "web")
            .await
            .is_err());
        assert!(api
            .requests()
            .iter()
            .any(|(method, path, _)| method == "PUT" && path.ends_with("/replicasets/web/status")));
    }
}

#[cfg(test)]
mod mutation_tests {
    use super::*;
    use crate::test_support::{list, set_path, MockApi};
    use serde_json::{json, Value};

    fn rs() -> Value {
        json!({
            "apiVersion":"apps/v1","kind":"ReplicaSet",
            "metadata":{"name":"rs","namespace":"default","uid":"rs-uid","resourceVersion":"1","generation":1,"labels":{"app":"web"}},
            "spec":{"replicas":1,"selector":{"matchLabels":{"app":"web"}},"template":{"metadata":{"labels":{"app":"web"}},"spec":{"containers":[]}}},
            "status":{"observedGeneration":1,"replicas":1,"availableReplicas":1}
        })
    }
    fn pod(name: &str, rs: &Value) -> Value {
        json!({
            "apiVersion":"v1","kind":"Pod",
            "metadata":{"name":name,"namespace":"default","uid":format!("{name}-uid"),"resourceVersion":"1","labels":{"app":"web"},"ownerReferences":[owner(rs)]},
            "spec":{"containers":[]}
        })
    }
    fn unowned_pod(name: &str) -> Value {
        json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":name,"namespace":"default","uid":format!("{name}-uid"),"resourceVersion":"1","labels":{"app":"web"}},"spec":{"containers":[]}})
    }
    fn created_pod() -> Value {
        json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"created","namespace":"default","uid":"created-uid","resourceVersion":"1"},"spec":{"containers":[]}})
    }
    fn live_routes(api: &MockApi, rs: &Value) {
        api.route(
            "GET",
            "/apis/apps/v1/namespaces/default/replicasets/rs",
            200,
            rs.clone(),
        );
    }
    /// # Panics
    fn template_meta(rs: &Value) -> Value {
        template_metadata(rs.pointer("/spec/template").unwrap_or(&Value::Null)).unwrap()
    }
    fn pod_delete_route(api: &MockApi, name: &str) {
        api.route(
            "DELETE",
            &format!("/api/v1/namespaces/default/pods/{name}"),
            200,
            json!({"kind":"Status","status":"Success","code":200}),
        );
    }

    #[test]
    /// # Panics
    fn labeling_and_owner_update_matrices_cover_conditions() {
        let rs = rs();
        let matching = json!({"metadata":{"labels":{"app":"web"}}});
        assert!(fully_labeled(&rs, &matching));
        let mismatch = json!({"metadata":{"labels":{"app":"other"}}});
        assert!(!fully_labeled(&rs, &mismatch));
        let mut no_labels = rs.clone();
        set_path(
            &mut no_labels,
            "/spec/template/metadata/labels",
            Value::Null,
        );
        assert!(fully_labeled(&no_labels, &mismatch));
        let pod =
            json!({"metadata":{"name":"p","ownerReferences":[{"uid":"other","controller":true}]}});
        let orphan_only = updated_pod_owners(&rs, &pod, true, false);
        assert_eq!(
            orphan_only.pointer("/metadata/ownerReferences/0/uid"),
            Some(&json!("other"))
        );
        assert!(orphan_only.pointer("/metadata/ownerReferences/1").is_none());
        assert!(updated_pod_owners(&rs, &pod, false, true)
            .pointer("/metadata/ownerReferences/1")
            .is_none());
        assert_eq!(
            updated_pod_owners(&rs, &pod, true, true).pointer("/metadata/ownerReferences/1/uid"),
            Some(&json!("rs-uid"))
        );
    }

    #[tokio::test]
    /// # Panics
    async fn missing_pod_creation_counts_only_owned_active_pods() {
        let api = MockApi::start().await;
        let rs = rs();
        live_routes(&api, &rs);
        api.route(
            "POST",
            "/api/v1/namespaces/default/pods",
            201,
            created_pod(),
        );
        let rs_api = Api::<ReplicaSet>::namespaced(api.client.clone(), "default");
        let pods_api = Api::<Pod>::namespaced(api.client.clone(), "default");
        let meta = template_meta(&rs);
        let mut inactive = pod("inactive", &rs);
        set_path(
            &mut inactive,
            "/metadata/deletionTimestamp",
            json!("2026-01-01T00:00:00Z"),
        );
        let mut pods = vec![pod("owned", &rs), unowned_pod("unowned"), inactive];
        create_missing_pods(&rs_api, &pods_api, &rs, &mut pods, 2, &meta)
            .await
            .unwrap();
        let posts = api
            .requests()
            .iter()
            .filter(|(method, _, _)| method == "POST")
            .count();
        assert_eq!(posts, 1);
        assert_eq!(pods.len(), 4);
    }

    #[tokio::test]
    /// # Panics
    async fn missing_pod_creation_completes_multiple_creates() {
        let api = MockApi::start().await;
        let rs = rs();
        live_routes(&api, &rs);
        api.route(
            "POST",
            "/api/v1/namespaces/default/pods",
            201,
            created_pod(),
        );
        let rs_api = Api::<ReplicaSet>::namespaced(api.client.clone(), "default");
        let pods_api = Api::<Pod>::namespaced(api.client.clone(), "default");
        let meta = template_meta(&rs);
        let mut pods = Vec::new();
        create_missing_pods(&rs_api, &pods_api, &rs, &mut pods, 2, &meta)
            .await
            .unwrap();
        let posts = api
            .requests()
            .iter()
            .filter(|(method, _, _)| method == "POST")
            .count();
        assert_eq!(posts, 2);
    }

    #[tokio::test]
    /// # Panics
    async fn delete_excess_one_requires_live_owner_and_preconditions() {
        let api = MockApi::start().await;
        let rs = rs();
        live_routes(&api, &rs);
        let p1 = pod("p1", &rs);
        pod_delete_route(&api, "p1");
        let rs_api = Api::<ReplicaSet>::namespaced(api.client.clone(), "default");
        let pods_api = Api::<Pod>::namespaced(api.client.clone(), "default");
        assert!(delete_excess_one(&rs_api, &pods_api, &rs, &p1)
            .await
            .unwrap());
        assert!(api
            .requests()
            .iter()
            .any(|(method, path, _)| { method == "DELETE" && path.ends_with("/pods/p1") }));

        let api = MockApi::start().await;
        let mut stale = rs.clone();
        set_path(&mut stale, "/metadata/uid", json!("other-uid"));
        api.route(
            "GET",
            "/apis/apps/v1/namespaces/default/replicasets/rs",
            200,
            stale,
        );
        let rs_api = Api::<ReplicaSet>::namespaced(api.client.clone(), "default");
        let pods_api = Api::<Pod>::namespaced(api.client.clone(), "default");
        assert!(!delete_excess_one(&rs_api, &pods_api, &rs, &p1)
            .await
            .unwrap());
        assert!(!api
            .requests()
            .iter()
            .any(|(method, _, _)| method == "DELETE"));
    }

    #[tokio::test]
    /// # Panics
    async fn delete_excess_pods_removes_burst_and_refreshes_list() {
        let api = MockApi::start().await;
        let rs = rs();
        live_routes(&api, &rs);
        let p1 = pod("p1", &rs);
        let p2 = pod("p2", &rs);
        let p3 = pod("p3", &rs);
        pod_delete_route(&api, "p1");
        pod_delete_route(&api, "p2");
        api.route(
            "GET",
            "/api/v1/namespaces/default/pods",
            200,
            list(vec![p3.clone()], "2"),
        );
        let rs_api = Api::<ReplicaSet>::namespaced(api.client.clone(), "default");
        let pods_api = Api::<Pod>::namespaced(api.client.clone(), "default");
        let mut pods = vec![p1, p2, p3];
        delete_excess_pods(&rs_api, &pods_api, &rs, &mut pods, 1)
            .await
            .unwrap();
        let deletions = api
            .requests()
            .iter()
            .filter(|(method, _, _)| method == "DELETE")
            .count();
        assert_eq!(deletions, 2);
        assert_eq!(pods.len(), 1);
    }

    #[tokio::test]
    /// # Panics
    async fn adjust_replicas_converged_makes_no_requests() {
        let api = MockApi::start().await;
        let rs = rs();
        let rs_api = Api::<ReplicaSet>::namespaced(api.client.clone(), "default");
        let pods_api = Api::<Pod>::namespaced(api.client.clone(), "default");
        let mut inactive = pod("inactive", &rs);
        set_path(
            &mut inactive,
            "/metadata/deletionTimestamp",
            json!("2026-01-01T00:00:00Z"),
        );
        let mut converged = vec![pod("owned", &rs), unowned_pod("unowned"), inactive];
        let meta = template_meta(&rs);
        adjust_replicas(&rs_api, &pods_api, &rs, &mut converged, 1, &meta)
            .await
            .unwrap();
        assert!(api.requests().is_empty());
    }

    #[tokio::test]
    /// # Panics
    async fn adjust_replicas_deletes_excess_pods() {
        let api = MockApi::start().await;
        let rs = rs();
        live_routes(&api, &rs);
        let p1 = pod("p1", &rs);
        let p2 = pod("p2", &rs);
        pod_delete_route(&api, "p1");
        api.route(
            "GET",
            "/api/v1/namespaces/default/pods",
            200,
            list(vec![p2.clone()], "2"),
        );
        let rs_api = Api::<ReplicaSet>::namespaced(api.client.clone(), "default");
        let pods_api = Api::<Pod>::namespaced(api.client.clone(), "default");
        let mut excess = vec![p1, p2];
        let meta = template_meta(&rs);
        adjust_replicas(&rs_api, &pods_api, &rs, &mut excess, 1, &meta)
            .await
            .unwrap();
        assert!(api
            .requests()
            .iter()
            .any(|(method, path, _)| { method == "DELETE" && path.ends_with("/pods/p1") }));
    }

    #[tokio::test]
    /// # Panics
    async fn replicaset_controller_stays_pending_until_cancelled() {
        let api = MockApi::start().await;
        let mut task = tokio::spawn(run_replicaset_controller(api.client.clone()));
        let outcome = tokio::time::timeout(Duration::from_millis(80), &mut task).await;
        assert!(outcome.is_err(), "replicaset controller returned early");
        task.abort();
        drop(task.await);
    }
}
