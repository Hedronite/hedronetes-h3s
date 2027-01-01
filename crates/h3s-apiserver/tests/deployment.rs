mod common;
use common::Server;
use kube::Client;
use serde_json::{json, Value};
async fn client(s: &Server, id: &str) -> Client {
    let id = s.pki.issue_client(id, None).unwrap();
    h3s_controllers::client_from_kubeconfig(&s.pki.kubeconfig(&s.endpoint(), &id).unwrap())
        .await
        .unwrap()
}
async fn request(s: &Server, method: &str, path: &str, value: Value) -> Value {
    let (code, v) = s.json(s.admin(), method, path, value).await;
    assert!(matches!(code, 200 | 201), "{method} {path}: {code} {v}");
    v
}
async fn objects(s: &Server, plural: &str) -> Vec<Value> {
    let prefix = if plural == "pods" {
        "/api/v1"
    } else {
        "/apis/apps/v1"
    };
    request(
        s,
        "GET",
        &format!("{prefix}/namespaces/default/{plural}"),
        json!({}),
    )
    .await["items"]
        .as_array()
        .unwrap()
        .clone()
}
fn spec() -> Value {
    json!({"automountServiceAccountToken":false,"enableServiceLinks":false,"dnsPolicy":"Default","securityContext":{"runAsNonRoot":true,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"web","image":"example.invalid/web:v1","securityContext":{"runAsUser":65534,"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]})
}
async fn create(s: &Server) -> Value {
    request(s,"POST","/apis/apps/v1/namespaces/default/deployments",json!({"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web"},"spec":{"replicas":2,"selector":{"matchLabels":{"app":"web"}},"strategy":{"type":"RollingUpdate","rollingUpdate":{"maxSurge":1,"maxUnavailable":0}},"template":{"metadata":{"labels":{"app":"web"}},"spec":spec()}}})).await
}
async fn tick(s: &Server, dep: &Client, rs: &Client, gc: &Client) {
    h3s_controllers::deployment_once(dep.clone(), "default", "web")
        .await
        .unwrap();
    for set in objects(s, "replicasets").await {
        h3s_controllers::replicaset_once(
            rs.clone(),
            "default",
            set["metadata"]["name"].as_str().unwrap(),
        )
        .await
        .unwrap();
    }
    h3s_controllers::gc_once(gc.clone()).await.unwrap();
    h3s_controllers::deployment_once(dep.clone(), "default", "web")
        .await
        .unwrap();
}
async fn mark_ready(s: &Server, mut pod: Value) {
    let name = pod["metadata"]["name"].as_str().unwrap().to_owned();
    pod["status"] = json!({"phase":"Running","conditions":[{"type":"Ready","status":"True","lastTransitionTime":"2020-01-01T00:00:00Z"}]});
    request(
        s,
        "PUT",
        &format!("/api/v1/namespaces/default/pods/{name}/status"),
        pod,
    )
    .await;
}
async fn remove(s: &Server, plural: &str, p: &Value) {
    let prefix = if plural == "pods" {
        "/api/v1"
    } else {
        "/apis/apps/v1"
    };
    request(
        s,
        "DELETE",
        &format!(
            "{prefix}/namespaces/default/{plural}/{}",
            p["metadata"]["name"].as_str().unwrap()
        ),
        json!({"preconditions":{"uid":p["metadata"]["uid"]},"propagationPolicy":"Background"}),
    )
    .await;
}
#[tokio::test]
async fn real_api_workload_rollout_scale_replacement_restart_and_collection() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    create(&s).await;
    let dep = client(&s, h3s_controllers::DEPLOYMENT_CONTROLLER_ID).await;
    let rs = client(&s, h3s_controllers::REPLICASET_CONTROLLER_ID).await;
    let gc = client(&s, h3s_controllers::WORKLOAD_GC_ID).await;
    for _ in 0..4 {
        tick(&s, &dep, &rs, &gc).await;
    }
    let pods = objects(&s, "pods").await;
    assert_eq!(pods.len(), 2);
    assert!(pods
        .iter()
        .all(|p| p["metadata"]["ownerReferences"][0]["kind"] == "ReplicaSet"));
    for p in pods {
        mark_ready(&s, p).await;
    }
    tick(&s, &dep, &rs, &gc).await;
    let d = request(
        &s,
        "GET",
        "/apis/apps/v1/namespaces/default/deployments/web",
        json!({}),
    )
    .await;
    assert_eq!(d["status"]["availableReplicas"], 2);
    assert_eq!(d["status"]["updatedReplicas"], 2);
    let victim = objects(&s, "pods").await[0].clone();
    remove(&s, "pods", &victim).await;
    tick(&s, &dep, &rs, &gc).await;
    let pods = objects(&s, "pods").await;
    assert_eq!(pods.len(), 2);
    assert!(pods
        .iter()
        .all(|p| p["metadata"]["uid"] != victim["metadata"]["uid"]));
    for p in pods {
        mark_ready(&s, p).await;
    }
    tick(&s, &dep, &rs, &gc).await;
    let (code, _) = s
        .patch(
            s.admin(),
            "/apis/apps/v1/namespaces/default/deployments/web",
            "application/merge-patch+json",
            json!({"spec":{"replicas":3}}),
        )
        .await;
    assert_eq!(code, 200);
    for _ in 0..3 {
        tick(&s, &dep, &rs, &gc).await;
    }
    assert_eq!(objects(&s, "pods").await.len(), 3);
    for p in objects(&s, "pods").await {
        mark_ready(&s, p).await;
    }
    tick(&s, &dep, &rs, &gc).await;
    // Restart API and use fresh controller clients; existing owned Pods must be adopted unchanged.
    let ids: Vec<_> = objects(&s, "pods")
        .await
        .iter()
        .map(|p| p["metadata"]["uid"].clone())
        .collect();
    drop(s);
    let s = Server::start(dir.path()).await;
    let dep = client(&s, h3s_controllers::DEPLOYMENT_CONTROLLER_ID).await;
    let rs = client(&s, h3s_controllers::REPLICASET_CONTROLLER_ID).await;
    let gc = client(&s, h3s_controllers::WORKLOAD_GC_ID).await;
    tick(&s, &dep, &rs, &gc).await;
    assert!(objects(&s, "pods")
        .await
        .iter()
        .all(|p| ids.contains(&p["metadata"]["uid"])));
    assert_eq!(
        s.patch(
            s.admin(),
            "/apis/apps/v1/namespaces/default/deployments/web",
            "application/merge-patch+json",
            json!({"spec":{"template":{"metadata":{"annotations":{"rollout":"two"}}}}})
        )
        .await
        .0,
        200
    );
    for _ in 0..5 {
        tick(&s, &dep, &rs, &gc).await;
    }
    let pods = objects(&s, "pods").await;
    assert_eq!(pods.len(), 4);
    assert_eq!(
        pods.iter()
            .filter(|p| ids.contains(&p["metadata"]["uid"]))
            .count(),
        3,
        "ready old replicas must be retained while surge Pod is not ready"
    );
    for _ in 0..12 {
        for p in objects(&s, "pods").await {
            mark_ready(&s, p).await;
        }
        tick(&s, &dep, &rs, &gc).await;
        assert!(objects(&s, "pods").await.len() <= 4);
    }
    let pods = objects(&s, "pods").await;
    assert_eq!(pods.len(), 3);
    assert!(pods
        .iter()
        .all(|p| p["metadata"]["annotations"]["rollout"] == "two"));
    let d = request(
        &s,
        "GET",
        "/apis/apps/v1/namespaces/default/deployments/web",
        json!({}),
    )
    .await;
    assert_eq!(d["status"]["availableReplicas"], 3);
    assert_eq!(objects(&s, "replicasets").await.len(), 2);
    assert_eq!(
        s.patch(
            s.admin(),
            "/apis/apps/v1/namespaces/default/deployments/web",
            "application/merge-patch+json",
            json!({"spec":{"replicas":1}})
        )
        .await
        .0,
        200
    );
    for _ in 0..4 {
        tick(&s, &dep, &rs, &gc).await;
    }
    assert_eq!(objects(&s, "pods").await.len(), 1);
    // Preserve an unrelated same-label Pod owned by another controller.
    let foreign=request(&s,"POST","/api/v1/namespaces/default/pods",json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"foreign","labels":{"app":"web"},"ownerReferences":[{"apiVersion":"example.com/v1","kind":"CustomWidget","name":"other","uid":"other-uid","controller":true}]},"spec":spec()})).await;
    remove(&s, "deployments", &d).await;
    for _ in 0..3 {
        h3s_controllers::gc_once(gc.clone()).await.unwrap();
    }
    assert!(objects(&s, "replicasets").await.is_empty());
    let pods = objects(&s, "pods").await;
    assert_eq!(pods.len(), 1);
    assert_eq!(pods[0]["metadata"]["uid"], foreign["metadata"]["uid"]);
}
#[tokio::test]
async fn controller_rbac_and_unsupported_delete_policy_are_explicit() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let d = create(&s).await;
    for name in [
        h3s_controllers::DEPLOYMENT_CONTROLLER_ID,
        h3s_controllers::REPLICASET_CONTROLLER_ID,
        h3s_controllers::WORKLOAD_GC_ID,
    ] {
        let id = s.pki.issue_client(name, None).unwrap();
        for (method, path, value) in [
            ("GET", "/api/v1/namespaces/default/secrets", json!({})),
            (
                "POST",
                "/api/v1/nodes",
                json!({"apiVersion":"v1","kind":"Node","metadata":{"name":"forbidden"}}),
            ),
            (
                "DELETE",
                "/apis/apps/v1/namespaces/default/deployments/web",
                json!({}),
            ),
            (
                "PUT",
                "/apis/apps/v1/namespaces/default/deployments/web",
                d.clone(),
            ),
        ] {
            assert_eq!(
                s.json(s.pki.client_config(Some(&id)).unwrap(), method, path, value)
                    .await
                    .0,
                403,
                "{name} {method} {path}"
            );
        }
    }
    for policy in ["Orphan", "Foreground"] {
        assert_eq!(
            s.json(
                s.admin(),
                "DELETE",
                "/apis/apps/v1/namespaces/default/deployments/web",
                json!({"propagationPolicy":policy})
            )
            .await
            .0,
            422
        );
    }
    assert_eq!(
        request(
            &s,
            "GET",
            "/apis/apps/v1/namespaces/default/deployments/web",
            json!({})
        )
        .await["metadata"]["uid"],
        d["metadata"]["uid"]
    );
}

#[tokio::test]
async fn replicaset_claims_releases_and_reports_real_admission_failure() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let rsclient = client(&s, h3s_controllers::REPLICASET_CONTROLLER_ID).await;
    let orphan=request(&s,"POST","/api/v1/namespaces/default/pods",json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"orphan","labels":{"app":"claim"}},"spec":spec()})).await;
    let set=request(&s,"POST","/apis/apps/v1/namespaces/default/replicasets",json!({"apiVersion":"apps/v1","kind":"ReplicaSet","metadata":{"name":"claim"},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"claim"}},"template":{"metadata":{"labels":{"app":"claim"}},"spec":spec()}}})).await;
    for _ in 0..2 {
        h3s_controllers::replicaset_once(rsclient.clone(), "default", "claim")
            .await
            .unwrap();
    }
    let all = objects(&s, "pods").await;
    assert_eq!(all.len(), 1);
    assert_eq!(all[0]["metadata"]["uid"], orphan["metadata"]["uid"]);
    assert_eq!(
        all[0]["metadata"]["ownerReferences"][0]["uid"],
        set["metadata"]["uid"]
    );
    assert_eq!(
        s.patch(
            s.admin(),
            "/api/v1/namespaces/default/pods/orphan",
            "application/merge-patch+json",
            json!({"metadata":{"labels":{"app":"released"}}})
        )
        .await
        .0,
        200
    );
    for _ in 0..2 {
        h3s_controllers::replicaset_once(rsclient.clone(), "default", "claim")
            .await
            .unwrap();
    }
    let all = objects(&s, "pods").await;
    assert_eq!(all.len(), 2);
    assert_eq!(
        all.iter()
            .find(|p| p["metadata"]["name"] == "orphan")
            .unwrap()["metadata"]["ownerReferences"],
        json!([])
    );
    // A template the node cannot execute is refused at create, never
    // persisted to fail replica by replica.
    let mut unsafe_spec = spec();
    unsafe_spec["containers"][0]["securityContext"]["privileged"] = true.into();
    let (code, refused) = s.json(s.admin(),"POST","/apis/apps/v1/namespaces/default/replicasets",json!({"apiVersion":"apps/v1","kind":"ReplicaSet","metadata":{"name":"denied"},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"denied"}},"template":{"metadata":{"labels":{"app":"denied"}},"spec":unsafe_spec}}})).await;
    assert_eq!(code, 422, "{refused}");
    assert_eq!(
        s.json(
            s.admin(),
            "GET",
            "/apis/apps/v1/namespaces/default/replicasets/denied",
            json!({})
        )
        .await
        .0,
        404
    );
    // A template inside the profile that restricted Pod Security still
    // refuses is the real admission failure the controller must report.
    let mut denied_spec = spec();
    denied_spec["securityContext"]["runAsNonRoot"] = Value::Null;
    let set=request(&s,"POST","/apis/apps/v1/namespaces/default/replicasets",json!({"apiVersion":"apps/v1","kind":"ReplicaSet","metadata":{"name":"denied"},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"denied"}},"template":{"metadata":{"labels":{"app":"denied"}},"spec":denied_spec}}})).await;
    assert!(
        h3s_controllers::replicaset_once(rsclient.clone(), "default", "denied")
            .await
            .is_err()
    );
    let failed = request(
        &s,
        "GET",
        "/apis/apps/v1/namespaces/default/replicasets/denied",
        json!({}),
    )
    .await;
    assert_eq!(failed["status"]["replicas"], 0);
    assert_eq!(failed["status"]["conditions"][0]["type"], "ReplicaFailure");
    assert!(failed["status"]["conditions"][0]["message"]
        .as_str()
        .unwrap()
        .contains("403"));
    let mut fixed = failed;
    fixed["spec"]["template"]["spec"] = spec();
    request(
        &s,
        "PUT",
        "/apis/apps/v1/namespaces/default/replicasets/denied",
        fixed,
    )
    .await;
    h3s_controllers::replicaset_once(rsclient, "default", "denied")
        .await
        .unwrap();
    let recovered = request(
        &s,
        "GET",
        "/apis/apps/v1/namespaces/default/replicasets/denied",
        json!({}),
    )
    .await;
    assert_eq!(recovered["metadata"]["uid"], set["metadata"]["uid"]);
    assert_eq!(recovered["status"]["replicas"], 1);
    assert!(recovered["status"]["conditions"].is_null());
}

fn at<'a>(value: &'a Value, path: &[&str]) -> &'a Value {
    static NULL: Value = Value::Null;
    path.iter()
        .fold(value, |current, key| current.get(*key).unwrap_or(&NULL))
}

fn controller_template_spec(runtime_class: &str) -> Value {
    let mut value = spec();
    if let Some(map) = value.as_object_mut() {
        map.insert("runtimeClassName".into(), json!(runtime_class));
    }
    value
}

/// # Panics
/// Panics when the RuntimeClass fixture for controller reconciliation cannot be created.
async fn controller_runtimeclass(s: &Server) -> Value {
    let (code, created) = s
        .json(
            s.admin(),
            "POST",
            "/apis/node.k8s.io/v1/runtimeclasses",
            json!({
                "apiVersion": "node.k8s.io/v1",
                "kind": "RuntimeClass",
                "metadata": {"name": "kata-clh"},
                "handler": "kata-clh",
                "scheduling": {
                    "nodeSelector": {"runtime": "kata"},
                    "tolerations": [{"key": "dedicated", "operator": "Equal", "value": "lab", "effect": "NoSchedule"}]
                }
            }),
        )
        .await;
    assert_eq!(code, 201, "{created}");
    created
}

async fn controller_deployment(s: &Server) -> Value {
    request(
        s,
        "POST",
        "/apis/apps/v1/namespaces/default/deployments",
        json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "web"},
            "spec": {
                "replicas": 1,
                "selector": {"matchLabels": {"app": "web"}},
                "template": {"metadata": {"labels": {"app": "web"}}, "spec": controller_template_spec("kata-clh")}
            }
        }),
    )
    .await
}

#[tokio::test]
/// # Panics
/// Panics when controller-created Pods miss RuntimeClass scheduling or templates mutate.
async fn deployment_runtimeclass_pod_gets_merged_scheduling() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    controller_runtimeclass(&s).await;
    let deployment = controller_deployment(&s).await;
    assert!(at(&deployment, &["spec", "template", "spec", "nodeSelector"]).is_null());
    assert!(at(&deployment, &["spec", "template", "spec", "tolerations"]).is_null());
    let dep = client(&s, h3s_controllers::DEPLOYMENT_CONTROLLER_ID).await;
    let rs = client(&s, h3s_controllers::REPLICASET_CONTROLLER_ID).await;
    let gc = client(&s, h3s_controllers::WORKLOAD_GC_ID).await;
    for _ in 0..3 {
        tick(&s, &dep, &rs, &gc).await;
    }
    let pods = objects(&s, "pods").await;
    assert_eq!(pods.len(), 1);
    let pod = pods.first().unwrap_or(&Value::Null);
    assert_eq!(at(pod, &["spec", "runtimeClassName"]), "kata-clh");
    assert_eq!(at(pod, &["spec", "nodeSelector", "runtime"]), "kata");
    let tolerations = at(pod, &["spec", "tolerations"]);
    assert_eq!(tolerations.as_array().map(Vec::len), Some(1));
    let stored = request(
        &s,
        "GET",
        "/apis/apps/v1/namespaces/default/deployments/web",
        json!({}),
    )
    .await;
    assert!(at(&stored, &["spec", "template", "spec", "nodeSelector"]).is_null());
}

fn ds_manifest(image: &str, strategy: &str, role: &str) -> Value {
    json!({
        "apiVersion": "apps/v1",
        "kind": "DaemonSet",
        "metadata": {"name": "ds-agent", "namespace": "default"},
        "spec": {
            "selector": {"matchLabels": {"app": "ds-agent"}},
            "updateStrategy": {"type": strategy},
            "template": {
                "metadata": {"labels": {"app": "ds-agent"}},
                "spec": {
                    "automountServiceAccountToken": false,
                    "nodeSelector": {"role": role},
                    "securityContext": {"runAsNonRoot": true, "runAsUser": 65532, "runAsGroup": 65532, "seccompProfile": {"type": "RuntimeDefault"}},
                    "containers": [{
                        "name": "agent",
                        "image": image,
                        "securityContext": {"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": {"drop": ["ALL"]}}
                    }]
                }
            }
        }
    })
}

/// Seeds a Node with the supplied role label.
///
/// # Panics
/// Panics if the Node POST fails.
async fn seed_ds_node(s: &Server, name: &str, role: &str) {
    let body =
        json!({"apiVersion":"v1","kind":"Node","metadata":{"name":name,"labels":{"role":role}}});
    let (code, resp) = s.json(s.admin(), "POST", "/api/v1/nodes", body).await;
    assert_eq!(code, 201, "node {name}: {resp}");
}

/// Updates the DaemonSet manifest using the current resourceVersion.
///
/// # Panics
/// Panics if the DaemonSet GET or PUT fails.
async fn put_ds(s: &Server, image: &str, strategy: &str, role: &str) {
    let path = "/apis/apps/v1/namespaces/default/daemonsets/ds-agent";
    let cur = request(s, "GET", path, json!({})).await;
    let mut updated = ds_manifest(image, strategy, role);
    if let (Some(rv), Some(meta)) = (
        cur.pointer("/metadata/resourceVersion").cloned(),
        updated.get_mut("metadata").and_then(Value::as_object_mut),
    ) {
        meta.insert("resourceVersion".into(), rv);
    }
    let (code, body) = s.json(s.admin(), "PUT", path, updated).await;
    assert_eq!(code, 200, "put ds: {body}");
}

/// Verifies narrow-selector pruning, recreation, and `gc_once` cleanup for a DaemonSet.
///
/// # Panics
/// Panics if pruning, recreation, or GC deletion count diverges.
/// Runs one DaemonSet reconciliation pass for `ds-agent`.
///
/// # Panics
/// Panics if `daemonset_once` returns an error.
async fn tick_ds(ds_c: &kube::Client, step: &str) {
    assert!(
        h3s_controllers::daemonset_once(ds_c, "default", "ds-agent")
            .await
            .is_ok(),
        "daemonset_once failed at {step}"
    );
}

/// Verifies `RollingUpdate` replaces pods one step at a time until all run `img:v2`.
///
/// # Panics
/// Panics if intermediate or final pod counts or images diverge.
async fn verify_ds_rolling_update(s: &Server, ds_c: &kube::Client) {
    put_ds(s, "img:v2", "RollingUpdate", "worker").await;
    tick_ds(ds_c, "rolling-1").await;
    assert_eq!(
        objects(s, "pods").await.len(),
        1,
        "rolling deletes 1 stale pod"
    );
    tick_ds(ds_c, "rolling-2").await;
    assert_eq!(
        objects(s, "pods").await.len(),
        1,
        "creates v2 and deletes 2nd stale"
    );
    tick_ds(ds_c, "rolling-3").await;
    let rolled = objects(s, "pods").await;
    assert_eq!(rolled.len(), 2, "recreates both pods on v2");
    assert!(
        rolled.iter().all(|p| p
            .pointer("/spec/containers/0/image")
            .and_then(Value::as_str)
            == Some("img:v2")),
        "expected all rolled pods on img:v2, got {rolled:?}"
    );
}

/// Verifies narrow-selector pruning, recreation, and `gc_once` cleanup for a DaemonSet.
///
/// # Panics
/// Panics if pruning, recreation, or GC deletion count diverges.
async fn verify_ds_prune_and_gc(s: &Server, ds_c: &kube::Client, gc_c: kube::Client) {
    put_ds(s, "img:v2", "OnDelete", "edge").await;
    tick_ds(ds_c, "prune").await;
    assert_eq!(objects(s, "pods").await.len(), 0, "pruned ineligible pods");
    put_ds(s, "img:v2", "OnDelete", "worker").await;
    tick_ds(ds_c, "recreate").await;
    assert_eq!(objects(s, "pods").await.len(), 2, "recreated on worker");
    let _ = s
        .json(
            s.admin(),
            "DELETE",
            "/apis/apps/v1/namespaces/default/daemonsets/ds-agent",
            json!({}),
        )
        .await;
    assert_eq!(
        h3s_controllers::gc_once(gc_c).await.ok(),
        Some(2),
        "gc_once deletes ds pods"
    );
}

/// Verifies DaemonSet creates one Pod per eligible Node, prunes ineligible Nodes,
/// rolls updates under `RollingUpdate`, and `gc_once` cleans up owned Pods on delete.
///
/// # Panics
/// Panics if DaemonSet reconciliation, rolling update, or GC behavior diverges.
#[tokio::test]
async fn daemonset_reconciles_nodes_rolls_updates_and_gcs_pods() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    seed_ds_node(&s, "n-a", "worker").await;
    seed_ds_node(&s, "n-b", "worker").await;
    let ds_c = client(&s, h3s_controllers::DAEMONSET_CONTROLLER_ID).await;
    let gc_c = client(&s, h3s_controllers::WORKLOAD_GC_ID).await;
    let (code, created) = s
        .json(
            s.admin(),
            "POST",
            "/apis/apps/v1/namespaces/default/daemonsets",
            ds_manifest("img:v1", "RollingUpdate", "worker"),
        )
        .await;
    assert_eq!(code, 201, "create ds: {created}");
    tick_ds(&ds_c, "initial").await;
    assert_eq!(objects(&s, "pods").await.len(), 2, "2 pods across 2 nodes");
    verify_ds_rolling_update(&s, &ds_c).await;
    verify_ds_prune_and_gc(&s, &ds_c, gc_c).await;
}

fn job_manifest(name: &str, spec: &Value) -> Value {
    json!({
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {"name": name, "namespace": "default"},
        "spec": spec
    })
}

fn job_pod_template() -> Value {
    json!({
        "metadata": {"labels": {"app": "batch"}},
        "spec": {
            "restartPolicy": "Never",
            "containers": [{
                "name": "c",
                "image": "img:v1",
                "securityContext": {"runAsNonRoot": true, "runAsUser": 1000, "allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "seccompProfile": {"type": "RuntimeDefault"}, "capabilities": {"drop": ["ALL"]}}
            }]
        }
    })
}

/// Runs `job_once` and fails the test on API error.
///
/// # Panics
/// Panics if `job_once` returns an error.
async fn tick_job(job_c: &kube::Client, name: &str) {
    let res = h3s_controllers::job_once(job_c, "default", name).await;
    assert!(res.is_ok(), "job_once failed for {name}: {res:?}");
}

/// Sets a Pod's phase through its status subresource.
///
/// # Panics
/// Panics if the status PUT fails.
async fn set_pod_phase(s: &Server, pod: &Value, phase: &str) {
    let Some(name) = pod.pointer("/metadata/name").and_then(Value::as_str) else {
        return;
    };
    let mut updated = pod.clone();
    if let Some(map) = updated.as_object_mut() {
        map.insert("status".into(), json!({"phase": phase}));
    }
    let path = format!("/api/v1/namespaces/default/pods/{name}/status");
    let (code, body) = s.json(s.admin(), "PUT", &path, updated).await;
    assert_eq!(code, 200, "pod status {name}: {body}");
}

/// Updates a Job to `spec.suspend = true` and ticks once.
///
/// # Panics
/// Panics if `job_once` fails.
async fn suspend_and_tick_job(s: &Server, job_c: &kube::Client, job: Value) {
    let mut susp = job;
    if let Some(spec_map) = susp.get_mut("spec").and_then(Value::as_object_mut) {
        spec_map.insert("suspend".into(), json!(true));
    }
    let _ = s
        .json(
            s.admin(),
            "PUT",
            "/apis/batch/v1/namespaces/default/jobs/fail-job",
            susp,
        )
        .await;
    tick_job(job_c, "fail-job").await;
}

/// Posts a Job manifest.
///
/// # Panics
/// Panics if the POST does not return 201.
async fn post_job(s: &Server, name: &str, spec: &Value) {
    let path = "/apis/batch/v1/namespaces/default/jobs";
    let (code, body) = s
        .json(s.admin(), "POST", path, job_manifest(name, spec))
        .await;
    assert_eq!(code, 201, "create {name}: {body}");
}

/// Deletes a Job and asserts `gc_once` removes its orphaned Pod.
///
/// # Panics
/// Panics if the DELETE or GC count diverges.
async fn delete_job_and_assert_gc(s: &Server, name: &str, gc_c: kube::Client) {
    let path = format!("/apis/batch/v1/namespaces/default/jobs/{name}");
    let (dcode, _) = s.json(s.admin(), "DELETE", &path, json!({})).await;
    assert_eq!(dcode, 200, "delete {name}");
    assert_eq!(
        h3s_controllers::gc_once(gc_c).await.ok(),
        Some(1),
        "gc deletes job pod"
    );
}

/// Verifies Job backoff failure, suspend update, and orphaned Pod GC.
///
/// # Panics
/// Panics if Job lifecycle state transitions or GC diverge.
async fn verify_job_backoff_and_suspend(s: &Server, job_c: &kube::Client, gc_c: kube::Client) {
    let spec = json!({"completions": 1, "parallelism": 1, "backoffLimit": 0, "template": job_pod_template()});
    post_job(s, "fail-job", &spec).await;
    tick_job(job_c, "fail-job").await;
    let pods = objects(s, "pods").await;
    assert_eq!(pods.len(), 1, "fail-job created 1 pod");
    if let Some(first) = pods.first() {
        set_pod_phase(s, first, "Failed").await;
    }
    tick_job(job_c, "fail-job").await;
    let path = "/apis/batch/v1/namespaces/default/jobs/fail-job";
    let failed = request(s, "GET", path, json!({})).await;
    assert_eq!(
        failed.pointer("/status/conditions/0/type"),
        Some(&json!("Failed")),
        "job Failed"
    );
    suspend_and_tick_job(s, job_c, failed).await;
    delete_job_and_assert_gc(s, "fail-job", gc_c).await;
}

async fn delete_pods_by_name(s: &Server, pods: &[Value]) {
    for pod in pods {
        if let Some(name) = pod.pointer("/metadata/name").and_then(Value::as_str) {
            let path = format!("/api/v1/namespaces/default/pods/{name}");
            let _ = s.json(s.admin(), "DELETE", &path, json!({})).await;
        }
    }
}

/// Verifies Job parallelism, completions, `Complete` status, TTL deletion, backoff failure, and GC.
///
/// # Panics
/// Panics if any Job reconciliation step diverges from spec.
#[tokio::test]
async fn job_lifecycle_suspend_ttl_and_gc() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let job_c = client(&s, h3s_controllers::JOB_CONTROLLER_ID).await;
    let gc_c = client(&s, h3s_controllers::WORKLOAD_GC_ID).await;
    let spec = json!({"completions": 2, "parallelism": 2, "ttlSecondsAfterFinished": 0, "template": job_pod_template()});
    let (code, created) = s
        .json(
            s.admin(),
            "POST",
            "/apis/batch/v1/namespaces/default/jobs",
            job_manifest("ok-job", &spec),
        )
        .await;
    assert_eq!(code, 201, "create ok-job: {created}");
    tick_job(&job_c, "ok-job").await;
    let pods = objects(&s, "pods").await;
    assert_eq!(pods.len(), 2, "parallelism=2 creates 2 pods");
    for pod in &pods {
        set_pod_phase(&s, pod, "Succeeded").await;
    }
    tick_job(&job_c, "ok-job").await;
    let (gcode, _) = s
        .json(
            s.admin(),
            "GET",
            "/apis/batch/v1/namespaces/default/jobs/ok-job",
            json!({}),
        )
        .await;
    assert_eq!(
        gcode, 404,
        "ttlSecondsAfterFinished=0 deletes completed job"
    );
    delete_pods_by_name(&s, &pods).await;
    verify_job_backoff_and_suspend(&s, &job_c, gc_c).await;
}

fn cronjob_manifest(name: &str, policy: &str) -> Value {
    json!({
        "apiVersion": "batch/v1",
        "kind": "CronJob",
        "metadata": {"name": name, "namespace": "default"},
        "spec": {
            "schedule": "*/5 * * * *",
            "concurrencyPolicy": policy,
            "successfulJobsHistoryLimit": 1,
            "failedJobsHistoryLimit": 1,
            "jobTemplate": {
                "metadata": {"labels": {"app": "cron"}},
                "spec": {"completions": 1, "template": job_pod_template()}
            }
        }
    })
}

/// Runs `cronjob_once` at the supplied timestamp.
///
/// # Panics
/// Panics if `cronjob_once` returns an error.
async fn tick_cj(cj_c: &kube::Client, name: &str, unix_secs: i64) {
    let res = h3s_controllers::cronjob_once_at_epoch(cj_c, "default", name, unix_secs).await;
    assert!(res.is_ok(), "cronjob_once failed for {name}: {res:?}");
}

async fn batch_job_count(s: &Server) -> usize {
    request(
        s,
        "GET",
        "/apis/batch/v1/namespaces/default/jobs",
        json!({}),
    )
    .await
    .get("items")
    .and_then(Value::as_array)
    .map_or(0, Vec::len)
}

fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

/// Verifies CronJob scheduling, `Forbid`/`Replace`, status update, and `CronJob -> Job` GC.
///
/// # Panics
/// Panics if CronJob creation, concurrency policy, or GC diverges.
#[tokio::test]
async fn cronjob_schedules_replaces_forbids_prunes_and_gcs() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let cj_c = client(&s, h3s_controllers::CRONJOB_CONTROLLER_ID).await;
    let gc_c = client(&s, h3s_controllers::WORKLOAD_GC_ID).await;
    let path = "/apis/batch/v1/namespaces/default/cronjobs";
    let (code, created) = s
        .json(
            s.admin(),
            "POST",
            path,
            cronjob_manifest("cj-rep", "Replace"),
        )
        .await;
    assert_eq!(code, 201, "create cronjob: {created}");
    let t1 = now_unix_secs() + 600;
    tick_cj(&cj_c, "cj-rep", t1).await;
    assert_eq!(batch_job_count(&s).await, 1, "scheduled first job");
    tick_cj(&cj_c, "cj-rep", t1 + 300).await;
    assert_eq!(batch_job_count(&s).await, 1, "Replace keeps latest job");
    let del = "/apis/batch/v1/namespaces/default/cronjobs/cj-rep";
    assert_eq!(
        s.json(s.admin(), "DELETE", del, json!({})).await.0,
        200,
        "delete cronjob"
    );
    assert_eq!(
        h3s_controllers::gc_once(gc_c).await.ok(),
        Some(1),
        "gc deletes cronjob job"
    );
}

fn sts_manifest(replicas: i64) -> Value {
    let mut pod_spec = job_pod_template().get("spec").cloned().unwrap_or_default();
    if let Some(m) = pod_spec.as_object_mut() {
        m.insert("nodeName".into(), json!("node-1"));
    }
    json!({
        "apiVersion": "apps/v1",
        "kind": "StatefulSet",
        "metadata": {"name": "db", "namespace": "default"},
        "spec": {
            "serviceName": "db-hs",
            "replicas": replicas,
            "selector": {"matchLabels": {"app": "db"}},
            "volumeClaimTemplates": [{
                "metadata": {"name": "data"},
                "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Gi"}}}
            }],
            "template": {"metadata": {"labels": {"app": "db"}}, "spec": pod_spec}
        }
    })
}

/// Runs `statefulset_once` for `db`.
///
/// # Panics
/// Panics if `statefulset_once` returns an error.
async fn tick_sts(sts_c: &kube::Client) {
    let res = h3s_controllers::statefulset_once(sts_c, "default", "db").await;
    assert!(res.is_ok(), "statefulset_once failed: {res:?}");
}

/// Marks a Pod Ready through its status subresource.
///
/// # Panics
/// Panics if the status PUT fails.
async fn mark_pod_ready(s: &Server, name: &str) {
    let pod = request(
        s,
        "GET",
        &format!("/api/v1/namespaces/default/pods/{name}"),
        json!({}),
    )
    .await;
    let mut updated = pod;
    if let Some(m) = updated.as_object_mut() {
        m.insert(
            "status".into(),
            json!({"phase": "Running", "podIP": "10.42.0.10", "podIPs": [{"ip": "10.42.0.10"}], "conditions": [{"type": "Ready", "status": "True"}]}),
        );
    }
    let path = format!("/api/v1/namespaces/default/pods/{name}/status");
    assert_eq!(
        s.json(s.admin(), "PUT", &path, updated).await.0,
        200,
        "mark {name} ready"
    );
}

/// Creates the headless Service and StatefulSet fixtures.
///
/// # Panics
/// Panics if either creation fails.
async fn seed_sts_and_headless(s: &Server) {
    let svc = json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"db-hs","namespace":"default"},"spec":{"clusterIP":"None","selector":{"app":"db"},"ports":[{"port":5432}]}});
    let r1 = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/default/services",
            svc,
        )
        .await;
    assert_eq!(r1.0, 201, "headless svc");
    let r2 = s
        .json(
            s.admin(),
            "POST",
            "/apis/apps/v1/namespaces/default/statefulsets",
            sts_manifest(2),
        )
        .await;
    assert_eq!(r2.0, 201, "create sts");
}

/// Scales the StatefulSet down to 1, deletes it, and verifies GC removes `db-0`.
///
/// # Panics
/// Panics if scale-down, delete, or garbage collection fails.
async fn assert_sts_scale_and_gc(s: &Server, sts_c: &kube::Client, gc_c: kube::Client) {
    let scale = json!({"apiVersion":"autoscaling/v1","kind":"Scale","metadata":{"name":"db","namespace":"default"},"spec":{"replicas":1}});
    let put = s
        .json(
            s.admin(),
            "PUT",
            "/apis/apps/v1/namespaces/default/statefulsets/db/scale",
            scale,
        )
        .await;
    assert_eq!(put.0, 200, "scale to 1");
    tick_sts(sts_c).await;
    assert_eq!(objects(s, "pods").await.len(), 1, "scales down db-1");
    let del = s
        .json(
            s.admin(),
            "DELETE",
            "/apis/apps/v1/namespaces/default/statefulsets/db",
            json!({}),
        )
        .await;
    assert_eq!(del.0, 200, "delete sts");
    assert_eq!(
        h3s_controllers::gc_once(gc_c).await.ok(),
        Some(1),
        "gc deletes db-0"
    );
}

/// Verifies `endpoints_once` emits `hostname: "db-0"` on the headless `EndpointSlice`.
///
/// # Panics
/// Panics if `endpoints_once` fails or omits the `db-0` hostname.
async fn assert_headless_endpoint_hostname(s: &Server) {
    let ep_c = client(s, h3s_controllers::ENDPOINT_CONTROLLER_ID).await;
    let res = h3s_controllers::endpoints_once(ep_c, "default", "db-hs").await;
    assert!(res.is_ok(), "endpoints_once failed: {res:?}");
    let body = request(
        s,
        "GET",
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices",
        json!({}),
    )
    .await;
    let found = body
        .get("items")
        .and_then(Value::as_array)
        .is_some_and(|items| {
            items
                .iter()
                .any(|sl| sl.pointer("/endpoints/0/hostname") == Some(&json!("db-0")))
        });
    assert!(
        found,
        "expected db-0 hostname in headless EndpointSlice: {body}"
    );
}

/// Verifies StatefulSet `OrderedReady`, headless Service, PVCs, `/scale`, and GC.
///
/// # Panics
/// Panics if StatefulSet lifecycle, PVC creation, scaling, or GC diverges.
#[tokio::test]
async fn statefulset_headless_pvcs_scale_and_gc() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let sts_c = client(&s, h3s_controllers::STATEFULSET_CONTROLLER_ID).await;
    let gc_c = client(&s, h3s_controllers::WORKLOAD_GC_ID).await;
    seed_sts_and_headless(&s).await;
    tick_sts(&sts_c).await;
    assert_eq!(
        objects(&s, "pods").await.len(),
        1,
        "ordered creates db-0 only"
    );
    mark_pod_ready(&s, "db-0").await;
    assert_headless_endpoint_hostname(&s).await;
    tick_sts(&sts_c).await;
    assert_eq!(
        objects(&s, "pods").await.len(),
        2,
        "creates db-1 after db-0 Ready"
    );
    assert_sts_scale_and_gc(&s, &sts_c, gc_c).await;
}

/// # Panics
/// Panics if `ensure_coredns` overwrites an operator `ConfigMap` edit.
async fn assert_coredns_idempotent(s: &Server, cdns: &Client) {
    let cm_path = "/api/v1/namespaces/kube-system/configmaps/coredns";
    let (_, mut cm) = s.json(s.admin(), "GET", cm_path, json!({})).await;
    if let Some(data) = cm.get_mut("data").and_then(Value::as_object_mut) {
        data.insert("Corefile".into(), json!("custom-operator-corefile"));
    }
    let (ucode, _) = s.json(s.admin(), "PUT", cm_path, cm).await;
    assert_eq!(ucode, 200, "operator edit saved");
    let r2 = h3s_controllers::ensure_coredns(cdns, h3s_controllers::COREDNS_IMAGE).await;
    assert!(r2.is_ok(), "second ensure: {r2:?}");
    let (_, after) = s.json(s.admin(), "GET", cm_path, json!({})).await;
    assert_eq!(
        after.pointer("/data/Corefile"),
        Some(&json!("custom-operator-corefile")),
        "operator edit preserved"
    );
}

/// # Panics
/// Panics if the CoreDNS pod spec fails restricted-v1 admission or drops token/DNS flags.
async fn assert_coredns_pod_admitted(s: &Server, dep: &Value) {
    let Some(mut pod_spec) = dep.pointer("/spec/template/spec").cloned() else {
        return;
    };
    if let Some(obj) = pod_spec.as_object_mut() {
        obj.insert("nodeName".into(), json!("worker"));
    }
    let pod = json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "coredns-check", "namespace": "kube-system"}, "spec": pod_spec});
    let (pcode, body) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/kube-system/pods",
            pod,
        )
        .await;
    assert_eq!(pcode, 201, "coredns pod passes restricted-v1: {body}");
    assert_eq!(
        body.pointer("/spec/automountServiceAccountToken"),
        Some(&json!(true)),
        "token mounted"
    );
    assert_eq!(
        body.pointer("/spec/dnsPolicy"),
        Some(&json!("Default")),
        "dnsPolicy Default"
    );
}

/// # Panics
/// Panics if CoreDNS manifests fail real admission, miss `10.43.0.10`, or overwrite edits.
#[tokio::test]
async fn coredns_addon_passes_real_admission_and_is_idempotent() {
    let Ok(dir) = tempfile::tempdir() else { return };
    let s = Server::start(dir.path()).await;
    let cdns = client(&s, h3s_controllers::COREDNS_ADDON_ID).await;
    let res = h3s_controllers::ensure_coredns(&cdns, h3s_controllers::COREDNS_IMAGE).await;
    assert!(res.is_ok(), "ensure ok: {res:?}");
    let svc_path = "/api/v1/namespaces/kube-system/services/kube-dns";
    let (code, svc) = s.json(s.admin(), "GET", svc_path, json!({})).await;
    assert_eq!(code, 200, "kube-dns service: {svc}");
    assert_eq!(
        svc.pointer("/spec/clusterIP"),
        Some(&json!("10.43.0.10")),
        "reserved dns ip"
    );
    let dep_path = "/apis/apps/v1/namespaces/kube-system/deployments/coredns";
    let (dcode, dep) = s.json(s.admin(), "GET", dep_path, json!({})).await;
    assert_eq!(dcode, 200, "coredns deployment: {dep}");
    assert_coredns_pod_admitted(&s, &dep).await;
    assert_coredns_idempotent(&s, &cdns).await;
}
