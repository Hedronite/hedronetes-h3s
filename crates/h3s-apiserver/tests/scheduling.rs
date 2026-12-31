mod common;
use common::Server;
use k8s_openapi::api::core::v1::Pod as KubePod;
use kube::{api::PostParams, Api};
use serde_json::{json, Value};
/// # Panics
async fn client(s: &Server) -> kube::Client {
    let id = s
        .pki
        .issue_client(h3s_scheduler::SCHEDULER_ID, None)
        .unwrap();
    h3s_controllers::client_from_kubeconfig(&s.pki.kubeconfig(&s.endpoint(), &id).unwrap())
        .await
        .unwrap()
}
/// # Panics
async fn node(s: &Server) -> Value {
    let (code,mut node)=s.json(s.admin(),"POST","/api/v1/nodes",json!({"apiVersion":"v1","kind":"Node","metadata":{"name":"worker","labels":{"zone":"a"}}})).await;
    assert_eq!(code, 201, "{node}");
    node["status"] = json!({"allocatable":{"cpu":"1","memory":"128Mi","pods":"2"},"conditions":[{"type":"Ready","status":"True"}]});
    assert_eq!(
        s.json(
            s.admin(),
            "PUT",
            "/api/v1/nodes/worker/status",
            node.clone()
        )
        .await
        .0,
        200
    );
    let(code,lease)=s.json(s.admin(),"POST","/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases",json!({"apiVersion":"coordination.k8s.io/v1","kind":"Lease","metadata":{"name":"worker","ownerReferences":[{"apiVersion":"v1","kind":"Node","name":"worker","uid":node["metadata"]["uid"]}]},"spec":{"holderIdentity":"worker","leaseDurationSeconds":40,"renewTime":time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap()}})).await;
    assert_eq!(code, 201, "{lease}");
    node
}
/// # Panics
async fn pod(s: &Server, name: &str, extra: Value) -> Value {
    let mut p = json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":name},"spec":{"automountServiceAccountToken":false,"securityContext":{"runAsNonRoot":true,"runAsUser":65534,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"web","image":"example.invalid/web:v1","resources":{"limits":{"cpu":"700m","memory":"64Mi"}},"securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}});
    for (k, v) in extra.as_object().unwrap() {
        p["spec"][k] = v.clone();
    }
    let (code, p) = s
        .json(s.admin(), "POST", "/api/v1/namespaces/default/pods", p)
        .await;
    assert_eq!(code, 201, "{p}");
    p
}
async fn pods(s: &Server) -> Vec<Value> {
    s.json(
        s.admin(),
        "GET",
        "/api/v1/namespaces/default/pods",
        json!({}),
    )
    .await
    .1["items"]
        .as_array()
        .unwrap()
        .clone()
}
#[tokio::test]
async fn scoped_scheduler_binds_reserves_recovers_and_preserves_foreign_work() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    node(&s).await;
    pod(&s, "first", json!({"nodeSelector":{"zone":"a"}})).await;
    pod(&s, "second", json!({"nodeSelector":{"zone":"a"}})).await;
    pod(&s, "mismatch", json!({"nodeSelector":{"zone":"b"}})).await;
    pod(&s, "foreign", json!({"schedulerName":"other-scheduler"})).await;
    let c = client(&s).await;
    assert_eq!(h3s_scheduler::reconcile_once(c.clone()).await.unwrap(), 1);
    let all = pods(&s).await;
    let bound: Vec<_> = all
        .iter()
        .filter(|p| p["spec"]["nodeName"] == "worker")
        .collect();
    assert_eq!(bound.len(), 1);
    let first = bound[0].clone();
    assert!(first["status"]["conditions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["type"] == "PodScheduled" && c["status"] == "True"));
    assert!(all
        .iter()
        .find(|p| p["metadata"]["name"] == "foreign")
        .unwrap()["status"]["conditions"]
        .is_null());
    assert_eq!(h3s_scheduler::reconcile_once(c).await.unwrap(), 0);
    // New process/client must reconstruct reservations from persisted bound Pods.
    drop(s);
    let s = Server::start(dir.path()).await;
    let c = client(&s).await;
    assert_eq!(h3s_scheduler::reconcile_once(c.clone()).await.unwrap(), 0);
    let path = format!(
        "/api/v1/namespaces/default/pods/{}",
        first["metadata"]["name"].as_str().unwrap()
    );
    assert_eq!(
        s.json(
            s.admin(),
            "DELETE",
            &path,
            json!({"preconditions":{"uid":first["metadata"]["uid"]}})
        )
        .await
        .0,
        200
    );
    assert_eq!(h3s_scheduler::reconcile_once(c.clone()).await.unwrap(), 1);
    let all = pods(&s).await;
    assert_eq!(
        all.iter()
            .filter(|p| p["spec"]["nodeName"] == "worker")
            .count(),
        1
    );
    let id = s
        .pki
        .issue_client(h3s_scheduler::SCHEDULER_ID, None)
        .unwrap();
    for (method, path, value) in [
        ("GET", "/api/v1/namespaces/default/secrets", json!({})),
        (
            "DELETE",
            "/api/v1/namespaces/default/pods/mismatch",
            json!({}),
        ),
        (
            "POST",
            "/api/v1/nodes",
            json!({"apiVersion":"v1","kind":"Node","metadata":{"name":"forbidden"}}),
        ),
        (
            "PUT",
            "/api/v1/namespaces/default/pods/mismatch",
            all.iter()
                .find(|p| p["metadata"]["name"] == "mismatch")
                .unwrap()
                .clone(),
        ),
    ] {
        assert_eq!(
            s.json(s.pki.client_config(Some(&id)).unwrap(), method, path, value)
                .await
                .0,
            403,
            "{method} {path}"
        );
    }
}

/// # Panics
/// # Errors
async fn admin_client(
    s: &Server,
) -> Result<kube::Client, Box<dyn std::error::Error + Send + Sync>> {
    let config = s.pki.kubeconfig(&s.endpoint(), s.pki.admin())?;
    h3s_controllers::client_from_kubeconfig(&config).await
}
fn latency_pod_value(name: &str) -> Value {
    json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":name},"spec":{"automountServiceAccountToken":false,"securityContext":{"runAsNonRoot":true,"runAsUser":65534,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"web","image":"example.invalid/web:v1","resources":{"limits":{"cpu":"700m","memory":"64Mi"}},"securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}})
}
/// # Panics
/// # Errors
async fn create_latency_pod(
    pods_api: &Api<KubePod>,
    name: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let pod: KubePod = serde_json::from_value(latency_pod_value(name))?;
    pods_api.create(&PostParams::default(), &pod).await?;
    Ok(())
}
/// # Panics
async fn wait_bound_api(pods_api: &Api<KubePod>, name: &str) {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let bound = pods_api
            .get_opt(name)
            .await
            .ok()
            .flatten()
            .and_then(|pod| pod.spec)
            .and_then(|spec| spec.node_name)
            .as_deref()
            == Some("worker");
        if bound {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "pod {name} was not bound within deadline"
        );
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}
/// # Panics
/// # Errors
async fn schedule_latency(
    s: &Server,
) -> Result<Vec<std::time::Duration>, Box<dyn std::error::Error + Send + Sync>> {
    let admin = admin_client(s).await?;
    let pods_api = Api::<KubePod>::namespaced(admin, "default");
    let mut latencies = Vec::new();
    for index in 0..5 {
        let name = format!("latency-{index}");
        let started = std::time::Instant::now();
        create_latency_pod(&pods_api, &name).await?;
        wait_bound_api(&pods_api, &name).await;
        latencies.push(started.elapsed());
    }
    Ok(latencies)
}

/// # Panics
/// Panics when API fixture setup fails.
async fn schedule_capacity(s: &Server) {
    let (code, mut n) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/nodes",
            json!({"apiVersion":"v1","kind":"Node","metadata":{"name":"worker","labels":{"zone":"a"}}}),
        )
        .await;
    assert_eq!(code, 201, "{n}");
    if let Some(node) = n.as_object_mut() {
        node.insert("status".into(), json!({"allocatable":{"cpu":"16","memory":"64Gi","pods":"10"},"conditions":[{"type":"Ready","status":"True"}]}));
    }
    assert_eq!(
        s.json(s.admin(), "PUT", "/api/v1/nodes/worker/status", n.clone())
            .await
            .0,
        200,
        "node status update must succeed"
    );
    let (code, lease) = s
        .json(
            s.admin(),
            "POST",
            "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases",
            json!({"apiVersion":"coordination.k8s.io/v1","kind":"Lease","metadata":{"name":"worker","ownerReferences":[{"apiVersion":"v1","kind":"Node","name":"worker","uid":n.pointer("/metadata/uid").cloned().unwrap_or(Value::Null)}]},"spec":{"holderIdentity":"worker","leaseDurationSeconds":40,"renewTime":time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap_or_default()}}),
        )
        .await;
    assert_eq!(code, 201, "{lease}");
}
#[tokio::test]
/// # Panics
/// Panics when the fixture server or latency assertion fails.
async fn event_driven_scheduler_binds_created_pods_under_100ms_p50() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    schedule_capacity(&s).await;
    let c = client(&s).await;
    let run = tokio::spawn(h3s_scheduler::run(c));
    let admin = admin_client(&s).await.unwrap();
    let pods_api = Api::<KubePod>::namespaced(admin, "default");
    create_latency_pod(&pods_api, "warmup").await.unwrap();
    wait_bound_api(&pods_api, "warmup").await;
    let mut latencies = schedule_latency(&s).await.unwrap();
    latencies.sort();
    let p50 = latencies
        .get(latencies.len() / 2)
        .copied()
        .unwrap_or_default();
    assert!(p50 < std::time::Duration::from_millis(100), "p50={p50:?}");
    run.abort();
    drop(run.await);
}

fn matching_event(list: &Value, reason: &str) -> Option<Value> {
    list.get("items")?
        .as_array()?
        .iter()
        .find(|event| event.pointer("/reason") == Some(&json!(reason)))
        .cloned()
}

/// # Panics
/// Panics when the expected scheduler Event is not observed before the deadline.
async fn wait_event(s: &Server, pod_name: &str, reason: &str) -> Value {
    let path =
        format!("/api/v1/namespaces/default/events?fieldSelector=involvedObject.name%3D{pod_name}");
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let (code, list) = s.json(s.admin(), "GET", &path, json!({})).await;
        assert_eq!(code, 200, "{list}");
        if let Some(event) = matching_event(&list, reason) {
            return event;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "event {reason} for {pod_name} not observed: {list}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

/// # Panics
/// Panics when a scheduler Event envelope diverges from the contract.
fn assert_scheduler_envelope(event: &Value, event_type: &str, reason: &str, message_part: &str) {
    assert_eq!(
        event.pointer("/apiVersion"),
        Some(&json!("v1")),
        "apiVersion"
    );
    assert_eq!(event.pointer("/kind"), Some(&json!("Event")), "kind");
    assert_eq!(event.pointer("/type"), Some(&json!(event_type)), "type");
    assert_eq!(event.pointer("/reason"), Some(&json!(reason)), "reason");
    let reporting = event.pointer("/reportingComponent");
    assert_eq!(
        reporting,
        Some(&json!("h3s-scheduler")),
        "reportingComponent"
    );
    let source = event.pointer("/source/component");
    assert_eq!(source, Some(&json!("h3s-scheduler")), "source.component");
    let first = event.pointer("/firstTimestamp").and_then(Value::as_str);
    assert!(
        first.is_some_and(|v| !v.is_empty()),
        "firstTimestamp populated"
    );
    let last = event.pointer("/lastTimestamp").and_then(Value::as_str);
    assert!(
        last.is_some_and(|v| !v.is_empty()),
        "lastTimestamp populated"
    );
    let message = event
        .pointer("/message")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(message.contains(message_part), "message {message:?}");
}

/// # Panics
/// Panics when a scheduler Event involvedObject diverges from the contract.
fn assert_scheduler_involved(event: &Value, name: &str, uid: &Value) {
    let api_version = event.pointer("/involvedObject/apiVersion");
    assert_eq!(api_version, Some(&json!("v1")), "involved apiVersion");
    let kind = event.pointer("/involvedObject/kind");
    assert_eq!(kind, Some(&json!("Pod")), "involved kind");
    let involved_name = event.pointer("/involvedObject/name");
    assert_eq!(involved_name, Some(&json!(name)), "involved name");
    let namespace = event.pointer("/involvedObject/namespace");
    assert_eq!(namespace, Some(&json!("default")), "involved namespace");
    let involved_uid = event.pointer("/involvedObject/uid");
    assert_eq!(involved_uid, Some(uid), "involved uid");
}

/// # Panics
/// Panics when the fixture server or Scheduled event assertion fails.
#[tokio::test]
async fn scheduler_emits_scheduled_event_for_bound_pod() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    node(&s).await;
    let created = pod(&s, "event-bound", json!({"nodeSelector":{"zone":"a"}})).await;
    let c = client(&s).await;
    assert_eq!(
        h3s_scheduler::reconcile_once(c).await.unwrap(),
        1,
        "one pod bound"
    );
    let event = wait_event(&s, "event-bound", "Scheduled").await;
    let uid = created
        .pointer("/metadata/uid")
        .cloned()
        .unwrap_or(Value::Null);
    assert_scheduler_envelope(&event, "Normal", "Scheduled", "Successfully assigned");
    assert_scheduler_involved(&event, "event-bound", &uid);
}

/// # Panics
/// Panics when the fixture server or FailedScheduling event assertion fails.
#[tokio::test]
async fn scheduler_emits_failed_scheduling_event_for_unschedulable_pod() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    node(&s).await;
    let created = pod(
        &s,
        "event-unschedulable",
        json!({"nodeSelector":{"zone":"missing"}}),
    )
    .await;
    let c = client(&s).await;
    assert_eq!(
        h3s_scheduler::reconcile_once(c).await.unwrap(),
        0,
        "no pod bound"
    );
    let event = wait_event(&s, "event-unschedulable", "FailedScheduling").await;
    let uid = created
        .pointer("/metadata/uid")
        .cloned()
        .unwrap_or(Value::Null);
    assert_scheduler_envelope(&event, "Warning", "FailedScheduling", "Unschedulable");
    assert_scheduler_involved(&event, "event-unschedulable", &uid);
}
