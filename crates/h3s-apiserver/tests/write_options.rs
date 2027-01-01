//! Write-only request options and codecs, driven through the shipped API.
mod common;
use common::Server;
use http_body_util::BodyExt;
use serde_json::{json, Value};

/// A PATCH with an explicit content type, so the apply verb is exercised the
/// way a client that speaks it would.
async fn patch_as(s: &Server, path: &str, content_type: &str, value: Value) -> (u16, Value) {
    let response = s
        .raw(
            s.admin(),
            "PATCH",
            path,
            value,
            &[("Content-Type", content_type)],
        )
        .await;
    let code = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (code, serde_json::from_slice(&bytes).unwrap())
}

fn nulls(value: &Value, path: &str, found: &mut Vec<String>) {
    match value {
        Value::Null => found.push(path.to_owned()),
        Value::Object(map) => {
            for (k, v) in map {
                nulls(v, &format!("{path}/{k}"), found);
            }
        }
        Value::Array(items) => {
            for (i, v) in items.iter().enumerate() {
                nulls(v, &format!("{path}/{i}"), found);
            }
        }
        _ => {}
    }
}
fn assert_canonical(value: &Value) {
    let mut found = Vec::new();
    nulls(value, "", &mut found);
    assert!(found.is_empty(), "null members {found:?} in {value}");
}

/// # Panics
/// Panics when the fixture create request fails.
async fn create_ok(s: &Server, path: &str, body: Value) -> Value {
    let (code, created) = s.json(s.admin(), "POST", path, body).await;
    assert_eq!(code, 201, "{created}");
    created
}

fn configmap(name: &str, value: &str) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": name},
        "data": {"value": value}
    })
}

/// # Panics
/// Panics when the collection GET fails or lacks a resourceVersion.
async fn list_revision(s: &Server, path: &str) -> Value {
    let (code, body) = s.json(s.admin(), "GET", path, json!({})).await;
    assert_eq!(code, 200, "{body}");
    body.pointer("/metadata/resourceVersion")
        .cloned()
        .unwrap_or(Value::Null)
}

/// # Panics
/// Panics when dry-run create changes persisted state.
#[tokio::test]
async fn dry_run_create_leaves_store_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let list = "/api/v1/namespaces/team-a/configmaps";
    let before = list_revision(&s, list).await;
    let (code, created) = s
        .json(
            s.admin(),
            "POST",
            &format!("{list}?dryRun=All"),
            configmap("other", "x"),
        )
        .await;
    assert_eq!(code, 201, "{created}");
    assert_eq!(
        created.pointer("/metadata/name"),
        Some(&json!("other")),
        "create name"
    );
    assert_eq!(
        created.pointer("/data/value"),
        Some(&json!("x")),
        "create data"
    );
    let (code, missing) = s
        .json(s.admin(), "GET", &format!("{list}/other"), json!({}))
        .await;
    assert_eq!(code, 404, "{missing}");
    assert_eq!(list_revision(&s, list).await, before, "revision unchanged");
}

/// # Panics
/// Panics when dry-run update or patch changes persisted state.
#[tokio::test]
async fn dry_run_update_and_patch_leave_store_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let original = s.configmap("settings", "one").await;
    let list = "/api/v1/namespaces/team-a/configmaps";
    let path = "/api/v1/namespaces/team-a/configmaps/settings";
    let before = list_revision(&s, list).await;
    let mut update = original.clone();
    if let Some(value) = update.pointer_mut("/data/value") {
        *value = json!("two");
    }
    let (code, updated) = s
        .json(s.admin(), "PUT", &format!("{path}?dryRun=All"), update)
        .await;
    assert_eq!(code, 200, "{updated}");
    assert_eq!(
        updated.pointer("/data/value"),
        Some(&json!("two")),
        "update data"
    );
    let (code, patched) = s
        .patch(
            s.admin(),
            &format!("{path}?dryRun=All"),
            "application/merge-patch+json",
            json!({"data":{"value":"three"}}),
        )
        .await;
    assert_eq!(code, 200, "{patched}");
    assert_eq!(
        patched.pointer("/data/value"),
        Some(&json!("three")),
        "patch data"
    );
    assert_eq!(list_revision(&s, list).await, before, "revision unchanged");
    let (_, stored) = s.json(s.admin(), "GET", path, json!({})).await;
    assert_eq!(stored, original, "stored object unchanged");
}

/// # Panics
/// Panics when dry-run named delete mutates persisted objects.
#[tokio::test]
async fn dry_run_delete_leaves_store_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let list = "/api/v1/namespaces/team-a/configmaps";
    let body =
        json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"a"},"data":{"value":"v"}});
    let _created = create_ok(&s, list, body).await;
    let before = list_revision(&s, list).await;
    let path = format!("{list}/a");
    let (code, deleted) = s
        .json(
            s.admin(),
            "DELETE",
            &format!("{path}?dryRun=All"),
            json!({}),
        )
        .await;
    assert_eq!(code, 200, "{deleted}");
    assert_eq!(
        deleted.pointer("/kind"),
        Some(&json!("Status")),
        "status kind"
    );
    let (code, kept) = s.json(s.admin(), "GET", &path, json!({})).await;
    assert_eq!(code, 200, "{kept}");
    assert_eq!(list_revision(&s, list).await, before, "revision unchanged");
}

/// # Panics
/// Panics when dry-run deletecollection mutates persisted objects.
#[tokio::test]
async fn dry_run_deletecollection_leaves_store_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let list = "/api/v1/namespaces/team-a/configmaps";
    for (name, group) in [("a", "drop"), ("b", "drop"), ("c", "keep")] {
        let body = json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":name,"labels":{"group":group}},"data":{"value":"v"}});
        let _created = create_ok(&s, list, body).await;
    }
    let before = list_revision(&s, list).await;
    let collection = format!("{list}?labelSelector=group%3Ddrop&dryRun=All");
    let (code, deleted) = s.json(s.admin(), "DELETE", &collection, json!({})).await;
    assert_eq!(code, 200, "{deleted}");
    assert_eq!(
        deleted.pointer("/kind"),
        Some(&json!("ConfigMapList")),
        "list kind"
    );
    let names: Vec<_> = deleted
        .get("items")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .filter_map(|item| item.pointer("/metadata/name")?.as_str())
        .collect();
    assert_eq!(names, vec!["a", "b"], "collection items");
    for name in ["a", "b", "c"] {
        let item = format!("{list}/{name}");
        let (code, kept) = s.json(s.admin(), "GET", &item, json!({})).await;
        assert_eq!(code, 200, "{name}: {kept}");
    }
    assert_eq!(list_revision(&s, list).await, before, "revision unchanged");
}

/// # Panics
/// Panics when dry-run Service create consumes or corrupts the ClusterIP ledger.
#[tokio::test]
async fn dry_run_service_create_does_not_reserve_cluster_ip() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let services = "/api/v1/namespaces/team-a/services";
    let dry = json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"dry"},"spec":{"ports":[{"port":80}]}});
    let (code, created) = s
        .json(s.admin(), "POST", &format!("{services}?dryRun=All"), dry)
        .await;
    assert_eq!(code, 201, "{created}");
    let ip = created
        .pointer("/spec/clusterIP")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(!ip.is_empty(), "would-be clusterIP assigned: {created}");
    let (_, page) = s.json(s.admin(), "GET", services, json!({})).await;
    let count = page
        .get("items")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    assert_eq!(count, 0, "no Service persisted: {page}");
    let real = json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"real"},"spec":{"ports":[{"port":80}]}});
    let (code, stored) = s.json(s.admin(), "POST", services, real).await;
    assert_eq!(code, 201, "{stored}");
    assert_eq!(
        stored.pointer("/spec/clusterIP").and_then(Value::as_str),
        Some(ip),
        "ledger did not reserve dry-run IP"
    );
}

/// # Panics
/// Panics when invalid dryRun values or invalid objects are accepted.
#[tokio::test]
async fn dry_run_rejects_invalid_value_and_invalid_objects() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let list = "/api/v1/namespaces/team-a/configmaps";
    let before = list_revision(&s, list).await;
    let (code, failure) = s
        .json(
            s.admin(),
            "POST",
            &format!("{list}?dryRun=Invalid"),
            configmap("valid", "x"),
        )
        .await;
    assert_eq!(code, 400, "{failure}");
    assert_eq!(
        failure.pointer("/reason"),
        Some(&json!("BadRequest")),
        "reason"
    );
    let invalid = json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"Bad"},"data":{"value":"x"}});
    let (code, failure) = s
        .json(s.admin(), "POST", &format!("{list}?dryRun=All"), invalid)
        .await;
    assert!(code == 400 || code == 422, "{failure}");
    assert_eq!(
        s.json(s.admin(), "GET", &format!("{list}/valid"), json!({}))
            .await
            .0,
        404,
        "invalid option did not write"
    );
    assert_eq!(list_revision(&s, list).await, before, "revision unchanged");
}

/// # Panics
/// Panics when an empty dryRun value is rejected.
#[tokio::test]
async fn dry_run_accepts_empty_value() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let list = "/api/v1/namespaces/team-a/configmaps";
    let (code, created) = s
        .json(
            s.admin(),
            "POST",
            &format!("{list}?dryRun="),
            configmap("empty", "x"),
        )
        .await;
    assert_eq!(code, 201, "{created}");
    let (code, stored) = s
        .json(s.admin(), "GET", &format!("{list}/empty"), json!({}))
        .await;
    assert_eq!(code, 200, "{stored}");
}

/// # Panics
/// Panics when dry-run status patch mutates the stored Service.
#[tokio::test]
async fn dry_run_status_patch_leaves_store_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/services";
    let service = json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"svc"},"spec":{"ports":[{"port":80}]}});
    let original = create_ok(&s, base, service).await;
    let path = format!("{base}/svc/status?dryRun=All");
    let (code, patched) = s
        .patch(
            s.admin(),
            &path,
            "application/merge-patch+json",
            json!({"status":{"loadBalancer":{"ingress":[{"ip":"203.0.113.9"}]}}}),
        )
        .await;
    assert_eq!(code, 200, "{patched}");
    assert_eq!(
        patched.pointer("/status/loadBalancer/ingress/0/ip"),
        Some(&json!("203.0.113.9")),
        "status would-be value"
    );
    let (_, stored) = s
        .json(s.admin(), "GET", &format!("{base}/svc"), json!({}))
        .await;
    assert_eq!(stored, original, "stored Service unchanged");
}

#[tokio::test]
async fn patch_media_types_list_codecs_and_apply_is_a_separate_unimplemented_verb() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let original = s.configmap("settings", "one").await;
    let path = "/api/v1/namespaces/team-a/configmaps/settings";
    // The apply exercise uses its own object, so the rest of this test still
    // describes the object it created above.
    let s2 = s.json(s.admin(), "POST", "/api/v1/namespaces/team-a/configmaps", json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"applied"},"data":{"value":"one"}})).await;
    assert_eq!(s2.0, 201, "{s2:?}");
    let apply_path = "/api/v1/namespaces/team-a/configmaps/applied";
    let apply = json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"applied"},"data":{"value":"two"}});
    // Server-side apply is a real verb now: it refuses a body it cannot decode
    // rather than guessing at it, it needs the manager that owns what it
    // writes, and with one it merges and records ownership.
    let (code, failure) = patch_as(
        &s,
        apply_path,
        "application/apply-patch+yaml",
        apply.clone(),
    )
    .await;
    assert_eq!(code, 415, "{failure}");
    let (code, failure) = patch_as(
        &s,
        apply_path,
        "application/apply-patch+json",
        apply.clone(),
    )
    .await;
    assert_eq!(code, 400, "{failure}");
    assert_eq!(failure["reason"], "BadRequest", "{failure}");
    let (code, owned) = patch_as(
        &s,
        &format!("{apply_path}?fieldManager=tests"),
        "application/apply-patch+json",
        apply.clone(),
    )
    .await;
    assert_eq!(code, 200, "{owned}");
    assert_eq!(owned["data"]["value"], "two");
    assert_eq!(owned["metadata"]["managedFields"][0]["manager"], "tests");
    assert_eq!(owned["metadata"]["managedFields"][0]["operation"], "Apply");
    let (code, failure) = s
        .patch(
            s.admin(),
            path,
            "application/example+json",
            json!({"data":{"value":"two"}}),
        )
        .await;
    assert_eq!(code, 415, "{failure}");
    let message = failure["message"].as_str().unwrap();
    for codec in [
        "application/json-patch+json",
        "application/merge-patch+json",
        "application/strategic-merge-patch+json",
    ] {
        assert!(message.contains(codec), "{message}");
    }
    assert!(!message.contains("apply"), "{message}");
    assert_eq!(s.json(s.admin(), "GET", path, json!({})).await.1, original);
}

#[tokio::test]
async fn objects_are_normalized_once_and_stored_without_nulls() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    // No initContainers, ports or volumes: the strategy must not leave them
    // behind as null now that nothing re-normalizes after it.
    let pod = json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"web"},"spec":{"automountServiceAccountToken":false,"securityContext":{"runAsNonRoot":true,"runAsUser":65534,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"web","image":"example.invalid/web:v1","securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}});
    let (code, created) = s
        .json(s.admin(), "POST", "/api/v1/namespaces/default/pods", pod)
        .await;
    assert_eq!(code, 201, "{created}");
    assert_canonical(&created);
    assert!(created["spec"].get("initContainers").is_none());
    assert!(created["spec"]["containers"][0].get("ports").is_none());
    // Image updates compare the new spec with the stored one; a canonical
    // store is what keeps that comparison honest.
    let mut updated = created.clone();
    updated["spec"]["containers"][0]["image"] = "example.invalid/web:v2".into();
    let (code, updated) = s
        .json(
            s.admin(),
            "PUT",
            "/api/v1/namespaces/default/pods/web",
            updated,
        )
        .await;
    assert_eq!(code, 200, "{updated}");
    assert_canonical(&updated);
    assert_eq!(
        updated["spec"]["containers"][0]["image"],
        "example.invalid/web:v2"
    );
    // ServiceAccount admission runs after the strategy and must leave the
    // spec canonical too; it never projects a token.
    let projected = json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"projected"},"spec":{"securityContext":{"runAsNonRoot":true,"runAsUser":65534,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"web","image":"example.invalid/web:v1","securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}});
    let (code, projected) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/default/pods",
            projected,
        )
        .await;
    assert_eq!(code, 201, "{projected}");
    assert_canonical(&projected);
    assert!(projected["spec"].get("volumes").is_none(), "{projected}");
    let (code, patched) = s
        .patch(
            s.admin(),
            "/api/v1/namespaces/default/pods/projected",
            "application/json-patch+json",
            json!([{"op":"replace","path":"/spec/containers/0/image","value":"example.invalid/web:v2"}]),
        )
        .await;
    assert_eq!(code, 200, "{patched}");
    assert_canonical(&patched);
    // A typed-invalid body is still refused at decode.
    let (code, failure) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/default/configmaps",
            json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"bad"},"data":{"value":42}}),
        )
        .await;
    assert_eq!(code, 422, "{failure}");
    // Namespace status updates copy an absent spec as absent, not null.
    s.namespace("team-a").await;
    let (_, mut ns) = s
        .json(s.admin(), "GET", "/api/v1/namespaces/team-a", json!({}))
        .await;
    assert!(ns.get("spec").is_none(), "{ns}");
    ns["status"]["phase"] = "Active".into();
    let (code, ns) = s
        .json(s.admin(), "PUT", "/api/v1/namespaces/team-a/status", ns)
        .await;
    assert_eq!(code, 200, "{ns}");
    assert_canonical(&ns);
    assert!(ns.get("spec").is_none(), "{ns}");
}

/// # Panics
/// Panics when dry-run binding mutates the Pod or returns the wrong status.
#[tokio::test]
async fn dry_run_binding_leaves_pod_unbound() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let _node = create_ok(
        &s,
        "/api/v1/nodes",
        json!({"apiVersion":"v1","kind":"Node","metadata":{"name":"worker"}}),
    )
    .await;
    let pod = json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"web"},"spec":{"automountServiceAccountToken":false,"securityContext":{"runAsNonRoot":true,"runAsUser":65534,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"web","image":"example.invalid/web:v1","securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}});
    let _created = create_ok(&s, "/api/v1/namespaces/default/pods", pod).await;
    let binding = json!({"apiVersion":"v1","kind":"Binding","metadata":{"name":"web"},"target":{"apiVersion":"v1","kind":"Node","name":"worker"}});
    let path = "/api/v1/namespaces/default/pods/web/binding?dryRun=All";
    let (code, response) = s.json(s.admin(), "POST", path, binding).await;
    assert_eq!(code, 201, "{response}");
    let (_, read) = s
        .json(
            s.admin(),
            "GET",
            "/api/v1/namespaces/default/pods/web",
            json!({}),
        )
        .await;
    assert!(
        read.pointer("/spec/nodeName").is_none_or(Value::is_null),
        "pod remains unbound: {read}"
    );
}

/// # Panics
/// Panics when dry-run Node CIDR validation or ledger suppression fails.
#[tokio::test]
async fn dry_run_node_cidr_validates_without_writing_ledger() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start_with_node_cidrs(dir.path(), "10.42.0.0/16", 24).await;
    let invalid = json!({"apiVersion":"v1","kind":"Node","metadata":{"name":"bad-node"},"spec":{"podCIDR":"10.42.0.0/24","podCIDRs":["10.42.1.0/24"]}});
    let (code, failure) = s
        .json(s.admin(), "POST", "/api/v1/nodes?dryRun=All", invalid)
        .await;
    assert_eq!(code, 422, "{failure}");
    let (code, missing) = s
        .json(s.admin(), "GET", "/api/v1/nodes/bad-node", json!({}))
        .await;
    assert_eq!(code, 404, "{missing}");
    let valid = json!({"apiVersion":"v1","kind":"Node","metadata":{"name":"good-node"},"spec":{"podCIDR":"10.42.0.0/24","podCIDRs":["10.42.0.0/24"]}});
    let (code, dry) = s
        .json(s.admin(), "POST", "/api/v1/nodes?dryRun=All", valid.clone())
        .await;
    assert_eq!(code, 201, "{dry}");
    let (code, real) = s.json(s.admin(), "POST", "/api/v1/nodes", valid).await;
    assert_eq!(code, 201, "{real}");
    let dup = json!({"apiVersion":"v1","kind":"Node","metadata":{"name":"dup-node"},"spec":{"podCIDR":"10.42.0.0/24","podCIDRs":["10.42.0.0/24"]}});
    let (code, duplicate) = s.json(s.admin(), "POST", "/api/v1/nodes", dup).await;
    assert_eq!(code, 422, "{duplicate}");
}

/// # Panics
/// Panics when a dry-run scale update changes the stored workload.
#[tokio::test]
async fn dry_run_scale_patch_leaves_store_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let collection = "/apis/apps/v1/namespaces/team-a/statefulsets";
    let sts = json!({"apiVersion":"apps/v1","kind":"StatefulSet","metadata":{"name":"db"},"spec":{"serviceName":"db","replicas":1,"selector":{"matchLabels":{"app":"db"}},"template":{"metadata":{"labels":{"app":"db"}},"spec":{"securityContext":{"runAsNonRoot":true,"runAsUser":65534,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"db","image":"example.invalid/db:v1","securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}}}});
    let _created = create_ok(&s, collection, sts).await;
    let scale = "/apis/apps/v1/namespaces/team-a/statefulsets/db/scale";
    let (code, patched) = s
        .patch(
            s.admin(),
            &format!("{scale}?dryRun=All"),
            "application/merge-patch+json",
            json!({"spec":{"replicas":3}}),
        )
        .await;
    assert_eq!(code, 200, "{patched}");
    assert_eq!(
        patched.pointer("/spec/replicas"),
        Some(&json!(3)),
        "would-be replicas"
    );
    let (code, stored) = s.json(s.admin(), "GET", scale, json!({})).await;
    assert_eq!(code, 200, "{stored}");
    assert_eq!(
        stored.pointer("/spec/replicas"),
        Some(&json!(1)),
        "stored replicas unchanged"
    );
}

/// # Panics
/// Panics when empty Secret or ConfigMap keys are accepted or valid keys rejected.
#[tokio::test]
async fn secret_rejects_empty_data_and_string_data_keys() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let secrets = "/api/v1/namespaces/team-a/secrets";
    let bad_data = json!({"apiVersion":"v1","kind":"Secret","metadata":{"name":"bad-data"},"data":{"":"eA=="}});
    let (code, body) = s.json(s.admin(), "POST", secrets, bad_data).await;
    assert_eq!(code, 422, "{body}");
    assert_eq!(body.pointer("/reason"), Some(&json!("Invalid")), "reason");
    let bad_string = json!({"apiVersion":"v1","kind":"Secret","metadata":{"name":"bad-string"},"stringData":{"":"x"}});
    let (code, body) = s.json(s.admin(), "POST", secrets, bad_string).await;
    assert_eq!(code, 422, "{body}");
    assert_eq!(body.pointer("/reason"), Some(&json!("Invalid")), "reason");
    let good =
        json!({"apiVersion":"v1","kind":"Secret","metadata":{"name":"good"},"data":{"key":"eA=="}});
    let (code, body) = s.json(s.admin(), "POST", secrets, good).await;
    assert_eq!(code, 201, "{body}");
    let cm =
        json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"bad-cm"},"data":{"":"x"}});
    let (code, body) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/team-a/configmaps",
            cm,
        )
        .await;
    assert_eq!(code, 422, "{body}");
    assert_eq!(
        body.pointer("/reason"),
        Some(&json!("Invalid")),
        "cm reason"
    );
}
