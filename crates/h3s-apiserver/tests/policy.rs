//! Policy/v1 PodDisruptionBudget API integration tests.
mod common;
use common::Server;
use http_body_util::BodyExt;
use prost::Message;
use prost_reflect::{DescriptorPool, DynamicMessage, Value as Pb};
use serde_json::{json, Value};

const COLLECTION: &str = "/apis/policy/v1/namespaces/pdb-ns/poddisruptionbudgets";
const TABLE_V1: &str = "application/json;as=Table;v=v1;g=meta.k8s.io";

fn pdb(name: &str, spec: Value) -> Value {
    let mut body = json!({
        "apiVersion": "policy/v1",
        "kind": "PodDisruptionBudget",
        "metadata": {"name": name, "namespace": "pdb-ns"}
    });
    if let Some(object) = body.as_object_mut() {
        object.insert("spec".into(), spec);
    }
    body
}

fn labeled_pdb(name: &str, app: &str) -> Value {
    let mut body = pdb(name, json!({"minAvailable": 1}));
    if let Some(meta) = body.pointer_mut("/metadata").and_then(Value::as_object_mut) {
        meta.insert("labels".into(), json!({"app": app}));
    }
    body
}

fn pdb_update(name: &str, rv: &Value, spec: Value) -> Value {
    let mut body = json!({
        "apiVersion": "policy/v1",
        "kind": "PodDisruptionBudget",
        "metadata": {"name": name, "namespace": "pdb-ns", "resourceVersion": rv}
    });
    if let Some(object) = body.as_object_mut() {
        object.insert("spec".into(), spec);
    }
    body
}

fn status_body(name: &str, rv: &Value, status: Value) -> Value {
    let mut body = json!({
        "apiVersion": "policy/v1",
        "kind": "PodDisruptionBudget",
        "metadata": {"name": name, "namespace": "pdb-ns", "resourceVersion": rv}
    });
    if let Some(object) = body.as_object_mut() {
        object.insert("status".into(), status);
    }
    body
}

fn status(healthy: i64, allowed: i64) -> Value {
    json!({
        "currentHealthy": healthy,
        "desiredHealthy": 1,
        "disruptionsAllowed": allowed,
        "expectedPods": healthy
    })
}

fn condition(kind: &str, state: &str, reason: &str, message: &str) -> Value {
    json!({
        "type": kind,
        "status": state,
        "observedGeneration": 1,
        "lastTransitionTime": "2026-01-01T00:00:00Z",
        "reason": reason,
        "message": message
    })
}

fn rv(value: &Value) -> Value {
    value
        .pointer("/metadata/resourceVersion")
        .cloned()
        .unwrap_or(Value::Null)
}

async fn admin(s: &Server, method: &str, path: &str, body: Value) -> (u16, Value) {
    s.json(s.admin(), method, path, body).await
}

/// Creates a PodDisruptionBudget and asserts the 201 response.
///
/// # Panics
/// Panics when creating the fixture PDB does not return 201.
async fn create_pdb(s: &Server, body: Value) -> Value {
    let (code, created) = admin(s, "POST", COLLECTION, body).await;
    assert_eq!(code, 201, "create PodDisruptionBudget: {created}");
    created
}

async fn put_status(s: &Server, name: &str, body: Value) -> (u16, Value) {
    let path = format!("{COLLECTION}/{name}/status");
    admin(s, "PUT", &path, body).await
}

async fn get_table(s: &Server, path: &str) -> (u16, Value) {
    let response = s
        .raw(s.admin(), "GET", path, json!({}), &[("accept", TABLE_V1)])
        .await;
    let code = response.status().as_u16();
    let Ok(bytes) = response.into_body().collect().await else {
        return (code, Value::Null);
    };
    (
        code,
        serde_json::from_slice(&bytes.to_bytes()).unwrap_or(Value::Null),
    )
}

async fn apply_pdb(s: &Server, name: &str, spec: Value) -> (u16, Value) {
    let path = format!("{COLLECTION}/{name}?fieldManager=pdb-test");
    let response = s
        .raw(
            s.admin(),
            "PATCH",
            &path,
            pdb(name, spec),
            &[("Content-Type", "application/apply-patch+json")],
        )
        .await;
    let code = response.status().as_u16();
    let Ok(bytes) = response.into_body().collect().await else {
        return (code, Value::Null);
    };
    (
        code,
        serde_json::from_slice(&bytes.to_bytes()).unwrap_or(Value::Null),
    )
}

async fn post_protobuf(s: &Server, body: Vec<u8>) -> (u16, Value) {
    let response = s
        .raw_bytes(
            s.admin(),
            "POST",
            COLLECTION,
            body,
            &[("Content-Type", "application/vnd.kubernetes.protobuf")],
        )
        .await;
    let code = response.status().as_u16();
    let Ok(bytes) = response.into_body().collect().await else {
        return (code, Value::Null);
    };
    (
        code,
        serde_json::from_slice(&bytes.to_bytes()).unwrap_or(Value::Null),
    )
}

fn find_resource<'a>(doc: &'a Value, name: &str) -> &'a Value {
    doc.get("resources")
        .and_then(Value::as_array)
        .and_then(|list| {
            list.iter()
                .find(|entry| entry.pointer("/name").and_then(Value::as_str) == Some(name))
        })
        .unwrap_or(&Value::Null)
}

/// Creates a PDB with one DisruptionAllowed condition through `/status`.
///
/// # Panics
/// Panics when creating the fixture PDB or updating its status fails.
async fn seed_pdb_with_condition(s: &Server, state: &str, reason: &str, message: &str) -> Value {
    let created = create_pdb(s, pdb("api", json!({"minAvailable": 1}))).await;
    let mut initial = status(1, 0);
    if let Some(object) = initial.as_object_mut() {
        let cond = condition("DisruptionAllowed", state, reason, message);
        object.insert("conditions".into(), json!([cond]));
    }
    let body = status_body("api", &rv(&created), initial);
    let (code, updated) = put_status(s, "api", body).await;
    assert_eq!(code, 200, "{updated}");
    updated
}

/// # Panics
/// Panics when policy/v1 discovery omits the PDB resource or its verbs.
#[tokio::test]
async fn policy_v1_discovery_exposes_pdb_resource_and_verbs() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let (code, doc) = admin(&s, "GET", "/apis/policy/v1", json!({})).await;
    assert_eq!(code, 200, "{doc}");
    assert_eq!(
        doc.pointer("/groupVersion"),
        Some(&json!("policy/v1")),
        "groupVersion"
    );
    let pdb = find_resource(&doc, "poddisruptionbudgets");
    assert_eq!(
        pdb.pointer("/kind"),
        Some(&json!("PodDisruptionBudget")),
        "kind"
    );
    assert_eq!(pdb.pointer("/namespaced"), Some(&json!(true)), "namespaced");
    assert_eq!(
        pdb.pointer("/shortNames"),
        Some(&json!(["pdb"])),
        "shortNames"
    );
    let verbs = pdb
        .pointer("/verbs")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let expected = "get list watch create update patch delete deletecollection";
    for verb in expected.split_whitespace() {
        assert!(verbs.contains(&json!(verb)), "missing {verb}: {pdb}");
    }
}

/// # Panics
/// Panics when policy/v1 discovery omits the PDB status subresource.
#[tokio::test]
async fn policy_v1_discovery_exposes_pdb_status_subresource() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let (code, doc) = admin(&s, "GET", "/apis/policy/v1", json!({})).await;
    assert_eq!(code, 200, "{doc}");
    let status = find_resource(&doc, "poddisruptionbudgets/status");
    assert_eq!(
        status.pointer("/verbs"),
        Some(&json!(["get", "update", "patch"])),
        "status subresource verbs"
    );
}

/// # Panics
/// Panics when the `/apis` policy group does not prefer v1.
#[tokio::test]
async fn policy_group_discovery_prefers_v1() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let (code, apis) = admin(&s, "GET", "/apis", json!({})).await;
    assert_eq!(code, 200, "{apis}");
    let groups = apis
        .pointer("/groups")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let policy = groups
        .iter()
        .find(|group| group.pointer("/name") == Some(&json!("policy")))
        .unwrap_or(&Value::Null);
    assert_eq!(
        policy.pointer("/preferredVersion/groupVersion"),
        Some(&json!("policy/v1")),
        "preferred groupVersion"
    );
    assert_eq!(
        policy.pointer("/preferredVersion/version"),
        Some(&json!("v1")),
        "preferred version"
    );
    let (code, group) = admin(&s, "GET", "/apis/policy", json!({})).await;
    assert_eq!(code, 200, "{group}");
    assert_eq!(
        group.pointer("/kind"),
        Some(&json!("APIGroup")),
        "group kind"
    );
}

/// # Panics
/// Panics when PDB server-side apply create or update differs.
#[tokio::test]
async fn pdb_server_side_apply_creates_and_updates_spec() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("pdb-ns").await;
    let (code, created) = apply_pdb(&s, "web", json!({"minAvailable": 1})).await;
    assert_eq!(code, 201, "{created}");
    assert_eq!(
        created.pointer("/spec/minAvailable"),
        Some(&json!(1)),
        "applied minAvailable"
    );
    assert_eq!(
        created.pointer("/metadata/generation"),
        Some(&json!(1)),
        "create generation"
    );
    assert_eq!(
        created.pointer("/status/currentHealthy"),
        Some(&json!(0)),
        "default status"
    );
    let (code, updated) = apply_pdb(&s, "web", json!({"minAvailable": 2})).await;
    assert_eq!(code, 200, "{updated}");
    assert_eq!(
        updated.pointer("/spec/minAvailable"),
        Some(&json!(2)),
        "updated minAvailable"
    );
    assert_eq!(
        updated.pointer("/metadata/generation"),
        Some(&json!(2)),
        "update generation"
    );
}

/// # Panics
/// Panics when PDB create defaults or status update generation differs.
#[tokio::test]
async fn pdb_create_defaults_and_status_update_keeps_generation() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("pdb-ns").await;
    let spec = json!({"minAvailable": 2, "selector": {"matchLabels": {"app": "web"}}});
    let created = create_pdb(&s, pdb("web", spec)).await;
    assert_eq!(
        created.pointer("/metadata/generation"),
        Some(&json!(1)),
        "initial generation"
    );
    assert_eq!(
        created.pointer("/status/currentHealthy"),
        Some(&json!(0)),
        "default status counters"
    );
    let (code, updated) =
        put_status(&s, "web", status_body("web", &rv(&created), status(3, 1))).await;
    assert_eq!(code, 200, "{updated}");
    assert_eq!(
        updated.pointer("/spec/minAvailable"),
        Some(&json!(2)),
        "status write keeps spec"
    );
    assert_eq!(
        updated.pointer("/metadata/generation"),
        Some(&json!(1)),
        "status write keeps generation"
    );
    assert_eq!(
        updated.pointer("/status/currentHealthy"),
        Some(&json!(3)),
        "status counters updated"
    );
}

/// # Panics
/// Panics when PDB spec update generation or status preservation differs.
#[tokio::test]
async fn pdb_spec_update_increments_generation_and_preserves_status() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("pdb-ns").await;
    let created = create_pdb(&s, pdb("web", json!({"minAvailable": 2}))).await;
    let (code, updated) =
        put_status(&s, "web", status_body("web", &rv(&created), status(3, 1))).await;
    assert_eq!(code, 200, "{updated}");
    let path = format!("{COLLECTION}/web");
    let body = pdb_update("web", &rv(&updated), json!({"minAvailable": 3}));
    let (code, replaced) = admin(&s, "PUT", &path, body).await;
    assert_eq!(code, 200, "{replaced}");
    assert_eq!(
        replaced.pointer("/metadata/generation"),
        Some(&json!(2)),
        "spec change increments generation"
    );
    assert_eq!(
        replaced.pointer("/status/currentHealthy"),
        Some(&json!(3)),
        "spec write preserves status"
    );
    assert_eq!(
        replaced.pointer("/spec/minAvailable"),
        Some(&json!(3)),
        "spec updated"
    );
}

/// # Panics
/// Panics when a PDB status merge patch drops spec or existing conditions.
#[tokio::test]
async fn pdb_status_merge_patch_preserves_spec_and_conditions() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("pdb-ns").await;
    let created = create_pdb(&s, pdb("api", json!({"minAvailable": 1}))).await;
    let mut full = status(2, 1);
    if let Some(object) = full.as_object_mut() {
        let cond = condition("DisruptionAllowed", "True", "SufficientPods", "enough pods");
        object.insert("conditions".into(), json!([cond]));
    }
    let (code, updated) = put_status(&s, "api", status_body("api", &rv(&created), full)).await;
    assert_eq!(code, 200, "{updated}");
    let path = format!("{COLLECTION}/api/status");
    let (code, patched) = s
        .patch(
            s.admin(),
            &path,
            "application/merge-patch+json",
            json!({"status": status(4, 2)}),
        )
        .await;
    assert_eq!(code, 200, "{patched}");
    assert_eq!(
        patched.pointer("/status/currentHealthy"),
        Some(&json!(4)),
        "patched counter"
    );
    assert_eq!(
        patched.pointer("/status/conditions/0/type"),
        Some(&json!("DisruptionAllowed")),
        "merge patch keeps conditions"
    );
    assert_eq!(
        patched.pointer("/spec/minAvailable"),
        Some(&json!(1)),
        "merge patch keeps spec"
    );
}

/// # Panics
/// Panics when negative counters or malformed conditions are accepted.
#[tokio::test]
async fn pdb_status_rejects_negative_counts_and_bad_conditions() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("pdb-ns").await;
    let created = create_pdb(&s, pdb("api", json!({"minAvailable": 1}))).await;
    let mut full = status(2, 1);
    if let Some(object) = full.as_object_mut() {
        object.insert("disruptionsAllowed".into(), json!(-1));
    }
    let (code, rejected) = put_status(&s, "api", status_body("api", &rv(&created), full)).await;
    assert_eq!(code, 422, "{rejected}");
    let mut bad = status(2, 1);
    if let Some(object) = bad.as_object_mut() {
        let cond = condition("DisruptionAllowed", "Maybe", "Bad", "bad");
        object.insert("conditions".into(), json!([cond]));
    }
    let (code, rejected) = put_status(&s, "api", status_body("api", &rv(&created), bad)).await;
    assert_eq!(code, 422, "{rejected}");
    let path = format!("{COLLECTION}/api/status");
    let (code, rejected) = s
        .patch(
            s.admin(),
            &path,
            "application/merge-patch+json",
            json!({"status": {"currentHealthy": -2}}),
        )
        .await;
    assert_eq!(code, 422, "{rejected}");
}

/// # Panics
/// Panics when strategic merge patch fails to merge PDB conditions by type.
#[tokio::test]
async fn pdb_strategic_merge_patch_merges_conditions_by_type() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("pdb-ns").await;
    seed_pdb_with_condition(&s, "False", "InsufficientPods", "need pods").await;
    let patch = json!({"status": {"conditions": [{
        "type": "DisruptionAllowed",
        "status": "True",
        "lastTransitionTime": "2026-01-02T00:00:00Z",
        "reason": "SufficientPods",
        "message": "enough pods"
    }]}});
    let path = format!("{COLLECTION}/api/status");
    let (code, merged) = s
        .patch(
            s.admin(),
            &path,
            "application/strategic-merge-patch+json",
            patch,
        )
        .await;
    assert_eq!(code, 200, "{merged}");
    assert_eq!(
        merged.pointer("/status/conditions/0/status"),
        Some(&json!("True")),
        "condition merged by type"
    );
    assert_eq!(
        merged.pointer("/status/conditions/0/observedGeneration"),
        Some(&json!(1)),
        "merged condition keeps existing fields"
    );
    assert_eq!(
        merged.pointer("/status/currentHealthy"),
        Some(&json!(1)),
        "condition patch keeps counters"
    );
}

/// # Panics
/// Panics when strategic merge patch fails to replace the PDB selector.
#[tokio::test]
async fn pdb_strategic_merge_patch_replaces_selector() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("pdb-ns").await;
    let spec = json!({
        "minAvailable": 1,
        "selector": {"matchLabels": {"app": "web", "tier": "frontend"}}
    });
    create_pdb(&s, pdb("web", spec)).await;
    let patch = json!({"spec": {
        "minAvailable": "50%",
        "selector": {"matchLabels": {"app": "api"}}
    }});
    let path = format!("{COLLECTION}/web");
    let (code, replaced) = s
        .patch(
            s.admin(),
            &path,
            "application/strategic-merge-patch+json",
            patch,
        )
        .await;
    assert_eq!(code, 200, "{replaced}");
    assert_eq!(
        replaced.pointer("/spec/selector"),
        Some(&json!({"matchLabels": {"app": "api"}})),
        "selector replaced"
    );
    assert_eq!(
        replaced.pointer("/spec/minAvailable"),
        Some(&json!("50%")),
        "budget updated"
    );
}

/// # Panics
/// Panics when PDB deletecollection ignores its label selector.
#[tokio::test]
async fn pdb_deletecollection_filters_by_label_selector() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("pdb-ns").await;
    create_pdb(&s, labeled_pdb("one", "one")).await;
    create_pdb(&s, labeled_pdb("two", "two")).await;
    let path = format!("{COLLECTION}?labelSelector=app%3Done");
    let (code, deleted) = admin(&s, "DELETE", &path, json!({})).await;
    assert_eq!(code, 200, "{deleted}");
    assert_eq!(
        deleted.pointer("/items/0/metadata/name"),
        Some(&json!("one")),
        "only matching PDB deleted"
    );
    let (code, gone) = admin(&s, "GET", &format!("{COLLECTION}/one"), json!({})).await;
    assert_eq!(code, 404, "{gone}");
    let (code, kept) = admin(&s, "GET", &format!("{COLLECTION}/two"), json!({})).await;
    assert_eq!(code, 200, "{kept}");
}

/// # Panics
/// Panics when invalid PDB specs are accepted or the nil-budget case is rejected.
#[tokio::test]
async fn pdb_validation_rejects_invalid_specs_with_422() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("pdb-ns").await;
    let created = create_pdb(&s, pdb("empty", json!({}))).await;
    assert_eq!(
        created.pointer("/status/currentHealthy"),
        Some(&json!(0)),
        "nil budgets accepted"
    );
    let invalid = [
        json!({"minAvailable": 1, "maxUnavailable": 1}),
        json!({"minAvailable": -1}),
        json!({"maxUnavailable": "101%"}),
        json!({"minAvailable": "50"}),
        json!({"selector": {"matchLabels": {"app": "bad value"}}}),
        json!({"selector": {"matchExpressions": [{"key": "app", "operator": "In"}]}}),
        json!({"selector": {"matchExpressions": [{"key": "app", "operator": "Bad"}]}}),
        json!({"unhealthyPodEvictionPolicy": "Sometimes"}),
    ];
    for (index, spec) in invalid.into_iter().enumerate() {
        let name = format!("bad-{index}");
        let (code, rejected) = admin(&s, "POST", COLLECTION, pdb(&name, spec)).await;
        assert_eq!(code, 422, "{name}: {rejected}");
        assert_eq!(
            rejected.pointer("/kind"),
            Some(&json!("Status")),
            "validation failure status"
        );
    }
}

/// # Panics
/// Panics when protobuf descriptor lookups fail while building the fixture.
fn protobuf_pdb() -> Option<Vec<u8>> {
    let pool =
        DescriptorPool::decode(include_bytes!("../proto/kubernetes-v1.34.bin").as_ref()).ok()?;
    let mut metadata = DynamicMessage::new(
        pool.get_message_by_name("k8s.io.apimachinery.pkg.apis.meta.v1.ObjectMeta")?,
    );
    metadata.set_field_by_name("name", Pb::String("protobuf-pdb".into()));
    metadata.set_field_by_name("namespace", Pb::String("pdb-ns".into()));
    let mut amount = DynamicMessage::new(
        pool.get_message_by_name("k8s.io.apimachinery.pkg.util.intstr.IntOrString")?,
    );
    amount.set_field_by_name("type", Pb::I64(1));
    amount.set_field_by_name("strVal", Pb::String("50%".into()));
    let mut spec = DynamicMessage::new(
        pool.get_message_by_name("k8s.io.api.policy.v1.PodDisruptionBudgetSpec")?,
    );
    spec.set_field_by_name("minAvailable", Pb::Message(amount));
    let mut object =
        DynamicMessage::new(pool.get_message_by_name("k8s.io.api.policy.v1.PodDisruptionBudget")?);
    object.set_field_by_name("metadata", Pb::Message(metadata));
    object.set_field_by_name("spec", Pb::Message(spec));
    let mut type_meta =
        DynamicMessage::new(pool.get_message_by_name("k8s.io.apimachinery.pkg.runtime.TypeMeta")?);
    type_meta.set_field_by_name("apiVersion", Pb::String("policy/v1".into()));
    type_meta.set_field_by_name("kind", Pb::String("PodDisruptionBudget".into()));
    let mut envelope =
        DynamicMessage::new(pool.get_message_by_name("k8s.io.apimachinery.pkg.runtime.Unknown")?);
    envelope.set_field_by_name("typeMeta", Pb::Message(type_meta));
    envelope.set_field_by_name("raw", Pb::Bytes(object.encode_to_vec().into()));
    let mut wire = b"k8s\0".to_vec();
    wire.extend(envelope.encode_to_vec());
    Some(wire)
}

/// # Panics
/// Panics when a protobuf PDB request does not decode through policy/v1.
#[tokio::test]
async fn pdb_protobuf_request_decodes_through_policy_group() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("pdb-ns").await;
    let wire = protobuf_pdb().unwrap_or_default();
    let (code, created) = post_protobuf(&s, wire).await;
    assert_eq!(code, 201, "{created}");
    assert_eq!(
        created.pointer("/apiVersion"),
        Some(&json!("policy/v1")),
        "apiVersion"
    );
    assert_eq!(
        created.pointer("/kind"),
        Some(&json!("PodDisruptionBudget")),
        "kind"
    );
    assert_eq!(
        created.pointer("/spec/minAvailable"),
        Some(&json!("50%")),
        "minAvailable"
    );
    assert_eq!(
        created.pointer("/metadata/name"),
        Some(&json!("protobuf-pdb")),
        "name"
    );
}

/// # Panics
/// Panics when the PDB Table columns drift from the contract.
#[tokio::test]
async fn pdb_table_lists_expected_columns() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("pdb-ns").await;
    create_pdb(&s, pdb("web", json!({"minAvailable": 2}))).await;
    let (code, table) = get_table(&s, COLLECTION).await;
    assert_eq!(code, 200, "{table}");
    let columns: Vec<_> = table
        .pointer("/columnDefinitions")
        .and_then(Value::as_array)
        .map_or(Vec::new(), |columns| {
            columns
                .iter()
                .filter_map(|column| column.pointer("/name").and_then(Value::as_str))
                .collect()
        });
    assert_eq!(
        columns,
        [
            "NAME",
            "MIN AVAILABLE",
            "MAX UNAVAILABLE",
            "ALLOWED DISRUPTIONS",
            "AGE"
        ],
        "PDB table columns"
    );
}

/// # Panics
/// Panics when the PDB Table row cells drift from the contract.
#[tokio::test]
async fn pdb_table_renders_row_cells() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("pdb-ns").await;
    let created = create_pdb(&s, pdb("web", json!({"minAvailable": 2}))).await;
    let (code, updated) =
        put_status(&s, "web", status_body("web", &rv(&created), status(4, 1))).await;
    assert_eq!(code, 200, "{updated}");
    let (code, table) = get_table(&s, COLLECTION).await;
    assert_eq!(code, 200, "{table}");
    assert_eq!(
        table.pointer("/rows/0/cells/0"),
        Some(&json!("web")),
        "NAME cell"
    );
    assert_eq!(
        table.pointer("/rows/0/cells/1"),
        Some(&json!("2")),
        "MIN AVAILABLE cell"
    );
    assert_eq!(
        table.pointer("/rows/0/cells/2"),
        Some(&json!("<none>")),
        "MAX UNAVAILABLE cell"
    );
    assert_eq!(
        table.pointer("/rows/0/cells/3"),
        Some(&json!(1)),
        "ALLOWED DISRUPTIONS cell"
    );
}
