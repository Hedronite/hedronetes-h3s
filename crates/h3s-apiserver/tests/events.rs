//! Core/v1 Events: CRUD, field selectors, and namespace checks.
mod common;
use common::Server;
use serde_json::{json, Value};

fn event(name: &str, kind: &str, object: &str, uid: &str, reason: &str, kind_type: &str) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "Event",
        "metadata": {"name": name},
        "involvedObject": {"kind": kind, "name": object, "uid": uid},
        "reason": reason,
        "type": kind_type,
        "message": "observed"
    })
}

/// # Panics
/// Panics when seeding Event fixtures for selector tests fails.
async fn seed_events(s: &Server, base: &str) {
    let web = event("ev-b", "Pod", "web", "uid-1", "Scheduled", "Normal");
    let node = event("ev-a", "Node", "node-1", "uid-2", "Pulled", "Warning");
    assert_eq!(s.json(s.admin(), "POST", base, web).await.0, 201);
    assert_eq!(s.json(s.admin(), "POST", base, node).await.0, 201);
}

/// # Panics
/// Panics when Event CRUD or involved object namespace validation drifts.
#[tokio::test]
async fn event_crud_and_namespace_validation() {
    let Ok(dir) = tempfile::tempdir() else { return };
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/events";
    let created = event("ev-b", "Pod", "web", "uid-1", "Scheduled", "Normal");
    let (code, created) = s.json(s.admin(), "POST", base, created).await;
    assert_eq!(code, 201, "{created}");
    let mut bad = event("ev-bad", "Pod", "web", "uid-1", "Scheduled", "Normal");
    if let Some(involved) = bad.get_mut("involvedObject").and_then(Value::as_object_mut) {
        involved.insert("namespace".to_owned(), json!("team-b"));
    }
    let (code, bad_body) = s.json(s.admin(), "POST", base, bad).await;
    assert_eq!(code, 422, "{bad_body}");
    let item = format!("{base}/ev-b");
    let (code, read) = s.json(s.admin(), "GET", &item, json!({})).await;
    assert_eq!(code, 200, "{read}");
    assert_eq!(read.pointer("/reason"), Some(&json!("Scheduled")));
    let mut updated = read;
    if let Some(reason) = updated.pointer_mut("/reason") {
        *reason = json!("Scheduled2");
    }
    let (code, saved) = s.json(s.admin(), "PUT", &item, updated).await;
    assert_eq!(code, 200, "{saved}");
    assert_eq!(saved.pointer("/reason"), Some(&json!("Scheduled2")));
    let (code, _) = s.json(s.admin(), "DELETE", &item, json!({})).await;
    assert_eq!(code, 200);
    let (code, _) = s.json(s.admin(), "GET", &item, json!({})).await;
    assert_eq!(code, 404);
}

/// # Panics
/// Panics when Event field selectors do not filter by involved object or event fields.
#[tokio::test]
async fn event_field_selectors_filter_by_involved_and_event_fields() {
    let Ok(dir) = tempfile::tempdir() else { return };
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/events";
    seed_events(&s, base).await;
    let item = format!("{base}/ev-b");
    let (_, read) = s.json(s.admin(), "GET", &item, json!({})).await;
    let mut updated = read;
    if let Some(reason) = updated.pointer_mut("/reason") {
        *reason = json!("Scheduled2");
    }
    assert_eq!(s.json(s.admin(), "PUT", &item, updated).await.0, 200);
    for selector in [
        "involvedObject.name%3Dweb",
        "involvedObject.kind%3DPod",
        "involvedObject.uid%3Duid-1",
        "reason%3DScheduled2",
        "type%3DNormal",
    ] {
        let path = format!("{base}?fieldSelector={selector}");
        let (code, list) = s.json(s.admin(), "GET", &path, json!({})).await;
        assert_eq!(code, 200, "{selector}: {list}");
        let names: Vec<_> = list
            .get("items")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .filter_map(|v| v.get("metadata")?.get("name")?.as_str())
            .collect();
        assert_eq!(names, vec!["ev-b"], "{selector}");
    }
}
