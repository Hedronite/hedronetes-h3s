mod common;
use base64::{engine::general_purpose::STANDARD, Engine};
use common::Server;
use h3s_storage::SqliteStore;
use http_body_util::BodyExt;
use prost::Message;
use prost_reflect::{DescriptorPool, DynamicMessage, Value as Pb};
use serde_json::{json, Value};

#[tokio::test]
async fn tls_auth_and_namespace_rbac_precede_resource_access() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let path = "/api/v1/namespaces/team-a/configmaps";
    let (status, v) = s
        .json(s.pki.client_config(None).unwrap(), "GET", path, json!({}))
        .await;
    assert_eq!(status, 401);
    assert_eq!(v["kind"], "Status");
    let response = s
        .raw(
            s.pki.client_config(None).unwrap(),
            "GET",
            path,
            json!({}),
            &[("X-Remote-User", "h3s-admin")],
        )
        .await;
    assert_eq!(response.status(), 401);
    let alice = s.pki.issue_client("alice", Some("developers")).unwrap();
    let client = || s.pki.client_config(Some(&alice)).unwrap();
    assert_eq!(s.json(client(), "GET", "/api", json!({})).await.0, 200);
    assert_eq!(s.json(client(), "GET", path, json!({})).await.0, 403);
    let role = json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"reader"},"rules":[{"verbs":["get","list","watch"],"apiGroups":[""],"resources":["configmaps"]}]});
    assert_eq!(
        s.json(
            s.admin(),
            "POST",
            "/apis/rbac.authorization.k8s.io/v1/namespaces/team-a/roles",
            role
        )
        .await
        .0,
        201
    );
    let binding = json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"reader"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"reader"},"subjects":[{"kind":"Group","apiGroup":"rbac.authorization.k8s.io","name":"developers"}]});
    assert_eq!(
        s.json(
            s.admin(),
            "POST",
            "/apis/rbac.authorization.k8s.io/v1/namespaces/team-a/rolebindings",
            binding
        )
        .await
        .0,
        201
    );
    assert_eq!(s.json(client(), "GET", path, json!({})).await.0, 200);
    assert_eq!(s.json(client(), "POST", path, json!({})).await.0, 403);
    assert_eq!(
        s.json(
            client(),
            "GET",
            "/api/v1/namespaces/default/configmaps",
            json!({})
        )
        .await
        .0,
        403
    );
    assert_eq!(
        s.raw(
            client(),
            "GET",
            path,
            json!({}),
            &[("Impersonate-User", "h3s-admin")]
        )
        .await
        .status(),
        403
    );
    assert_eq!(
        s.raw(
            s.admin(),
            "GET",
            path,
            json!({}),
            &[("Authorization", "Bearer invalid")]
        )
        .await
        .status(),
        401
    );
}
#[tokio::test]
async fn durable_crud_conflicts_delete_preconditions_and_restart() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let created = s.configmap("settings", "one").await;
    let path = "/api/v1/namespaces/team-a/configmaps/settings";
    let mut changed = created.clone();
    changed["data"]["value"] = "two".into();
    let (code, updated) = s.json(s.admin(), "PUT", path, changed).await;
    assert_eq!(code, 200);
    assert_eq!(updated["metadata"]["uid"], created["metadata"]["uid"]);
    assert_ne!(
        updated["metadata"]["resourceVersion"],
        created["metadata"]["resourceVersion"]
    );
    assert_eq!(s.json(s.admin(), "PUT", path, created).await.0, 409);
    let ca = s.pki.ca_pem().to_owned();
    drop(s);
    tokio::task::yield_now().await;
    let s = Server::start(dir.path()).await;
    assert_eq!(ca, s.pki.ca_pem());
    let (code, reopened) = s.json(s.admin(), "GET", path, json!({})).await;
    assert_eq!(code, 200);
    assert_eq!(reopened, updated);
    assert_eq!(
        s.json(
            s.admin(),
            "DELETE",
            path,
            json!({"preconditions":{"uid":"wrong"}})
        )
        .await
        .0,
        409
    );
    assert_eq!(
        s.json(
            s.admin(),
            "DELETE",
            path,
            json!({"preconditions":{"uid":reopened["metadata"]["uid"]}})
        )
        .await
        .0,
        200
    );
    assert_eq!(s.json(s.admin(), "GET", path, json!({})).await.0, 404);
}

#[tokio::test]
async fn helm_release_put_without_resource_version_updates_latest() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;

    let created = s
        .configmap("sh.helm.release.v1.release.v1", "pending-install")
        .await;
    let path = "/api/v1/namespaces/team-a/configmaps/sh.helm.release.v1.release.v1";
    let mut helm_update = json!({
        "apiVersion":"v1",
        "kind":"ConfigMap",
        "metadata":{
            "name":"sh.helm.release.v1.release.v1",
            "namespace":"team-a",
            "labels":{"owner":"helm","status":"deployed","name":"release","version":"1"}
        },
        "data":{"value":"deployed","release":"blob"}
    });
    let (code, updated) = s.json(s.admin(), "PUT", path, helm_update.clone()).await;
    assert_eq!(code, 200, "{updated}");
    assert_eq!(updated["metadata"]["uid"], created["metadata"]["uid"]);
    assert_eq!(updated["metadata"]["labels"]["status"], "deployed");
    assert_eq!(updated["data"]["value"], "deployed");
    assert_ne!(
        updated["metadata"]["resourceVersion"],
        created["metadata"]["resourceVersion"]
    );
    helm_update["data"]["value"] = "upgraded".into();
    helm_update["metadata"]["labels"]["version"] = "2".into();
    let (code, upgraded) = s.json(s.admin(), "PUT", path, helm_update).await;
    assert_eq!(code, 200, "{upgraded}");
    assert_eq!(upgraded["data"]["value"], "upgraded");
    assert_eq!(upgraded["metadata"]["labels"]["version"], "2");
    assert_eq!(s.json(s.admin(), "PUT", path, created).await.0, 409);

    // ConfigMaps permit unconditional update, including ones that merely
    // claim Helm's ownership label.
    let _plain = s.configmap("release", "plain").await;
    let plain_path = "/api/v1/namespaces/team-a/configmaps/release";
    let claims = json!({
        "apiVersion":"v1",
        "kind":"ConfigMap",
        "metadata":{
            "name":"release",
            "namespace":"team-a",
            "labels":{"owner":"helm","status":"deployed"}
        },
        "data":{"value":"forged"}
    });
    let (code, updated) = s.json(s.admin(), "PUT", plain_path, claims).await;
    assert_eq!(code, 200, "{updated}");
    assert_eq!(updated["data"]["value"], "forged");

    let secret_name = "sh.helm.release.v1.release.v1";
    let secret_path = format!("/api/v1/namespaces/team-a/secrets/{secret_name}");
    let (code, created) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/team-a/secrets",
            json!({
                "apiVersion":"v1",
                "kind":"Secret",
                "metadata":{
                    "name":secret_name,
                    "labels":{"owner":"helm","status":"pending-install","name":"release","version":"1"}
                },
                "type":"helm.sh/release.v1",
                "data":{"release":"cGVuZGluZw=="}
            }),
        )
        .await;
    assert_eq!(code, 201, "{created}");
    let helm_update = json!({
        "apiVersion":"v1",
        "kind":"Secret",
        "metadata":{
            "name":secret_name,
            "namespace":"team-a",
            "labels":{"owner":"helm","status":"deployed","name":"release","version":"1"}
        },
        "type":"helm.sh/release.v1",
        "data":{"release":"ZGVwbG95ZWQ="}
    });
    let (code, updated) = s.json(s.admin(), "PUT", &secret_path, helm_update).await;
    assert_eq!(code, 200, "{updated}");
    assert_eq!(updated["metadata"]["uid"], created["metadata"]["uid"]);
    assert_eq!(updated["metadata"]["labels"]["status"], "deployed");
    assert_eq!(updated["type"], "helm.sh/release.v1");
    assert_eq!(updated["data"]["release"], "ZGVwbG95ZWQ=");
    assert_ne!(
        updated["metadata"]["resourceVersion"],
        created["metadata"]["resourceVersion"]
    );

    let plain_path = "/api/v1/namespaces/team-a/configmaps/plain";
    s.configmap("plain", "one").await;
    let (code, updated) = s
        .json(
            s.admin(),
            "PUT",
            plain_path,
            json!({
                "apiVersion":"v1",
                "kind":"ConfigMap",
                "metadata":{"name":"plain","namespace":"team-a"},
                "data":{"value":"two"}
            }),
        )
        .await;
    assert_eq!(code, 200, "{updated}");
    assert_eq!(
        updated.pointer("/data/value"),
        Some(&json!("two")),
        "configmap value"
    );

    let account_path = "/api/v1/namespaces/team-a/serviceaccounts/default";
    let account_update = json!({
        "apiVersion":"v1",
        "kind":"ServiceAccount",
        "metadata":{"name":"default","namespace":"team-a"}
    });
    let (code, account) = s.json(s.admin(), "PUT", account_path, account_update).await;
    assert_eq!(code, 200, "{account}");
    assert_eq!(
        account.pointer("/metadata/name"),
        Some(&json!("default")),
        "serviceaccount name"
    );
}

#[tokio::test]
async fn paginated_list_keeps_snapshot_and_watch_replays_json_events() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    s.configmap("a", "original").await;
    s.configmap("b", "original").await;
    let path = "/api/v1/namespaces/team-a/configmaps";
    let (status, page) = s
        .json(s.admin(), "GET", &format!("{path}?limit=1"), json!({}))
        .await;
    assert_eq!(status, 200);
    assert_eq!(page["items"].as_array().unwrap().len(), 1);
    let rv = page["metadata"]["resourceVersion"].as_str().unwrap();
    let created = s.configmap("c", "later").await;
    let token = page["metadata"]["continue"].as_str().unwrap();
    let (status, next) = s
        .json(
            s.admin(),
            "GET",
            &format!("{path}?limit=1&continue={token}"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(next["metadata"]["resourceVersion"], rv);
    assert_eq!(next["items"][0]["metadata"]["name"], "b");
    assert_eq!(next["metadata"]["continue"], "");
    let response = s
        .raw(
            s.admin(),
            "GET",
            &format!("{path}?watch=true&resourceVersion={rv}&timeoutSeconds=1"),
            json!({}),
            &[],
        )
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["content-type"], "application/json");
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let events: Vec<Value> = String::from_utf8(bytes.to_vec())
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["type"], "ADDED");
    assert_eq!(events[0]["object"], created);
    let (code, filtered) = s
        .json(
            s.admin(),
            "GET",
            &format!("{path}?labelSelector=app%3Dweb"),
            json!({}),
        )
        .await;
    assert_eq!(code, 200);
    assert_eq!(filtered["items"], json!([]));
}
#[tokio::test]
async fn validation_and_secret_write_only_string_data() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let path = "/api/v1/namespaces/team-a/secrets";
    let secret = json!({"apiVersion":"v1","kind":"Secret","metadata":{"name":"test-secret"},"stringData":{"token":"synthetic-test-value"}});
    let (code, value) = s.json(s.admin(), "POST", path, secret).await;
    assert_eq!(code, 201, "{value}");
    assert!(value.get("stringData").is_none());
    assert_eq!(value["data"]["token"], "c3ludGhldGljLXRlc3QtdmFsdWU=");
    let bad =
        json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"bad","namespace":"other"}});
    assert_eq!(
        s.json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/team-a/configmaps",
            bad
        )
        .await
        .0,
        400
    );
    let bad = json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"bad"},"data":{"invalid":123}});
    assert_eq!(
        s.json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/team-a/configmaps",
            bad
        )
        .await
        .0,
        422
    );
}

#[tokio::test]
async fn filtered_pagination_scans_storage_pages_at_one_snapshot_and_binds_selectors() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let path = "/api/v1/namespaces/team-a/configmaps";
    let mut last = Value::Null;
    // The second match lies beyond the registry's 256-item internal page.
    for i in 0..260 {
        let label = if i == 0 || i == 259 { "web" } else { "other" };
        let (code, object) = s.json(s.admin(), "POST", path,
            json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":format!("item-{i:03}"),"labels":{"app":label}}})).await;
        assert_eq!(code, 201, "{object}");
        last = object;
    }
    let query = format!("{path}?limit=1&labelSelector=app%3Dweb");
    let (code, first) = s.json(s.admin(), "GET", &query, json!({})).await;
    assert_eq!(code, 200);
    assert_eq!(first["items"].as_array().unwrap().len(), 1);
    assert_eq!(first["items"][0]["metadata"]["name"], "item-000");
    let token = first["metadata"]["continue"].as_str().unwrap();
    assert!(!token.is_empty());
    let original = last.clone();
    last["metadata"]["labels"]["app"] = "other".into();
    assert_eq!(
        s.json(s.admin(), "PUT", &format!("{path}/item-259"), last)
            .await
            .0,
        200
    );
    let (code, second) = s
        .json(
            s.admin(),
            "GET",
            &format!("{query}&continue={token}"),
            json!({}),
        )
        .await;
    assert_eq!(code, 200);
    assert_eq!(second["items"], json!([original]));
    assert_eq!(
        second["metadata"]["resourceVersion"],
        first["metadata"]["resourceVersion"]
    );
    assert_eq!(second["metadata"]["continue"], "");
    for changed in [
        format!("{path}?labelSelector=app%3Dother&continue={token}"),
        format!("{query}&fieldSelector=metadata.name%3Ditem-000&continue={token}"),
        format!("{query}&resourceVersion=1&continue={token}"),
        format!("{path}?fieldSelector=spec.nodeName%3Dworker"),
        format!("{path}?labelSelector=app%20in%20%28web"),
    ] {
        assert_eq!(
            s.json(s.admin(), "GET", &changed, json!({})).await.0,
            400,
            "{changed}"
        );
    }
}

#[tokio::test]
async fn filtered_watch_replays_entry_change_exit_reentry_and_delete_after_restart() {
    use h3s_storage::Storage;
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let path = "/api/v1/namespaces/team-a/configmaps";
    let named = format!("{path}/settings");
    let mut current = s.configmap("settings", "initial").await;
    let rv = current["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut expected = Vec::new();
    for (label, data, event_type) in [
        ("web", "entered", Some("ADDED")),
        ("web", "changed", Some("MODIFIED")),
        ("other", "left", Some("DELETED")),
        ("other", "still outside", None),
        ("web", "returned", Some("ADDED")),
    ] {
        let previous = current.clone();
        current["metadata"]["labels"] = json!({"app":label});
        current["data"]["value"] = data.into();
        let (code, updated) = s.json(s.admin(), "PUT", &named, current).await;
        assert_eq!(code, 200, "{updated}");
        current = updated;
        if let Some(typ) = event_type {
            let mut value = if typ == "DELETED" {
                previous
            } else {
                current.clone()
            };
            value["metadata"]["resourceVersion"] = current["metadata"]["resourceVersion"].clone();
            expected.push(json!({"type":typ,"object":value}));
        }
    }
    // Compact to the starting revision and reopen before constructing the watch:
    // exit events must come from durable old values, not an in-memory cache.
    let store = SqliteStore::open(dir.path().join("registry.db"))
        .await
        .unwrap();
    store.compact(rv.parse().unwrap()).await.unwrap();
    drop(store);
    drop(s);
    tokio::task::yield_now().await;
    let s = Server::start(dir.path()).await;
    let response = s
        .raw(
            s.admin(),
            "GET",
            &format!(
                "{path}?watch=true&labelSelector=app%3Dweb&resourceVersion={rv}&timeoutSeconds=1"
            ),
            json!({}),
            &[],
        )
        .await;
    assert_eq!(response.status(), 200);
    // A live event after subscription must follow the replayed events.
    let (code, deletion) = s.json(s.admin(), "DELETE", &named, json!({})).await;
    assert_eq!(code, 200);
    assert_eq!(deletion["status"], "Success");
    let (_, list) = s.json(s.admin(), "GET", path, json!({})).await;
    current["metadata"]["resourceVersion"] = list["metadata"]["resourceVersion"].clone();
    expected.push(json!({"type":"DELETED","object":current}));
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let actual: Vec<Value> = std::str::from_utf8(&bytes)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(actual, expected);
}

#[tokio::test]
async fn resource_names_rbac_requires_exact_field_selection_for_list_and_watch() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let visible = s.configmap("visible", "allowed").await;
    s.configmap("hidden", "must not leak").await;
    let base = "/apis/rbac.authorization.k8s.io/v1/namespaces/team-a";
    let role = json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"named-reader"},"rules":[{"apiGroups":[""],"resources":["configmaps"],"resourceNames":["visible"],"verbs":["list","watch"]}]});
    let binding = json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"named-reader"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"named-reader"},"subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"User","name":"named-reader"}]});
    assert_eq!(
        s.json(s.admin(), "POST", &format!("{base}/roles"), role)
            .await
            .0,
        201
    );
    assert_eq!(
        s.json(s.admin(), "POST", &format!("{base}/rolebindings"), binding)
            .await
            .0,
        201
    );
    let cert = s.pki.issue_client("named-reader", None).unwrap();
    let client = || s.pki.client_config(Some(&cert)).unwrap();
    let path = "/api/v1/namespaces/team-a/configmaps";
    for query in [
        "",
        "?fieldSelector=metadata.name%21%3Dhidden",
        "?fieldSelector=metadata.name%3Dhidden",
        "?labelSelector=metadata.name%3Dvisible",
        "?watch=true",
    ] {
        assert_eq!(
            s.json(client(), "GET", &format!("{path}{query}"), json!({}))
                .await
                .0,
            403
        );
    }
    let selected = format!("{path}?fieldSelector=metadata.name%3Dvisible");
    let (code, list) = s.json(client(), "GET", &selected, json!({})).await;
    assert_eq!(code, 200);
    assert_eq!(list["items"], json!([visible.clone()]));
    for path in [
        format!("{selected}&watch=true&timeoutSeconds=1"),
        format!("{path}/visible?watch=true&timeoutSeconds=1"),
    ] {
        let response = s.raw(client(), "GET", &path, json!({}), &[]).await;
        assert_eq!(response.status(), 200);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let events: Vec<Value> = std::str::from_utf8(&bytes)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(events, vec![json!({"type":"ADDED","object":visible})]);
    }
}

#[tokio::test]
async fn patches_preserve_identity_validate_preconditions_and_commit_atomically() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let original = s.configmap("settings", "one").await;
    let path = "/api/v1/namespaces/team-a/configmaps/settings";
    let merge = "application/merge-patch+json";
    let json_patch = "application/json-patch+json";
    let (code, merged) = s
        .patch(
            s.admin(),
            path,
            merge,
            json!({"data":{"value":null,"next":"two"},"metadata":{"labels":{"app":"web"}}}),
        )
        .await;
    assert_eq!(code, 200, "{merged}");
    assert_eq!(merged["data"], json!({"next":"two"}));
    assert_eq!(merged["metadata"]["uid"], original["metadata"]["uid"]);
    assert_eq!(
        merged["metadata"]["creationTimestamp"],
        original["metadata"]["creationTimestamp"]
    );
    assert_ne!(
        merged["metadata"]["resourceVersion"],
        original["metadata"]["resourceVersion"]
    );
    let operations = json!([
        {"op":"test","path":"/metadata/resourceVersion","value":merged["metadata"]["resourceVersion"]},
        {"op":"copy","from":"/data/next","path":"/data/copy"},
        {"op":"move","from":"/data/copy","path":"/data/moved"},
        {"op":"remove","path":"/data/next"},
        {"op":"add","path":"/metadata/annotations","value":{"example.org/key":"old"}},
        {"op":"replace","path":"/metadata/annotations/example.org~1key","value":"new"}
    ]);
    let (code, patched) = s.patch(s.admin(), path, json_patch, operations).await;
    assert_eq!(code, 200, "{patched}");
    assert_eq!(patched["data"], json!({"moved":"two"}));
    assert_eq!(patched["metadata"]["annotations"]["example.org/key"], "new");
    for (content_type, value, expected) in [
        (
            json_patch,
            json!([{"op":"add","path":"/data/transient","value":"must roll back"},{"op":"test","path":"/data/moved","value":"wrong"}]),
            422,
        ),
        (
            merge,
            json!({"metadata":{"resourceVersion":original["metadata"]["resourceVersion"]}}),
            409,
        ),
        (merge, json!({"metadata":{"name":"renamed"}}), 400),
        (merge, json!({"metadata":{"namespace":"default"}}), 400),
        (merge, json!({"metadata":{"uid":"different"}}), 409),
        (merge, json!({"metadata":{"resourceVersion":42}}), 422),
        (merge, json!({"data":{"moved":42}}), 422),
        (merge, json!({"metadata":null}), 422),
        // A body this server cannot decode is refused, never guessed at.
        ("application/apply-patch+yaml", json!({}), 415),
        ("application/strategic-merge-patch+json", json!([]), 422),
    ] {
        let (code, failure) = s.patch(s.admin(), path, content_type, value).await;
        assert_eq!(code, expected, "{failure}");
        assert_eq!(s.json(s.admin(), "GET", path, json!({})).await.1, patched);
    }
    let (code, _) = s
        .patch(
            s.admin(),
            "/api/v1/namespaces/team-a/configmaps/missing",
            merge,
            json!({"data":{"x":"y"}}),
        )
        .await;
    assert_eq!(code, 404);
    // Two patches of the same observed revision may never overwrite each other.
    let left = json!({"metadata":{"resourceVersion":patched["metadata"]["resourceVersion"]},"data":{"winner":"left"}});
    let right = json!({"metadata":{"resourceVersion":patched["metadata"]["resourceVersion"]},"data":{"winner":"right"}});
    let (a, b) = tokio::join!(
        s.patch(s.admin(), path, merge, left),
        s.patch(s.admin(), path, merge, right)
    );
    assert!(matches!((a.0, b.0), (200, 409) | (409, 200)));
}

#[tokio::test]
async fn patch_authorization_is_distinct_from_update_and_cannot_escalate_rbac() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let obj = s.configmap("settings", "original").await;
    let base = "/apis/rbac.authorization.k8s.io/v1/namespaces/team-a";
    let role = json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"patcher"},"rules":[{"apiGroups":["*"],"resources":["configmaps","roles"],"verbs":["patch"]}]});
    let binding = json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"patcher"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"patcher"},"subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"User","name":"patcher"}]});
    assert_eq!(
        s.json(s.admin(), "POST", &format!("{base}/roles"), role)
            .await
            .0,
        201
    );
    assert_eq!(
        s.json(s.admin(), "POST", &format!("{base}/rolebindings"), binding)
            .await
            .0,
        201
    );
    let cert = s.pki.issue_client("patcher", None).unwrap();
    let client = || s.pki.client_config(Some(&cert)).unwrap();
    let path = "/api/v1/namespaces/team-a/configmaps/settings";
    assert_eq!(s.json(client(), "PUT", path, obj).await.0, 403);
    assert_eq!(
        s.patch(
            client(),
            path,
            "application/merge-patch+json",
            json!({"data":{"value":"patched"}})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        s.patch(
            client(),
            &format!("{base}/roles/patcher"),
            "application/merge-patch+json",
            json!({"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]})
        )
        .await
        .0,
        403
    );
    assert_eq!(
        s.patch(
            client(),
            "/api/v1/namespaces/default/configmaps/settings",
            "application/merge-patch+json",
            json!({})
        )
        .await
        .0,
        403
    );
}

#[tokio::test]
async fn patch_growth_is_bounded_before_persistence() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let original = s.configmap("settings", &"x".repeat(1024 * 1024)).await;
    let path = "/api/v1/namespaces/team-a/configmaps/settings";
    let (code, failure) = s
        .patch(
            s.admin(),
            path,
            "application/json-patch+json",
            json!([{"op":"copy","from":"/data/value","path":"/data/duplicate"}]),
        )
        .await;
    assert_eq!(code, 413, "{failure}");
    assert_eq!(s.json(s.admin(), "GET", path, json!({})).await.1, original);
}

const RBAC: &str = "/apis/rbac.authorization.k8s.io/v1/namespaces/team-a";
const CONFIGMAPS: &str = "/api/v1/namespaces/team-a/configmaps";
const CUSTOM_ACCOUNT: &str = "/api/v1/namespaces/team-a/serviceaccounts/custom";

fn role(rules: &Value) -> Value {
    json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"reader"},"rules":rules})
}

fn binding(subject: &str) -> Value {
    json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"reader"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"reader"},"subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"User","name":subject}]})
}

fn reader_rules() -> Value {
    json!([{"apiGroups":[""],"resources":["configmaps"],"verbs":["get","list"]}])
}

fn versioned_role(rules: &Value, resource_version: &Value) -> Value {
    json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"reader","resourceVersion":resource_version},"rules":rules})
}

async fn status(server: &Server, name: &str, path: &str) -> Option<u16> {
    let cert = server.pki.issue_client(name, None).ok()?;
    let client = server.pki.client_config(Some(&cert)).ok()?;
    Some(server.json(client, "GET", path, json!({})).await.0)
}

/// # Panics
/// Panics when the reader role or binding cannot be seeded.
async fn seed_reader_grant(server: &Server, subject: &str) -> Value {
    let (code, created) = server
        .json(
            server.admin(),
            "POST",
            &format!("{RBAC}/roles"),
            role(&reader_rules()),
        )
        .await;
    assert_eq!(code, 201, "{created}");
    let (code, bound) = server
        .json(
            server.admin(),
            "POST",
            &format!("{RBAC}/rolebindings"),
            binding(subject),
        )
        .await;
    assert_eq!(code, 201, "{bound}");
    created
}

async fn anonymous_status(server: &Server, bearer: &str) -> Option<u16> {
    let client = server.pki.client_config(None).ok()?;
    let headers = [("authorization", bearer)];
    let response = server.raw(client, "GET", "/api", json!({}), &headers).await;
    Some(response.status().as_u16())
}

/// # Panics
/// Panics when the custom ServiceAccount or token cannot be created.
async fn issue_custom(server: &Server) -> String {
    let (code, created) = server
        .json(
            server.admin(),
            "POST",
            "/api/v1/namespaces/team-a/serviceaccounts",
            json!({"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"custom"}}),
        )
        .await;
    assert_eq!(code, 201, "{created}");
    let (code, issued) = server
        .json(
            server.admin(),
            "POST",
            &format!("{CUSTOM_ACCOUNT}/token"),
            json!({"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":600}}),
        )
        .await;
    assert_eq!(code, 201, "{issued}");
    let token = issued
        .pointer("/status/token")
        .and_then(Value::as_str)
        .unwrap_or_default();
    format!("Bearer {token}")
}

/// # Panics
/// Panics when the server fixture or assertion setup fails.
#[tokio::test]
async fn rbac_cache_invalidates_immediately_on_role_update() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let created = seed_reader_grant(&s, "alice").await;
    assert_eq!(status(&s, "alice", CONFIGMAPS).await.unwrap(), 200);
    let version = created
        .pointer("/metadata/resourceVersion")
        .cloned()
        .unwrap_or_default();
    let cleared = versioned_role(&json!([]), &version);
    let (code, updated) = s
        .json(s.admin(), "PUT", &format!("{RBAC}/roles/reader"), cleared)
        .await;
    assert_eq!(code, 200, "{updated}");
    assert_eq!(status(&s, "alice", CONFIGMAPS).await.unwrap(), 403);
    let version = updated
        .pointer("/metadata/resourceVersion")
        .cloned()
        .unwrap_or_default();
    let restored = versioned_role(&reader_rules(), &version);
    let (code, updated) = s
        .json(s.admin(), "PUT", &format!("{RBAC}/roles/reader"), restored)
        .await;
    assert_eq!(code, 200, "{updated}");
    assert_eq!(status(&s, "alice", CONFIGMAPS).await.unwrap(), 200);
}

/// # Panics
/// Panics when the server fixture or assertion setup fails.
#[tokio::test]
async fn rbac_cache_invalidates_immediately_on_role_delete() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    seed_reader_grant(&s, "alice").await;
    assert_eq!(status(&s, "alice", CONFIGMAPS).await.unwrap(), 200);
    assert_eq!(
        s.json(
            s.admin(),
            "DELETE",
            &format!("{RBAC}/roles/reader"),
            json!({})
        )
        .await
        .0,
        200
    );
    assert_eq!(status(&s, "alice", CONFIGMAPS).await.unwrap(), 403);
}

/// # Panics
/// Panics when the server fixture or assertion setup fails.
#[tokio::test]
async fn rbac_cache_invalidates_immediately_on_binding_delete() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let _ = seed_reader_grant(&s, "bob").await;
    assert_eq!(status(&s, "bob", CONFIGMAPS).await.unwrap(), 200);
    assert_eq!(
        s.json(
            s.admin(),
            "DELETE",
            &format!("{RBAC}/rolebindings/reader"),
            json!({})
        )
        .await
        .0,
        200
    );
    assert_eq!(status(&s, "bob", CONFIGMAPS).await.unwrap(), 403);
}

/// # Panics
/// Panics when the server fixture or assertion setup fails.
#[tokio::test]
async fn service_account_uid_cache_revokes_immediately_on_delete() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let bearer = issue_custom(&s).await;
    assert_eq!(anonymous_status(&s, &bearer).await.unwrap(), 200);
    assert_eq!(
        s.json(s.admin(), "DELETE", CUSTOM_ACCOUNT, json!({}))
            .await
            .0,
        200
    );
    assert_eq!(anonymous_status(&s, &bearer).await.unwrap(), 401);
}

/// # Panics
/// Panics when the server fixture or assertion setup fails.
#[tokio::test]
async fn service_account_uid_cache_revokes_on_delete_and_recreate() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let bearer = issue_custom(&s).await;
    assert_eq!(anonymous_status(&s, &bearer).await.unwrap(), 200);
    assert_eq!(
        s.json(s.admin(), "DELETE", CUSTOM_ACCOUNT, json!({}))
            .await
            .0,
        200
    );
    assert_eq!(anonymous_status(&s, &bearer).await.unwrap(), 401);
    let (code, recreated) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/team-a/serviceaccounts",
            json!({"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"custom"}}),
        )
        .await;
    assert_eq!(code, 201, "{recreated}");
    assert_eq!(anonymous_status(&s, &bearer).await.unwrap(), 401);
}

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
    let (code, body) = s.json(s.admin(), "POST", base, web).await;
    assert_eq!(code, 201, "web event: {body}");
    let (code, body) = s.json(s.admin(), "POST", base, node).await;
    assert_eq!(code, 201, "node event: {body}");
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
    assert_eq!(
        read.pointer("/reason"),
        Some(&json!("Scheduled")),
        "created reason"
    );
    let mut updated = read;
    if let Some(reason) = updated.pointer_mut("/reason") {
        *reason = json!("Scheduled2");
    }
    let (code, saved) = s.json(s.admin(), "PUT", &item, updated).await;
    assert_eq!(code, 200, "{saved}");
    assert_eq!(
        saved.pointer("/reason"),
        Some(&json!("Scheduled2")),
        "updated reason"
    );
    let (code, deleted) = s.json(s.admin(), "DELETE", &item, json!({})).await;
    assert_eq!(code, 200, "{deleted}");
    let (code, missing) = s.json(s.admin(), "GET", &item, json!({})).await;
    assert_eq!(code, 404, "{missing}");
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
    let (code, read) = s.json(s.admin(), "GET", &item, json!({})).await;
    assert_eq!(code, 200, "{read}");
    let mut updated = read;
    if let Some(reason) = updated.pointer_mut("/reason") {
        *reason = json!("Scheduled2");
    }
    let (code, saved) = s.json(s.admin(), "PUT", &item, updated).await;
    assert_eq!(code, 200, "{saved}");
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

/// # Panics
/// Panics when IngressClass CRUD or update semantics drift.
#[tokio::test]
async fn ingressclass_crud_and_parameters_update() {
    let Ok(dir) = tempfile::tempdir() else { return };
    let s = Server::start(dir.path()).await;
    let base = "/apis/networking.k8s.io/v1/ingressclasses";
    let body = json!({"apiVersion":"networking.k8s.io/v1","kind":"IngressClass","metadata":{"name":"nginx"},"spec":{"controller":"k8s.io/ingress-nginx"}});
    let (code, created) = s.json(s.admin(), "POST", base, body).await;
    assert_eq!(code, 201, "{created}");
    assert_eq!(
        created.pointer("/apiVersion"),
        Some(&json!("networking.k8s.io/v1")),
        "apiVersion"
    );
    assert_eq!(
        created.pointer("/kind"),
        Some(&json!("IngressClass")),
        "kind"
    );
    assert_eq!(
        created.pointer("/spec/controller"),
        Some(&json!("k8s.io/ingress-nginx")),
        "controller"
    );
    let item = format!("{base}/nginx");
    let (code, read) = s.json(s.admin(), "GET", &item, json!({})).await;
    assert_eq!(code, 200, "{read}");
    let mut same = read;
    if let Some(spec) = same.get_mut("spec").and_then(Value::as_object_mut) {
        spec.insert(
            "parameters".to_owned(),
            json!({"apiGroup":"k8s.example.com","kind":"IngressParameters","name":"external-lb"}),
        );
    }
    let (code, updated) = s.json(s.admin(), "PUT", &item, same).await;
    assert_eq!(code, 200, "{updated}");
    assert_eq!(
        updated.pointer("/spec/parameters/name"),
        Some(&json!("external-lb")),
        "parameters updated"
    );
}

/// # Panics
/// Panics when IngressClass controller validation or immutability drifts.
#[tokio::test]
async fn ingressclass_controller_validation_and_immutability() {
    let Ok(dir) = tempfile::tempdir() else { return };
    let s = Server::start(dir.path()).await;
    let base = "/apis/networking.k8s.io/v1/ingressclasses";
    let body = json!({"apiVersion":"networking.k8s.io/v1","kind":"IngressClass","metadata":{"name":"nginx"},"spec":{"controller":"k8s.io/ingress-nginx"}});
    let (code, created) = s.json(s.admin(), "POST", base, body).await;
    assert_eq!(code, 201, "{created}");
    for controller in ["", "no-slash", "k8s.io/"] {
        let invalid = json!({"apiVersion":"networking.k8s.io/v1","kind":"IngressClass","metadata":{"name":"bad"},"spec":{"controller":controller}});
        let (code, rejected) = s.json(s.admin(), "POST", base, invalid).await;
        assert_eq!(code, 422, "{controller}: {rejected}");
    }
    let item = format!("{base}/nginx");
    let mut changed = created;
    if let Some(controller) = changed.pointer_mut("/spec/controller") {
        *controller = json!("k8s.io/other");
    }
    let (code, rejected) = s.json(s.admin(), "PUT", &item, changed).await;
    assert_eq!(code, 422, "{rejected}");
    let (code, deleted) = s.json(s.admin(), "DELETE", &item, json!({})).await;
    assert_eq!(code, 200, "{deleted}");
    let (code, missing) = s.json(s.admin(), "GET", &item, json!({})).await;
    assert_eq!(code, 404, "{missing}");
}

fn protobuf_ingressclass() -> Option<Vec<u8>> {
    let pool =
        DescriptorPool::decode(include_bytes!("../proto/kubernetes-v1.34.bin").as_ref()).ok()?;
    let mut metadata = DynamicMessage::new(
        pool.get_message_by_name("k8s.io.apimachinery.pkg.apis.meta.v1.ObjectMeta")?,
    );
    metadata.set_field_by_name("name", Pb::String("protobuf-class".into()));
    let mut spec =
        DynamicMessage::new(pool.get_message_by_name("k8s.io.api.networking.v1.IngressClassSpec")?);
    spec.set_field_by_name("controller", Pb::String("k8s.io/ingress-nginx".into()));
    let mut object =
        DynamicMessage::new(pool.get_message_by_name("k8s.io.api.networking.v1.IngressClass")?);
    object.set_field_by_name("spec", Pb::Message(spec));
    object.set_field_by_name("metadata", Pb::Message(metadata));
    let mut type_meta =
        DynamicMessage::new(pool.get_message_by_name("k8s.io.apimachinery.pkg.runtime.TypeMeta")?);
    type_meta.set_field_by_name("apiVersion", Pb::String("networking.k8s.io/v1".into()));
    type_meta.set_field_by_name("kind", Pb::String("IngressClass".into()));
    let mut envelope =
        DynamicMessage::new(pool.get_message_by_name("k8s.io.apimachinery.pkg.runtime.Unknown")?);
    envelope.set_field_by_name("typeMeta", Pb::Message(type_meta));
    envelope.set_field_by_name("raw", Pb::Bytes(object.encode_to_vec().into()));
    let mut wire = b"k8s\0".to_vec();
    wire.extend(envelope.encode_to_vec());
    Some(wire)
}

/// # Panics
/// Panics when an IngressClass protobuf request does not decode through networking/v1.
#[tokio::test]
async fn ingressclass_protobuf_request_decodes_through_networking_group() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let wire = protobuf_ingressclass().unwrap();
    let response = s
        .raw_bytes(
            s.admin(),
            "POST",
            "/apis/networking.k8s.io/v1/ingressclasses",
            wire,
            &[("Content-Type", "application/vnd.kubernetes.protobuf")],
        )
        .await;
    let code = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let created: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(code, 201, "{created}");
    assert_eq!(
        created.pointer("/apiVersion"),
        Some(&json!("networking.k8s.io/v1")),
        "apiVersion"
    );
    assert_eq!(
        created.pointer("/kind"),
        Some(&json!("IngressClass")),
        "kind"
    );
    assert_eq!(
        created.pointer("/spec/controller"),
        Some(&json!("k8s.io/ingress-nginx")),
        "controller"
    );
    assert_eq!(
        created.pointer("/metadata/name"),
        Some(&json!("protobuf-class")),
        "name"
    );
}

/// # Panics
/// Panics when the fixture create request fails.
async fn create_ok(s: &Server, path: &str, body: Value) -> Value {
    let (code, created) = s.json(s.admin(), "POST", path, body).await;
    assert_eq!(code, 201, "{created}");
    created
}

fn restricted_pod(name: &str, labels: &Value) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "labels": labels},
        "spec": {
            "automountServiceAccountToken": false,
            "securityContext": {
                "runAsNonRoot": true,
                "runAsUser": 65534,
                "seccompProfile": {"type": "RuntimeDefault"}
            },
            "containers": [{
                "name": "web",
                "image": "example.invalid/web:v1",
                "securityContext": {
                    "allowPrivilegeEscalation": false,
                    "capabilities": {"drop": ["ALL"]}
                }
            }]
        }
    })
}

async fn grant_all_to_system_nodes(s: &Server) {
    let role = json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"test-overbroad-node"},"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]});
    let binding = json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"test-overbroad-node"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"test-overbroad-node"},"subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"Group","name":"system:nodes"}]});
    let _role = create_ok(s, "/apis/rbac.authorization.k8s.io/v1/clusterroles", role).await;
    let _binding = create_ok(
        s,
        "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
        binding,
    )
    .await;
}

/// # Panics
/// Panics when collection delete filters label and field selectors incorrectly.
#[tokio::test]
async fn deletecollection_filters_label_and_field_selectors() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/configmaps";
    for (name, group) in [("cm-a", "one"), ("cm-b", "one"), ("cm-c", "two")] {
        let body = json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":name,"labels":{"group":group}},"data":{"value":"v"}});
        let _created = create_ok(&s, base, body).await;
    }
    let path = format!("{base}?labelSelector=group%3Done&fieldSelector=metadata.name%3Dcm-a");
    let (code, body) = s.json(s.admin(), "DELETE", &path, json!({})).await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(body.pointer("/kind"), Some(&json!("ConfigMapList")), "kind");
    let revision = body
        .pointer("/metadata/resourceVersion")
        .and_then(Value::as_str);
    assert!(revision.is_some_and(|v| !v.is_empty()), "resourceVersion");
    let names: Vec<_> = body
        .get("items")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .filter_map(|item| item.pointer("/metadata/name")?.as_str())
        .collect();
    assert_eq!(names, vec!["cm-a"], "only matching item listed");
    for (name, expected) in [("cm-a", 404), ("cm-b", 200), ("cm-c", 200)] {
        let path = format!("{base}/{name}");
        let code = s.json(s.admin(), "GET", &path, json!({})).await.0;
        assert_eq!(code, expected, "{name}");
    }
}

/// # Panics
/// Panics when collection delete does not filter Pods by label.
#[tokio::test]
async fn deletecollection_deletes_only_matching_pods() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/pods";
    let _keep = create_ok(
        &s,
        base,
        restricted_pod("pod-keep", &json!({"tier":"keep"})),
    )
    .await;
    let _drop = create_ok(
        &s,
        base,
        restricted_pod("pod-drop", &json!({"tier":"drop"})),
    )
    .await;
    let path = format!("{base}?labelSelector=tier%3Ddrop");
    let (code, body) = s.json(s.admin(), "DELETE", &path, json!({})).await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(body.pointer("/kind"), Some(&json!("PodList")), "kind");
    let item = body.pointer("/items/0/metadata/name");
    assert_eq!(item, Some(&json!("pod-drop")), "deleted pod item");
    let dropped = format!("{base}/pod-drop");
    assert_eq!(
        s.json(s.admin(), "GET", &dropped, json!({})).await.0,
        404,
        "pod-drop deleted"
    );
    let kept = format!("{base}/pod-keep");
    assert_eq!(
        s.json(s.admin(), "GET", &kept, json!({})).await.0,
        200,
        "pod-keep kept"
    );
}

/// # Panics
/// Panics when collection delete purges a finalized object or loses finalizers.
#[tokio::test]
async fn deletecollection_preserves_finalizers_and_marks_deletion_timestamp() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/configmaps";
    let body = json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"held","labels":{"hold":"yes"},"finalizers":["example.com/hold"]},"data":{"value":"v"}});
    let _created = create_ok(&s, base, body).await;
    let path = format!("{base}?labelSelector=hold%3Dyes");
    let (code, response) = s.json(s.admin(), "DELETE", &path, json!({})).await;
    assert_eq!(code, 200, "{response}");
    assert_eq!(
        response.pointer("/kind"),
        Some(&json!("ConfigMapList")),
        "kind"
    );
    let item = format!("{base}/held");
    let (code, object) = s.json(s.admin(), "GET", &item, json!({})).await;
    assert_eq!(code, 200, "{object}");
    let stamp = object
        .pointer("/metadata/deletionTimestamp")
        .and_then(Value::as_str);
    assert!(
        stamp.is_some_and(|value| !value.is_empty()),
        "deletionTimestamp set"
    );
    assert_eq!(
        object.pointer("/metadata/finalizers"),
        Some(&json!(["example.com/hold"])),
        "finalizers kept"
    );
}

/// # Panics
/// Panics when collection delete does not release a Service ClusterIP reservation.
#[tokio::test]
async fn deletecollection_releases_service_cluster_ip() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/services";
    let body = json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"svc-a","labels":{"group":"svc"}},"spec":{"selector":{"app":"web"},"ports":[{"port":80}]}});
    let created = create_ok(&s, base, body).await;
    let ip = created
        .pointer("/spec/clusterIP")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    assert!(!ip.is_empty(), "allocated clusterIP");
    let path = format!("{base}?labelSelector=group%3Dsvc");
    let (code, deleted) = s.json(s.admin(), "DELETE", &path, json!({})).await;
    assert_eq!(code, 200, "{deleted}");
    assert_eq!(
        deleted.pointer("/kind"),
        Some(&json!("ServiceList")),
        "kind"
    );
    let item = format!("{base}/svc-a");
    assert_eq!(
        s.json(s.admin(), "GET", &item, json!({})).await.0,
        404,
        "service deleted"
    );
    let reused = json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"svc-b"},"spec":{"clusterIP":ip,"ports":[{"port":80}]}});
    let recreated = create_ok(&s, base, reused).await;
    assert_eq!(
        recreated.pointer("/spec/clusterIP").and_then(Value::as_str),
        Some(ip.as_str()),
        "clusterIP reused"
    );
}

/// # Panics
/// Panics when an unmatched selector deletes objects or returns a non-list body.
#[tokio::test]
async fn deletecollection_unmatched_selector_returns_empty_list() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/configmaps";
    let body = json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"kept","labels":{"group":"keep"}},"data":{"value":"v"}});
    let _created = create_ok(&s, base, body).await;
    let path = format!("{base}?labelSelector=missing%3Dyes");
    let (code, response) = s.json(s.admin(), "DELETE", &path, json!({})).await;
    assert_eq!(code, 200, "{response}");
    assert_eq!(
        response.pointer("/kind"),
        Some(&json!("ConfigMapList")),
        "kind"
    );
    assert_eq!(response.pointer("/items"), Some(&json!([])), "empty items");
    let revision = response
        .pointer("/metadata/resourceVersion")
        .and_then(Value::as_str);
    assert!(revision.is_some_and(|v| !v.is_empty()), "resourceVersion");
    let item = format!("{base}/kept");
    assert_eq!(
        s.json(s.admin(), "GET", &item, json!({})).await.0,
        200,
        "kept remains"
    );
}

/// # Panics
/// Panics when discovery omits deletecollection for deletable resources.
#[tokio::test]
async fn discovery_advertises_deletecollection_verbs() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let (code, doc) = s.json(s.admin(), "GET", "/api/v1", json!({})).await;
    assert_eq!(code, 200, "{doc}");
    let entries = doc
        .get("resources")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let entry = entries
        .iter()
        .find(|entry| entry.pointer("/kind") == Some(&json!("ConfigMap")));
    let verbs = entry
        .and_then(|value| value.pointer("/verbs"))
        .cloned()
        .unwrap_or(Value::Null);
    let has = verbs
        .as_array()
        .is_some_and(|v| v.contains(&json!("deletecollection")));
    assert!(has, "ConfigMap verbs include deletecollection: {verbs}");
    let namespace_entry = entries
        .iter()
        .find(|entry| entry.pointer("/kind") == Some(&json!("Namespace")));
    let ns_verbs = namespace_entry
        .and_then(|value| value.pointer("/verbs"))
        .cloned()
        .unwrap_or(Value::Null);
    let ns_has = ns_verbs
        .as_array()
        .is_some_and(|v| v.contains(&json!("deletecollection")));
    assert!(
        !ns_has,
        "Namespace verbs exclude deletecollection: {ns_verbs}"
    );
}

/// # Panics
/// Panics when a node identity can deletecollection Pods even with wildcard RBAC.
#[tokio::test]
async fn node_deletecollection_on_pods_is_forbidden() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    grant_all_to_system_nodes(&s).await;
    let id = s
        .pki
        .issue_client("system:node:worker", Some("system:nodes"))
        .unwrap();
    let client = s.pki.client_config(Some(&id)).unwrap();
    let (code, body) = s
        .json(
            client,
            "DELETE",
            "/api/v1/namespaces/team-a/pods",
            json!({}),
        )
        .await;
    assert_eq!(code, 403, "{body}");
    let path = "/api/v1/namespaces/team-a/pods?labelSelector=app%3Dweb";
    let (code, body) = s
        .json(
            s.pki.client_config(Some(&id)).unwrap(),
            "DELETE",
            path,
            json!({}),
        )
        .await;
    assert_eq!(code, 403, "{body}");
}

/// # Panics
/// Panics when PodTemplate registration, discovery, or CRUD breaks.
#[tokio::test]
async fn podtemplate_crud_and_discovery() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let (code, discovery) = s.json(s.admin(), "GET", "/api/v1", json!({})).await;
    assert_eq!(code, 200, "{discovery}");
    let entries = discovery
        .get("resources")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let entry = entries
        .iter()
        .find(|entry| entry.pointer("/name") == Some(&json!("podtemplates")));
    assert_eq!(
        entry.and_then(|v| v.pointer("/kind")),
        Some(&json!("PodTemplate")),
        "kind"
    );
    assert_eq!(
        entry.and_then(|v| v.pointer("/namespaced")),
        Some(&json!(true)),
        "namespaced"
    );
    let base = "/api/v1/namespaces/team-a/podtemplates";
    let template = json!({"apiVersion":"v1","kind":"PodTemplate","metadata":{"name":"simple"},"template":{"spec":{"containers":[{"name":"web","image":"example.invalid/web:v1"}]}}});
    let (code, created) = s.json(s.admin(), "POST", base, template).await;
    assert_eq!(code, 201, "{created}");
    let item = format!("{base}/simple");
    let (code, read) = s.json(s.admin(), "GET", &item, json!({})).await;
    assert_eq!(code, 200, "{read}");
    assert_eq!(
        read.pointer("/metadata/name"),
        Some(&json!("simple")),
        "name"
    );
}

/// # Panics
/// Panics when PodTemplate profile isolation or unrestricted template storage breaks.
#[tokio::test]
async fn podtemplate_profile_isolation() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/podtemplates";
    let template = json!({"apiVersion":"v1","kind":"PodTemplate","metadata":{"name":"unrestricted"},"template":{"metadata":{"labels":{"app":"web"}},"spec":{"containers":[{"name":"web","image":"example.invalid/web:v1","securityContext":{"privileged":true}}]}}});
    let (code, created) = s.json(s.admin(), "POST", base, template).await;
    assert_eq!(code, 201, "{created}");
    assert_eq!(
        created.pointer("/template/spec/containers/0/securityContext/privileged"),
        Some(&json!(true)),
        "template preserved unrestricted fields"
    );
    let pod = json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"bad-pod"},"spec":{"containers":[{"name":"web","image":"example.invalid/web:v1","securityContext":{"privileged":true}}]}});
    let (code, rejected) = s
        .json(s.admin(), "POST", "/api/v1/namespaces/team-a/pods", pod)
        .await;
    assert_eq!(code, 403, "{rejected}");
}

/// # Panics
/// Panics when PodTemplate list pagination/chunking does not return all items.
#[tokio::test]
async fn podtemplate_list_chunking_returns_all_items() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/podtemplates";
    for name in ["pt-a", "pt-b", "pt-c"] {
        let body = json!({"apiVersion":"v1","kind":"PodTemplate","metadata":{"name":name},"template":{"spec":{"containers":[{"name":"c","image":"example.invalid/c:v1"}]}}});
        let _created = create_ok(&s, base, body).await;
    }
    let (code, first) = s
        .json(s.admin(), "GET", &format!("{base}?limit=2"), json!({}))
        .await;
    assert_eq!(code, 200, "{first}");
    let count = first
        .get("items")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    assert_eq!(count, 2, "first page items: {first}");
    let token = first
        .pointer("/metadata/continue")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(!token.is_empty(), "continue token: {first}");
    let (code, second) = s
        .json(
            s.admin(),
            "GET",
            &format!("{base}?limit=2&continue={token}"),
            json!({}),
        )
        .await;
    assert_eq!(code, 200, "{second}");
    let count = second
        .get("items")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    assert_eq!(count, 1, "second page items: {second}");
}

/// # Panics
/// Panics when paginated remainingItemCount omits, miscounts, or survives the last page.
async fn check_remaining_pages(s: &Server, path: &str, selector: &str, total: usize) {
    let (mut token, mut got) = (String::new(), 0);
    loop {
        let suffix = if token.is_empty() {
            String::new()
        } else {
            format!("&continue={token}")
        };
        let query = format!("{path}?limit=1{selector}{suffix}");
        let (code, page) = s.json(s.admin(), "GET", &query, json!({})).await;
        assert_eq!(code, 200, "{query}: {page}");
        got += page
            .get("items")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        token = page
            .pointer("/metadata/continue")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let remaining = page.pointer("/metadata/remainingItemCount");
        if token.is_empty() {
            assert!(
                remaining.is_none(),
                "omit remainingItemCount when continue empty"
            );
            break;
        }
        assert_eq!(
            remaining,
            Some(&json!(total - got)),
            "remaining for {query}"
        );
    }
    assert_eq!(got, total, "all items for selector {selector:?}");
}

/// # Panics
/// Panics when list remainingItemCount omits, miscounts, or survives the last page.
#[tokio::test]
async fn list_remaining_item_count_tracks_continue_and_selectors() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let path = "/api/v1/namespaces/team-a/configmaps";
    for i in 0..5 {
        let app = if i % 2 == 0 { "web" } else { "other" };
        let body = json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":format!("item-{i}"),"labels":{"app":app}}});
        assert_eq!(
            s.json(s.admin(), "POST", path, body).await.0,
            201,
            "create {i}"
        );
    }
    check_remaining_pages(&s, path, "", 5).await;
    check_remaining_pages(&s, path, "&labelSelector=app%3Dweb", 3).await;
    let (code, table) = get_accept(
        &s,
        &format!("{path}?limit=1"),
        "application/json;as=Table;v=v1;g=meta.k8s.io",
    )
    .await;
    assert_eq!(code, 200, "{table}");
    assert_eq!(
        table.pointer("/metadata/remainingItemCount"),
        Some(&json!(4)),
        "table remaining items"
    );
}

/// # Panics
/// Panics when an 80-character dotless Pod name is rejected.
#[tokio::test]
async fn dotless_long_pod_name_is_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let pod_name = "p".repeat(80);
    let pod = restricted_pod(&pod_name, &json!({}));
    let created = create_ok(&s, "/api/v1/namespaces/team-a/pods", pod).await;
    assert_eq!(
        created.pointer("/metadata/name").and_then(Value::as_str),
        Some(pod_name.as_str()),
        "80-char pod"
    );
}

/// # Panics
/// Panics when DNS subdomain name limits or generateName truncation regress.
#[tokio::test]
async fn dns_subdomain_names_and_generate_name_truncation() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let long = "c".repeat(80);
    let cm =
        json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":long},"data":{"value":"v"}});
    let created = create_ok(&s, "/api/v1/namespaces/team-a/configmaps", cm).await;
    assert_eq!(
        created.pointer("/metadata/name").and_then(Value::as_str),
        Some(long.as_str()),
        "80-char configmap"
    );
    let ns = json!({"apiVersion":"v1","kind":"Namespace","metadata":{"name":"n".repeat(64)}});
    let (code, rejected) = s.json(s.admin(), "POST", "/api/v1/namespaces", ns).await;
    assert_eq!(code, 400, "{rejected}");
    let svc = json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"s".repeat(64)},"spec":{"ports":[{"port":80}]}});
    let (code, rejected) = s
        .json(s.admin(), "POST", "/api/v1/namespaces/team-a/services", svc)
        .await;
    assert_eq!(code, 400, "{rejected}");
    let generated = json!({"apiVersion":"v1","kind":"Service","metadata":{"generateName":"g".repeat(62)},"spec":{"ports":[{"port":80}]}});
    let created = create_ok(&s, "/api/v1/namespaces/team-a/services", generated).await;
    let name = created
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert_eq!(name.len(), 63, "generated name length: {created}");
}

/// # Panics
/// Panics when unconditional update is not applied to ConfigMap and Secret.
#[tokio::test]
async fn unconditional_update_applies_to_configmap_and_secret() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let mut update = s.configmap("settings", "one").await;
    let path = "/api/v1/namespaces/team-a/configmaps/settings";
    if let Some(meta) = update.get_mut("metadata").and_then(Value::as_object_mut) {
        meta.remove("resourceVersion");
    }
    if let Some(value) = update.pointer_mut("/data/value") {
        *value = json!("two");
    }
    let (code, saved) = s.json(s.admin(), "PUT", path, update).await;
    assert_eq!(code, 200, "{saved}");
    assert_eq!(
        saved.pointer("/data/value"),
        Some(&json!("two")),
        "configmap updated"
    );
    let secret = json!({"apiVersion":"v1","kind":"Secret","metadata":{"name":"token"},"data":{"key":"eA=="}});
    let mut update = create_ok(&s, "/api/v1/namespaces/team-a/secrets", secret).await;
    if let Some(meta) = update.get_mut("metadata").and_then(Value::as_object_mut) {
        meta.remove("resourceVersion");
    }
    if let Some(data) = update.get_mut("data").and_then(Value::as_object_mut) {
        data.insert("key".into(), json!("eQ=="));
    }
    let (code, saved) = s
        .json(
            s.admin(),
            "PUT",
            "/api/v1/namespaces/team-a/secrets/token",
            update,
        )
        .await;
    assert_eq!(code, 200, "{saved}");
    assert_eq!(
        saved.pointer("/data/key"),
        Some(&json!("eQ==")),
        "secret updated"
    );
}

/// # Panics
/// Panics when unconditional update weakens conflicts or Pod CAS.
#[tokio::test]
async fn unconditional_update_keeps_conflicts_and_pod_cas() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let original = s.configmap("settings", "one").await;
    let path = "/api/v1/namespaces/team-a/configmaps/settings";
    let mut stale = original;
    if let Some(meta) = stale.get_mut("metadata").and_then(Value::as_object_mut) {
        meta.insert("resourceVersion".into(), json!("999"));
    }
    let (code, conflict) = s.json(s.admin(), "PUT", path, stale).await;
    assert_eq!(code, 409, "{conflict}");
    let pod = restricted_pod("cas-pod", &json!({}));
    let created = create_ok(&s, "/api/v1/namespaces/team-a/pods", pod).await;
    let mut update = created;
    if let Some(meta) = update.get_mut("metadata").and_then(Value::as_object_mut) {
        meta.remove("resourceVersion");
    }
    let (code, rejected) = s
        .json(
            s.admin(),
            "PUT",
            "/api/v1/namespaces/team-a/pods/cas-pod",
            update,
        )
        .await;
    assert_eq!(code, 400, "{rejected}");
}

/// # Panics
/// Panics when an explicit Accept GET fixture fails to decode.
async fn get_accept(s: &Server, path: &str, accept: &str) -> (u16, Value) {
    let response = s
        .raw(s.admin(), "GET", path, json!({}), &[("accept", accept)])
        .await;
    let code = response.status().as_u16();
    let Ok(collected) = response.into_body().collect().await else {
        return (code, Value::Null);
    };
    (
        code,
        serde_json::from_slice(&collected.to_bytes()).unwrap_or(Value::Null),
    )
}

/// # Panics
/// Panics when unsupported Table Accept requests do not return 406 NotAcceptable.
#[tokio::test]
async fn table_accept_rejects_unsupported_versions_groups_and_q_zero() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let list = "/api/v1/namespaces/team-a/configmaps";
    for accept in [
        "application/json;as=Table;v=v9;g=meta.k8s.io",
        "application/json;as=Table;v=v1;g=other.io",
        "application/json;as=Table;v=v1;g=meta.k8s.io;q=0",
    ] {
        let (code, body) = get_accept(&s, list, accept).await;
        assert_eq!(code, 406, "{accept}: {body}");
        assert_eq!(
            body.pointer("/reason"),
            Some(&json!("NotAcceptable")),
            "{accept}: {body}"
        );
    }
}

/// # Panics
/// Panics when valid Table or fallback Accept requests stop working.
#[tokio::test]
async fn table_accept_preserves_valid_versions_and_fallbacks() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    s.configmap("settings", "one").await;
    let list = "/api/v1/namespaces/team-a/configmaps";
    let (code, table) = get_accept(&s, list, "application/json;as=Table;v=v1;g=meta.k8s.io").await;
    assert_eq!(code, 200, "{table}");
    assert_eq!(table.pointer("/kind"), Some(&json!("Table")), "v1 kind");
    let (code, beta) = get_accept(
        &s,
        list,
        "application/json;as=Table;g=meta.k8s.io;v=v1beta1",
    )
    .await;
    assert_eq!(code, 200, "{beta}");
    assert_eq!(
        beta.pointer("/apiVersion"),
        Some(&json!("meta.k8s.io/v1beta1")),
        "beta version"
    );
    let (code, fallback) = get_accept(
        &s,
        list,
        "application/json;as=Table;v=v9;g=meta.k8s.io,application/json",
    )
    .await;
    assert_eq!(code, 200, "{fallback}");
    assert_eq!(
        fallback.pointer("/kind"),
        Some(&json!("ConfigMapList")),
        "json fallback"
    );
    let (code, wildcard) =
        get_accept(&s, list, "application/json;as=Table;v=v9;g=meta.k8s.io,*/*").await;
    assert_eq!(code, 200, "{wildcard}");
    assert_eq!(
        wildcard.pointer("/kind"),
        Some(&json!("ConfigMapList")),
        "wildcard fallback"
    );
}

/// # Panics
/// Panics when a missing object with Table Accept does not return 404 NotFound.
#[tokio::test]
async fn table_accept_missing_object_returns_404() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let path = "/api/v1/namespaces/team-a/configmaps/missing";
    let (code, body) = get_accept(&s, path, "application/json;as=Table;v=v1;g=meta.k8s.io").await;
    assert_eq!(code, 404, "{body}");
    assert_eq!(
        body.pointer("/reason"),
        Some(&json!("NotFound")),
        "missing object reason: {body}"
    );
}

/// # Panics
/// Panics when kubectl proxy version discovery paths with trailing slash fail.
#[tokio::test]
async fn kubectl_proxy_api_version_trailing_slash_is_served() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let (code, api) = s.json(s.admin(), "GET", "/api/", json!({})).await;
    assert_eq!(code, 200, "{api}");
    assert_eq!(
        api.pointer("/kind"),
        Some(&json!("APIVersions")),
        "/api/ kind: {api}"
    );
    let (code, groups) = s.json(s.admin(), "GET", "/apis/", json!({})).await;
    assert_eq!(code, 200, "{groups}");
    assert_eq!(
        groups.pointer("/kind"),
        Some(&json!("APIGroupList")),
        "/apis/ kind: {groups}"
    );
    let (code, resources) = s.json(s.admin(), "GET", "/api/v1/", json!({})).await;
    assert_eq!(code, 200, "{resources}");
    assert_eq!(
        resources.pointer("/groupVersion"),
        Some(&json!("v1")),
        "/api/v1/ groupVersion: {resources}"
    );
}

fn service_body(name: &str, spec: &Value) -> Value {
    json!({"apiVersion":"v1","kind":"Service","metadata":{"name":name},"spec":spec})
}

async fn replace_service_spec(
    s: &Server,
    path: &str,
    current: &Value,
    spec: Value,
) -> (u16, Value) {
    let mut next = current.clone();
    if let Some(object) = next.as_object_mut() {
        object.insert("spec".into(), spec);
    }
    s.json(s.admin(), "PUT", path, next).await
}

fn spec_string(service: &Value, field: &str) -> String {
    service
        .pointer(&format!("/spec/{field}"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned()
}

fn spec_node_port(service: &Value, index: usize) -> u64 {
    service
        .pointer(&format!("/spec/ports/{index}/nodePort"))
        .and_then(Value::as_u64)
        .unwrap_or(0)
}

fn node_port_absent(service: &Value, index: usize) -> bool {
    service
        .pointer(&format!("/spec/ports/{index}/nodePort"))
        .is_none_or(Value::is_null)
}

async fn external_service(s: &Server, base: &str, name: &str) -> Value {
    let spec = json!({"type":"ExternalName","externalName":"example.invalid"});
    create_ok(s, base, service_body(name, &spec)).await
}

async fn nodeport_service(s: &Server, base: &str, name: &str, node_port: u64) -> Value {
    let spec = json!({"type":"NodePort","ports":[{"name":"http","port":80,"nodePort":node_port}]});
    create_ok(s, base, service_body(name, &spec)).await
}

/// # Panics
/// Panics when the ClusterIP to NodePort transition or ledger check fails.
#[tokio::test]
async fn service_clusterip_to_nodeport_keeps_ip_and_allocates_ports() {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/services";
    let path = format!("{base}/to-nodeport");
    let created = create_ok(
        &s,
        base,
        service_body("to-nodeport", &json!({"ports":[{"name":"http","port":80}]})),
    )
    .await;
    let ip = spec_string(&created, "clusterIP");
    assert!(!ip.is_empty(), "created ClusterIP: {created}");
    let spec = json!({"type":"NodePort","ports":[{"name":"http","port":80,"nodePort":30091},{"name":"admin","port":81}]});
    let (code, updated) = replace_service_spec(&s, &path, &created, spec).await;
    assert_eq!(code, 200, "{updated}");
    assert_eq!(
        spec_string(&updated, "clusterIP"),
        ip,
        "clusterIP preserved"
    );
    assert_eq!(
        spec_node_port(&updated, 0),
        30091,
        "requested nodePort kept"
    );
    let auto = spec_node_port(&updated, 1);
    assert!(
        (30000..=32767).contains(&auto),
        "automatic nodePort: {updated}"
    );
    assert_ne!(auto, 30091, "automatic nodePort distinct: {updated}");
    let conflicting = service_body(
        "claim-30091",
        &json!({"type":"NodePort","ports":[{"name":"http","port":80,"nodePort":30091}]}),
    );
    let (code, refusal) = s.json(s.admin(), "POST", base, conflicting).await;
    assert_eq!(code, 422, "ledger recorded nodePort: {refusal}");
}

/// # Panics
/// Panics when the ClusterIP to LoadBalancer transition fails.
#[tokio::test]
async fn service_clusterip_to_loadbalancer_allocates_nodeport() {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/services";
    let path = format!("{base}/to-lb");
    let created = create_ok(
        &s,
        base,
        service_body("to-lb", &json!({"ports":[{"name":"http","port":80}]})),
    )
    .await;
    let ip = spec_string(&created, "clusterIP");
    assert!(!ip.is_empty(), "created ClusterIP: {created}");
    let spec = json!({"type":"LoadBalancer","ports":[{"name":"http","port":80}]});
    let (code, updated) = replace_service_spec(&s, &path, &created, spec).await;
    assert_eq!(code, 200, "{updated}");
    assert_eq!(
        spec_string(&updated, "clusterIP"),
        ip,
        "clusterIP preserved"
    );
    let node_port = spec_node_port(&updated, 0);
    assert!(
        (30000..=32767).contains(&node_port),
        "LoadBalancer nodePort: {updated}"
    );
}

/// # Panics
/// Panics when NodePort to ClusterIP fails to release and strip its nodePort.
#[tokio::test]
async fn service_nodeport_to_clusterip_releases_and_strips() {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/services";
    let path = format!("{base}/to-cip");
    let created = create_ok(
        &s,
        base,
        service_body(
            "to-cip",
            &json!({"type":"NodePort","ports":[{"name":"http","port":80,"nodePort":30092}]}),
        ),
    )
    .await;
    let ip = spec_string(&created, "clusterIP");
    assert_eq!(spec_node_port(&created, 0), 30092, "created nodePort");
    let spec = json!({"type":"ClusterIP","clusterIP":ip,"ports":[{"name":"http","port":80,"nodePort":30092}]});
    let (code, updated) = replace_service_spec(&s, &path, &created, spec).await;
    assert_eq!(code, 200, "{updated}");
    assert_eq!(
        spec_string(&updated, "clusterIP"),
        ip,
        "clusterIP preserved"
    );
    assert!(
        node_port_absent(&updated, 0),
        "nodePort stripped: {updated}"
    );
    let reused = create_ok(
        &s,
        base,
        service_body(
            "reused-port",
            &json!({"type":"NodePort","ports":[{"name":"http","port":80,"nodePort":30092}]}),
        ),
    )
    .await;
    assert_eq!(spec_node_port(&reused, 0), 30092, "nodePort released");
}

/// # Panics
/// Panics when a patched LoadBalancer to ClusterIP transition leaks fields.
#[tokio::test]
async fn service_loadbalancer_to_clusterip_via_patch_releases_nodeport() {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/services";
    let path = format!("{base}/lb-to-cip");
    let created = create_ok(
        &s,
        base,
        service_body(
            "lb-to-cip",
            &json!({"type":"LoadBalancer","ports":[{"name":"http","port":80}]}),
        ),
    )
    .await;
    let ip = spec_string(&created, "clusterIP");
    let node_port = spec_node_port(&created, 0);
    assert!(
        (30000..=32767).contains(&node_port),
        "LoadBalancer nodePort: {created}"
    );
    let patch = json!({"spec":{"type":"ClusterIP"}});
    let (code, updated) = s
        .patch(s.admin(), &path, "application/merge-patch+json", patch)
        .await;
    assert_eq!(code, 200, "{updated}");
    assert_eq!(
        spec_string(&updated, "clusterIP"),
        ip,
        "clusterIP preserved"
    );
    assert!(
        node_port_absent(&updated, 0),
        "nodePort stripped: {updated}"
    );
    let reuse_spec =
        json!({"type":"NodePort","ports":[{"name":"http","port":80,"nodePort":node_port}]});
    let reused = create_ok(&s, base, service_body("reused-lb-port", &reuse_spec)).await;
    assert_eq!(spec_node_port(&reused, 0), node_port, "nodePort released");
}

/// # Panics
/// Panics when NodePort and LoadBalancer transitions fail to preserve allocations.
#[tokio::test]
async fn service_workload_transitions_between_nodeport_and_loadbalancer() {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/services";
    let path = format!("{base}/swap");
    let created = create_ok(
        &s,
        base,
        service_body(
            "swap",
            &json!({"type":"NodePort","ports":[{"name":"http","port":80,"nodePort":30080}]}),
        ),
    )
    .await;
    let ip = spec_string(&created, "clusterIP");
    assert_eq!(spec_node_port(&created, 0), 30080, "created nodePort");
    let lb_spec = json!({"type":"LoadBalancer","ports":[{"name":"http","port":80}]});
    let (code, updated) = replace_service_spec(&s, &path, &created, lb_spec).await;
    assert_eq!(code, 200, "{updated}");
    assert_eq!(
        spec_string(&updated, "clusterIP"),
        ip,
        "LoadBalancer keeps IP"
    );
    assert_eq!(
        spec_node_port(&updated, 0),
        30080,
        "LoadBalancer keeps nodePort"
    );
    let np_spec = json!({"type":"NodePort","ports":[{"name":"http","port":80}]});
    let (code, back) = replace_service_spec(&s, &path, &updated, np_spec).await;
    assert_eq!(code, 200, "{back}");
    assert_eq!(spec_string(&back, "clusterIP"), ip, "NodePort keeps IP");
    assert_eq!(spec_node_port(&back, 0), 30080, "NodePort keeps nodePort");
}

/// # Panics
/// Panics when NodePort to ExternalName leaks allocations or ledger entries.
#[tokio::test]
async fn service_nodeport_to_external_name_clears_and_releases() {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/services";
    let path = format!("{base}/np-ext");
    let created = create_ok(
        &s,
        base,
        service_body(
            "np-ext",
            &json!({"type":"NodePort","ports":[{"name":"http","port":80,"nodePort":30095}]}),
        ),
    )
    .await;
    let ip = spec_string(&created, "clusterIP");
    let spec = json!({"type":"ExternalName","externalName":"example.invalid","clusterIP":ip,"clusterIPs":[ip],"ports":[{"name":"http","port":80,"nodePort":30095}]});
    let (code, updated) = replace_service_spec(&s, &path, &created, spec).await;
    assert_eq!(code, 200, "{updated}");
    assert!(
        updated
            .pointer("/spec/clusterIP")
            .is_none_or(Value::is_null),
        "clusterIP cleared: {updated}"
    );
    assert!(
        updated
            .pointer("/spec/clusterIPs")
            .is_none_or(Value::is_null),
        "clusterIPs cleared: {updated}"
    );
    assert!(node_port_absent(&updated, 0), "nodePort cleared: {updated}");
    let reused_spec = json!({"type":"NodePort","clusterIP":ip,"ports":[{"name":"http","port":80,"nodePort":30095}]});
    let reused = create_ok(&s, base, service_body("reused-ext", &reused_spec)).await;
    assert_eq!(spec_string(&reused, "clusterIP"), ip, "clusterIP released");
    assert_eq!(spec_node_port(&reused, 0), 30095, "nodePort released");
}

/// # Panics
/// Panics when ClusterIP to ExternalName fails to release its ClusterIP.
#[tokio::test]
async fn service_clusterip_to_external_name_releases_cluster_ip() {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/services";
    let path = format!("{base}/cip-ext");
    let created = create_ok(
        &s,
        base,
        service_body("cip-ext", &json!({"ports":[{"name":"http","port":80}]})),
    )
    .await;
    let ip = spec_string(&created, "clusterIP");
    let spec = json!({"type":"ExternalName","externalName":"example.invalid","clusterIP":ip});
    let (code, updated) = replace_service_spec(&s, &path, &created, spec).await;
    assert_eq!(code, 200, "{updated}");
    assert!(
        updated
            .pointer("/spec/clusterIP")
            .is_none_or(Value::is_null),
        "clusterIP cleared: {updated}"
    );
    let reused_spec = json!({"clusterIP":ip,"ports":[{"name":"http","port":80}]});
    let reused = create_ok(&s, base, service_body("reused-cip", &reused_spec)).await;
    assert_eq!(spec_string(&reused, "clusterIP"), ip, "clusterIP released");
}

/// # Panics
/// Panics when a patched LoadBalancer to ExternalName transition leaks fields.
#[tokio::test]
async fn service_loadbalancer_to_external_name_releases_allocations() {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/services";
    let path = format!("{base}/lb-ext");
    let created = create_ok(
        &s,
        base,
        service_body(
            "lb-ext",
            &json!({"type":"LoadBalancer","ports":[{"name":"http","port":80}]}),
        ),
    )
    .await;
    let ip = spec_string(&created, "clusterIP");
    let node_port = spec_node_port(&created, 0);
    let patch = json!({"spec":{"type":"ExternalName","externalName":"example.invalid"}});
    let (code, updated) = s
        .patch(s.admin(), &path, "application/merge-patch+json", patch)
        .await;
    assert_eq!(code, 200, "{updated}");
    assert!(
        updated
            .pointer("/spec/clusterIP")
            .is_none_or(Value::is_null),
        "clusterIP cleared: {updated}"
    );
    assert!(node_port_absent(&updated, 0), "nodePort cleared: {updated}");
    let reused_spec = json!({"type":"NodePort","clusterIP":ip,"ports":[{"name":"http","port":80,"nodePort":node_port}]});
    let reused = create_ok(&s, base, service_body("reused-lb-ext", &reused_spec)).await;
    assert_eq!(spec_string(&reused, "clusterIP"), ip, "clusterIP released");
    assert_eq!(spec_node_port(&reused, 0), node_port, "nodePort released");
}

/// # Panics
/// Panics when ExternalName to ClusterIP fails to allocate and record fresh IP.
#[tokio::test]
async fn service_external_name_to_clusterip_allocates_and_records() {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/services";
    let path = format!("{base}/ext-cip");
    let created = create_ok(
        &s,
        base,
        service_body(
            "ext-cip",
            &json!({"type":"ExternalName","externalName":"example.invalid"}),
        ),
    )
    .await;
    let spec = json!({"type":"ClusterIP","ports":[{"name":"http","port":80}]});
    let (code, updated) = replace_service_spec(&s, &path, &created, spec).await;
    assert_eq!(code, 200, "{updated}");
    let ip = spec_string(&updated, "clusterIP");
    assert!(!ip.is_empty(), "fresh ClusterIP allocated: {updated}");
    let conflict_spec = json!({"clusterIP":ip,"ports":[{"name":"http","port":80}]});
    let (code, refusal) = s
        .json(
            s.admin(),
            "POST",
            base,
            service_body("claim-ext-ip", &conflict_spec),
        )
        .await;
    assert_eq!(code, 422, "ledger recorded ClusterIP: {refusal}");
}

/// # Panics
/// Panics when ExternalName to NodePort fails to allocate and record fresh fields.
#[tokio::test]
async fn service_external_name_to_nodeport_allocates_and_records() {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/services";
    let path = format!("{base}/ext-np");
    let created = external_service(&s, base, "ext-np").await;
    let spec = json!({"type":"NodePort","ports":[{"name":"http","port":80}]});
    let (code, updated) = replace_service_spec(&s, &path, &created, spec).await;
    assert_eq!(code, 200, "{updated}");
    let ip = spec_string(&updated, "clusterIP");
    assert!(!ip.is_empty(), "fresh ClusterIP allocated: {updated}");
    let node_port = spec_node_port(&updated, 0);
    assert!(
        (30000..=32767).contains(&node_port),
        "fresh nodePort allocated: {updated}"
    );
    let conflict_spec =
        json!({"type":"NodePort","ports":[{"name":"http","port":80,"nodePort":node_port}]});
    let (code, refusal) = s
        .json(
            s.admin(),
            "POST",
            base,
            service_body("claim-ext-np", &conflict_spec),
        )
        .await;
    assert_eq!(code, 422, "ledger recorded nodePort: {refusal}");
}

/// # Panics
/// Panics when ExternalName to LoadBalancer fails to allocate and record fields.
#[tokio::test]
async fn service_external_name_to_loadbalancer_allocates_and_records() {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/services";
    let path = format!("{base}/ext-lb");
    let created = external_service(&s, base, "ext-lb").await;
    let spec = json!({"type":"LoadBalancer","ports":[{"name":"http","port":80}]});
    let (code, updated) = replace_service_spec(&s, &path, &created, spec).await;
    assert_eq!(code, 200, "{updated}");
    let ip = spec_string(&updated, "clusterIP");
    assert!(!ip.is_empty(), "fresh ClusterIP allocated: {updated}");
    let node_port = spec_node_port(&updated, 0);
    assert!(
        (30000..=32767).contains(&node_port),
        "fresh nodePort allocated: {updated}"
    );
    let conflict_spec = json!({"type":"NodePort","clusterIP":ip,"ports":[{"name":"http","port":80,"nodePort":node_port}]});
    let (code, refusal) = s
        .json(
            s.admin(),
            "POST",
            base,
            service_body("claim-ext-lb", &conflict_spec),
        )
        .await;
    assert_eq!(code, 422, "ledger recorded allocations: {refusal}");
}

/// # Panics
/// Panics when invalid or duplicate nodePort transitions are accepted.
#[tokio::test]
async fn service_transition_rejects_invalid_and_duplicate_nodeports() {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/services";
    let _holder = create_ok(
        &s,
        base,
        service_body(
            "holder",
            &json!({"type":"NodePort","ports":[{"name":"http","port":80,"nodePort":30096}]}),
        ),
    )
    .await;
    let path = format!("{base}/candidate");
    let created = create_ok(
        &s,
        base,
        service_body("candidate", &json!({"ports":[{"name":"http","port":80}]})),
    )
    .await;
    let ip = spec_string(&created, "clusterIP");
    for spec in [
        json!({"type":"NodePort","ports":[{"name":"http","port":80,"nodePort":29999}]}),
        json!({"type":"NodePort","ports":[{"name":"http","port":80,"nodePort":30096}]}),
        json!({"type":"NodePort","ports":[{"name":"http","port":80,"nodePort":30097},{"name":"alt","port":81,"nodePort":30097}]}),
    ] {
        let (code, refusal) = replace_service_spec(&s, &path, &created, spec).await;
        assert_eq!(code, 422, "rejected nodePort transition: {refusal}");
    }
    let (code, stored) = s.json(s.admin(), "GET", &path, json!({})).await;
    assert_eq!(code, 200, "{stored}");
    assert_eq!(
        spec_string(&stored, "type"),
        "ClusterIP",
        "stored type unchanged"
    );
    assert_eq!(spec_string(&stored, "clusterIP"), ip, "stored IP unchanged");
}

/// # Panics
/// Panics when existing Services accept clusterIP or externalName mutations.
#[tokio::test]
async fn service_update_rejects_invalid_clusterip_and_external_name() {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/services";
    let path = format!("{base}/mutate");
    let created = create_ok(
        &s,
        base,
        service_body("mutate", &json!({"ports":[{"name":"http","port":80}]})),
    )
    .await;
    let ip = spec_string(&created, "clusterIP");
    let mutated = json!({"clusterIP":"10.43.0.200","ports":[{"name":"http","port":80}]});
    let (code, refusal) = replace_service_spec(&s, &path, &created, mutated).await;
    assert_eq!(code, 422, "clusterIP mutation rejected: {refusal}");
    let bad_ext = json!({"type":"ExternalName","externalName":"bad name","clusterIP":ip});
    let (code, refusal) = replace_service_spec(&s, &path, &created, bad_ext).await;
    assert_eq!(code, 422, "invalid externalName rejected: {refusal}");
    let (code, stored) = s.json(s.admin(), "GET", &path, json!({})).await;
    assert_eq!(code, 200, "{stored}");
    assert_eq!(spec_string(&stored, "clusterIP"), ip, "stored IP unchanged");
    assert_eq!(spec_string(&stored, "type"), "ClusterIP", "type unchanged");
}

/// # Panics
/// Panics when dry-run transitions leak stored or ledger state.
#[tokio::test]
async fn service_dry_run_nodeport_to_clusterip_has_no_side_effects() {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/services";
    let path = format!("{base}/dry-transition");
    let created = nodeport_service(&s, base, "dry-transition", 30098).await;
    let ip = spec_string(&created, "clusterIP");
    let spec = json!({"type":"ClusterIP","ports":[{"name":"http","port":80,"nodePort":30098}]});
    let dry_path = format!("{path}?dryRun=All");
    let (code, dry) = replace_service_spec(&s, &dry_path, &created, spec).await;
    assert_eq!(code, 200, "{dry}");
    assert_eq!(spec_string(&dry, "clusterIP"), ip, "dry-run keeps IP");
    assert!(node_port_absent(&dry, 0), "dry-run strips nodePort: {dry}");
    let (code, stored) = s.json(s.admin(), "GET", &path, json!({})).await;
    assert_eq!(code, 200, "{stored}");
    assert_eq!(
        spec_string(&stored, "type"),
        "NodePort",
        "stored type intact"
    );
    assert_eq!(spec_node_port(&stored, 0), 30098, "stored nodePort intact");
    let conflict_spec =
        json!({"type":"NodePort","ports":[{"name":"http","port":80,"nodePort":30098}]});
    let (code, refusal) = s
        .json(
            s.admin(),
            "POST",
            base,
            service_body("claim-dry", &conflict_spec),
        )
        .await;
    assert_eq!(code, 422, "dry-run kept allocation reserved: {refusal}");
}

/// # Panics
/// Panics when a dry-run ExternalName transition reserves a fresh ClusterIP.
#[tokio::test]
async fn service_dry_run_external_name_transition_does_not_reserve() {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/services";
    let path = format!("{base}/dry-ext");
    let created = external_service(&s, base, "dry-ext").await;
    let spec = json!({"type":"ClusterIP","ports":[{"name":"http","port":80}]});
    let dry_path = format!("{path}?dryRun=All");
    let (code, dry) = replace_service_spec(&s, &dry_path, &created, spec).await;
    assert_eq!(code, 200, "{dry}");
    let allocated = spec_string(&dry, "clusterIP");
    assert!(!allocated.is_empty(), "dry-run allocates ClusterIP: {dry}");
    let (code, stored) = s.json(s.admin(), "GET", &path, json!({})).await;
    assert_eq!(code, 200, "{stored}");
    assert_eq!(
        spec_string(&stored, "type"),
        "ExternalName",
        "stored type intact"
    );
    let real = create_ok(
        &s,
        base,
        service_body("after-dry", &json!({"ports":[{"name":"http","port":80}]})),
    )
    .await;
    assert_eq!(
        spec_string(&real, "clusterIP"),
        allocated,
        "dry-run did not reserve ClusterIP"
    );
}

/// # Panics
/// Panics when a NodePort update accepts a clusterIP mutation.
#[tokio::test]
async fn service_nodeport_update_rejects_clusterip_mutation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/services";
    let path = format!("{base}/mutate-np");
    let service = nodeport_service(&s, base, "mutate-np", 30094).await;
    let ip = spec_string(&service, "clusterIP");
    let spec = json!({"type":"NodePort","clusterIP":"10.43.0.201","ports":[{"name":"http","port":80,"nodePort":30094}]});
    let (code, refusal) = replace_service_spec(&s, &path, &service, spec).await;
    assert_eq!(code, 422, "NodePort clusterIP mutation rejected: {refusal}");
    let (_, stored) = s.json(s.admin(), "GET", &path, json!({})).await;
    assert_eq!(spec_string(&stored, "clusterIP"), ip, "NodePort IP intact");
}

/// # Panics
/// Panics when a LoadBalancer update accepts a clusterIP mutation.
#[tokio::test]
async fn service_loadbalancer_update_rejects_clusterip_mutation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/services";
    let path = format!("{base}/mutate-lb");
    let service = create_ok(
        &s,
        base,
        service_body(
            "mutate-lb",
            &json!({"type":"LoadBalancer","ports":[{"name":"http","port":80}]}),
        ),
    )
    .await;
    let ip = spec_string(&service, "clusterIP");
    let node_port = spec_node_port(&service, 0);
    let spec = json!({"type":"LoadBalancer","clusterIP":"10.43.0.202","ports":[{"name":"http","port":80,"nodePort":node_port}]});
    let (code, refusal) = replace_service_spec(&s, &path, &service, spec).await;
    assert_eq!(
        code, 422,
        "LoadBalancer clusterIP mutation rejected: {refusal}"
    );
    let (_, stored) = s.json(s.admin(), "GET", &path, json!({})).await;
    assert_eq!(
        spec_string(&stored, "clusterIP"),
        ip,
        "LoadBalancer IP intact"
    );
}

/// # Panics
/// Panics when a NodePort update accepts a duplicate or immutable nodePort.
#[tokio::test]
async fn service_nodeport_update_rejects_duplicate_and_immutable_ports() {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/services";
    let _holder = create_ok(
        &s,
        base,
        service_body(
            "holder-port",
            &json!({"type":"NodePort","ports":[{"name":"http","port":80,"nodePort":30093}]}),
        ),
    )
    .await;
    let path = format!("{base}/update-port");
    let created = create_ok(
        &s,
        base,
        service_body(
            "update-port",
            &json!({"type":"NodePort","ports":[{"name":"http","port":80,"nodePort":30099}]}),
        ),
    )
    .await;
    for node_port in [30093, 30094] {
        let spec =
            json!({"type":"NodePort","ports":[{"name":"http","port":80,"nodePort":node_port}]});
        let (code, refusal) = replace_service_spec(&s, &path, &created, spec).await;
        assert_eq!(code, 422, "rejected nodePort {node_port}: {refusal}");
    }
    let (_, stored) = s.json(s.admin(), "GET", &path, json!({})).await;
    assert_eq!(spec_node_port(&stored, 0), 30099, "stored nodePort intact");
}

const TOKEN_REVIEW: &str = "/apis/authentication.k8s.io/v1/tokenreviews";

async fn review_server() -> Option<(tempfile::TempDir, Server)> {
    let dir = tempfile::tempdir().ok()?;
    let server = Server::start(dir.path()).await;
    Some((dir, server))
}

/// # Panics
/// Panics when the ServiceAccount token cannot be issued.
async fn issue_default_token(s: &Server) -> Option<String> {
    let body = json!({"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":600}});
    let (code, issued) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/default/serviceaccounts/default/token",
            body,
        )
        .await;
    assert_eq!(code, 201, "{issued}");
    issued
        .pointer("/status/token")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn token_review_body(token: &str, audiences: Option<&[&str]>) -> Value {
    let mut spec = json!({"token": token});
    if let (Some(object), Some(audiences)) = (spec.as_object_mut(), audiences) {
        object.insert("audiences".into(), json!(audiences));
    }
    json!({"apiVersion":"authentication.k8s.io/v1","kind":"TokenReview","spec":spec})
}

async fn post_review(s: &Server, client: rustls::ClientConfig, body: Value) -> (u16, Value) {
    s.json(client, "POST", TOKEN_REVIEW, body).await
}

fn field<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    value.pointer(path)
}

fn revision(value: &Value) -> Option<&Value> {
    value.pointer("/metadata/resourceVersion")
}

fn has_group(groups: &Value, name: &str) -> bool {
    groups
        .pointer("/groups")
        .and_then(Value::as_array)
        .is_some_and(|items| {
            items
                .iter()
                .any(|group| group.pointer("/name") == Some(&json!(name)))
        })
}

fn resource_entry<'a>(list: &'a Value, name: &str) -> Option<&'a Value> {
    list.pointer("/resources")
        .and_then(Value::as_array)
        .and_then(|items| {
            items
                .iter()
                .find(|item| item.pointer("/name") == Some(&json!(name)))
        })
}

/// # Panics
/// Panics when a TokenReview fails to report generic unauthenticated status.
fn assert_unauthenticated(result: &Value, context: &str) {
    assert_eq!(
        field(result, "/status/authenticated"),
        Some(&json!(false)),
        "{context}: {result}"
    );
    assert_eq!(
        field(result, "/status/error"),
        Some(&json!("token is not valid")),
        "{context}: {result}"
    );
}

/// # Panics
/// Panics when a TokenReview response echoes token material.
fn assert_no_token_echo(result: &Value, token: &str, context: &str) {
    let text = serde_json::to_string(result).unwrap_or_default();
    if !token.is_empty() {
        assert!(!text.contains(token), "{context}: {text}");
    }
}

async fn default_account_uid(s: &Server) -> Option<String> {
    let (_, account) = s
        .json(
            s.admin(),
            "GET",
            "/api/v1/namespaces/default/serviceaccounts/default",
            json!({}),
        )
        .await;
    account
        .pointer("/metadata/uid")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// # Panics
/// Panics when TokenReview identity fields are missing or wrong.
fn assert_service_account_identity(result: &Value, uid: &str) {
    assert_eq!(
        field(result, "/status/authenticated"),
        Some(&json!(true)),
        "{result}"
    );
    assert_eq!(
        field(result, "/status/user/username"),
        Some(&json!("system:serviceaccount:default:default")),
        "{result}"
    );
    assert_eq!(
        field(result, "/status/user/uid"),
        Some(&json!(uid)),
        "{result}"
    );
    assert_eq!(
        field(result, "/status/user/groups"),
        Some(&json!([
            "system:serviceaccounts",
            "system:serviceaccounts:default",
            "system:authenticated"
        ])),
        "{result}"
    );
    assert_eq!(
        field(result, "/status/audiences"),
        Some(&json!(["https://kubernetes.default.svc"])),
        "{result}"
    );
}

async fn expire_first_token(store: &std::sync::Arc<dyn h3s_storage::Storage>) -> bool {
    let select = h3s_storage::ListSelect::new("/registry/h3s-bound-tokens/");
    let Ok(list) = h3s_storage::Storage::list(store.as_ref(), select).await else {
        return false;
    };
    let Some(saved) = list.items.into_iter().next() else {
        return false;
    };
    let Ok(mut record) = serde_json::from_slice::<Value>(&saved.value) else {
        return false;
    };
    if let Some(object) = record.as_object_mut() {
        object.insert("expiration".into(), json!(0));
    }
    let Ok(bytes) = serde_json::to_vec(&record) else {
        return false;
    };
    let updated = h3s_storage::StoredObject {
        key: saved.key.clone(),
        value: bytes,
        revision: 0,
    };
    h3s_storage::Storage::update(store.as_ref(), updated, saved.revision)
        .await
        .is_ok()
}

/// # Panics
/// Panics when TokenReview discovery entries drift.
#[tokio::test]
async fn token_review_discovery_lists_create_only_resource() {
    let Some((_dir, s)) = review_server().await else {
        return;
    };
    let (code, groups) = s.json(s.admin(), "GET", "/apis", json!({})).await;
    assert_eq!(code, 200, "{groups}");
    assert!(has_group(&groups, "authentication.k8s.io"), "{groups}");
    let (code, group) = s
        .json(s.admin(), "GET", "/apis/authentication.k8s.io", json!({}))
        .await;
    assert_eq!(code, 200, "{group}");
    let (code, list) = s
        .json(
            s.admin(),
            "GET",
            "/apis/authentication.k8s.io/v1",
            json!({}),
        )
        .await;
    assert_eq!(code, 200, "{list}");
    let entry = resource_entry(&list, "tokenreviews");
    assert_eq!(
        entry.and_then(|e| e.pointer("/kind")),
        Some(&json!("TokenReview")),
        "{list}"
    );
    assert_eq!(
        entry.and_then(|e| e.pointer("/namespaced")),
        Some(&json!(false)),
        "{list}"
    );
    assert_eq!(
        entry.and_then(|e| e.pointer("/verbs")),
        Some(&json!(["create"])),
        "{list}"
    );
}

/// # Panics
/// Panics when TokenReview accepts a non-POST method.
#[tokio::test]
async fn token_review_rejects_non_post_methods() {
    let Some((_dir, s)) = review_server().await else {
        return;
    };
    for method in ["GET", "PUT", "PATCH", "DELETE"] {
        let (code, body) = s.json(s.admin(), method, TOKEN_REVIEW, json!({})).await;
        assert_eq!(code, 405, "{method}: {body}");
        assert_eq!(
            field(&body, "/reason"),
            Some(&json!("MethodNotAllowed")),
            "{method}: {body}"
        );
    }
}

/// # Panics
/// Panics when a valid ServiceAccount token is not authenticated.
#[tokio::test]
async fn token_review_authenticates_service_account_token() {
    let Some((_dir, s)) = review_server().await else {
        return;
    };
    let Some(token) = issue_default_token(&s).await else {
        return;
    };
    let Some(uid) = default_account_uid(&s).await else {
        return;
    };
    let body = token_review_body(&token, Some(&["https://kubernetes.default.svc"]));
    let (code, result) = post_review(&s, s.admin(), body).await;
    assert_eq!(code, 201, "{result}");
    assert_eq!(
        field(&result, "/kind"),
        Some(&json!("TokenReview")),
        "{result}"
    );
    assert_service_account_identity(&result, &uid);
}

/// # Panics
/// Panics when TokenReview echoes tokens or mutates storage.
#[tokio::test]
async fn token_review_strips_token_and_keeps_storage_revision() {
    let Some((_dir, s)) = review_server().await else {
        return;
    };
    let Some(token) = issue_default_token(&s).await else {
        return;
    };
    let (_, before) = s
        .json(s.admin(), "GET", "/api/v1/namespaces", json!({}))
        .await;
    let (code, result) = post_review(&s, s.admin(), token_review_body(&token, None)).await;
    assert_eq!(code, 201, "{result}");
    assert!(field(&result, "/spec/token").is_none(), "{result}");
    assert_no_token_echo(&result, &token, "valid review");
    let (_, after) = s
        .json(s.admin(), "GET", "/api/v1/namespaces", json!({}))
        .await;
    assert_eq!(
        revision(&before),
        revision(&after),
        "TokenReview changed storage revision"
    );
}

/// # Panics
/// Panics when invalid tokens are accepted or echoed.
#[tokio::test]
async fn token_review_rejects_invalid_tokens_without_echo() {
    let Some((_dir, s)) = review_server().await else {
        return;
    };
    let invalid = "0123456789abcdef0123456789abcdef";
    let (_, before) = s
        .json(s.admin(), "GET", "/api/v1/namespaces", json!({}))
        .await;
    for presented in ["", "short", invalid] {
        let (code, result) = post_review(&s, s.admin(), token_review_body(presented, None)).await;
        assert_eq!(code, 201, "{presented}: {result}");
        assert_unauthenticated(&result, presented);
        assert_no_token_echo(&result, presented, "invalid review");
    }
    let (_, after) = s
        .json(s.admin(), "GET", "/api/v1/namespaces", json!({}))
        .await;
    assert_eq!(
        revision(&before),
        revision(&after),
        "invalid review changed storage revision"
    );
}

/// # Panics
/// Panics when audience mismatches are authenticated or echoed.
#[tokio::test]
async fn token_review_rejects_audience_mismatch_without_echo() {
    let Some((_dir, s)) = review_server().await else {
        return;
    };
    let Some(token) = issue_default_token(&s).await else {
        return;
    };
    let body = token_review_body(&token, Some(&["other-audience"]));
    let (code, result) = post_review(&s, s.admin(), body).await;
    assert_eq!(code, 201, "{result}");
    assert_unauthenticated(&result, "audience mismatch");
    assert_no_token_echo(&result, &token, "audience mismatch");
}

/// # Panics
/// Panics when an unprivileged caller can invoke TokenReview.
#[tokio::test]
async fn token_review_unprivileged_caller_is_forbidden() {
    let Some((_dir, s)) = review_server().await else {
        return;
    };
    let Some(token) = issue_default_token(&s).await else {
        return;
    };
    let Ok(reviewer) = s.pki.issue_client("reviewer", None) else {
        return;
    };
    let Ok(client) = s.pki.client_config(Some(&reviewer)) else {
        return;
    };
    let body = token_review_body(&token, None);
    let (code, response) = post_review(&s, client, body).await;
    assert_eq!(code, 403, "{response}");
    assert_eq!(
        field(&response, "/reason"),
        Some(&json!("Forbidden")),
        "{response}"
    );
    assert_no_token_echo(&response, &token, "forbidden review");
}

/// # Panics
/// Panics when an expired bound token is accepted or echoed.
#[tokio::test]
async fn token_review_expired_token_is_unauthenticated_without_echo() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let Some((pki, store)) = common::shared_registry(dir.path()).await else {
        return;
    };
    let s = Server::start_with_store(
        std::sync::Arc::clone(&pki),
        std::sync::Arc::clone(&store),
        None,
    )
    .await;
    let Some(token) = issue_default_token(&s).await else {
        return;
    };
    if !expire_first_token(&store).await {
        return;
    }
    let (code, result) = post_review(&s, s.admin(), token_review_body(&token, None)).await;
    assert_eq!(code, 201, "{result}");
    assert_unauthenticated(&result, "expired token");
    assert_no_token_echo(&result, &token, "expired review");
}

const SAR: &str = "/apis/authorization.k8s.io/v1/subjectaccessreviews";
const SSAR: &str = "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews";

fn resource_attrs(group: &str, resource: &str, namespace: &str, verb: &str, name: &str) -> Value {
    json!({
        "group": group, "resource": resource, "namespace": namespace,
        "verb": verb, "name": name
    })
}

fn review_body(kind: &str, spec: &Value) -> Value {
    json!({"apiVersion":"authorization.k8s.io/v1","kind":kind,"spec":spec})
}

async fn post_review_path(
    s: &Server,
    client: rustls::ClientConfig,
    path: &str,
    kind: &str,
    spec: Value,
) -> (u16, Value) {
    s.json(client, "POST", path, review_body(kind, &spec)).await
}

/// # Panics
/// Panics when a review decision status field is missing or inconsistent.
fn assert_decision(result: &Value, allowed: bool, context: &str) {
    assert_eq!(
        field(result, "/status/allowed"),
        Some(&json!(allowed)),
        "{context}: {result}"
    );
    assert_eq!(
        field(result, "/status/denied"),
        Some(&json!(!allowed)),
        "{context}: {result}"
    );
    assert!(
        field(result, "/status/reason")
            .and_then(Value::as_str)
            .is_some_and(|reason| !reason.is_empty()),
        "{context}: {result}"
    );
}

/// # Panics
/// Panics when authorization review discovery entries drift.
#[tokio::test]
async fn authorization_review_discovery_lists_create_only_resources() {
    let Some((_dir, s)) = review_server().await else {
        return;
    };
    let (code, groups) = s.json(s.admin(), "GET", "/apis", json!({})).await;
    assert_eq!(code, 200, "{groups}");
    assert!(has_group(&groups, "authorization.k8s.io"), "{groups}");
    assert!(!has_group(&groups, ""), "empty group leaked: {groups}");
    let (code, group) = s
        .json(s.admin(), "GET", "/apis/authorization.k8s.io", json!({}))
        .await;
    assert_eq!(code, 200, "{group}");
    let (code, list) = s
        .json(s.admin(), "GET", "/apis/authorization.k8s.io/v1", json!({}))
        .await;
    assert_eq!(code, 200, "{list}");
    for (name, namespaced) in [
        ("subjectaccessreviews", false),
        ("selfsubjectaccessreviews", false),
        ("localsubjectaccessreviews", true),
    ] {
        let entry = resource_entry(&list, name);
        assert_eq!(
            entry.and_then(|e| e.pointer("/verbs")),
            Some(&json!(["create"])),
            "{name}: {list}"
        );
        assert_eq!(
            entry.and_then(|e| e.pointer("/namespaced")),
            Some(&json!(namespaced)),
            "{name}: {list}"
        );
    }
}

/// # Panics
/// Panics when authorization review endpoints accept non-POST methods.
#[tokio::test]
async fn authorization_review_rejects_non_post_methods() {
    let Some((_dir, s)) = review_server().await else {
        return;
    };
    for path in [SAR, SSAR] {
        for method in ["GET", "DELETE"] {
            let (code, body) = s.json(s.admin(), method, path, json!({})).await;
            assert_eq!(code, 405, "{method} {path}: {body}");
            assert_eq!(
                field(&body, "/reason"),
                Some(&json!("MethodNotAllowed")),
                "{method} {path}: {body}"
            );
        }
    }
}

/// # Panics
/// Panics when SubjectAccessReview resource RBAC decisions are wrong.
#[tokio::test]
async fn subject_review_evaluates_resource_attributes_and_keeps_revision() {
    let Some((_dir, s)) = review_server().await else {
        return;
    };
    s.namespace("team-a").await;
    seed_reader_grant(&s, "alice").await;
    let (_, before) = s
        .json(s.admin(), "GET", "/api/v1/namespaces", json!({}))
        .await;
    let allowed_attrs = resource_attrs("", "configmaps", "team-a", "get", "settings");
    let allowed_spec = json!({"user":"alice","groups":[],"resourceAttributes":allowed_attrs});
    let (code, result) =
        post_review_path(&s, s.admin(), SAR, "SubjectAccessReview", allowed_spec).await;
    assert_eq!(code, 201, "{result}");
    assert_decision(&result, true, "allowed resource SAR");
    let denied_attrs = resource_attrs("", "configmaps", "team-a", "delete", "settings");
    let denied_spec = json!({"user":"alice","groups":[],"resourceAttributes":denied_attrs});
    let (code, result) =
        post_review_path(&s, s.admin(), SAR, "SubjectAccessReview", denied_spec).await;
    assert_eq!(code, 201, "{result}");
    assert_decision(&result, false, "denied resource SAR");
    let (_, after) = s
        .json(s.admin(), "GET", "/api/v1/namespaces", json!({}))
        .await;
    assert_eq!(
        revision(&before),
        revision(&after),
        "SAR changed storage revision"
    );
}

/// # Panics
/// Panics when SubjectAccessReview non-resource RBAC decisions are wrong.
#[tokio::test]
async fn subject_review_evaluates_non_resource_attributes() {
    let Some((_dir, s)) = review_server().await else {
        return;
    };
    let allowed = json!({"user":"alice","groups":["system:authenticated"],"nonResourceAttributes":{"path":"/api","verb":"get"}});
    let (code, result) = post_review_path(&s, s.admin(), SAR, "SubjectAccessReview", allowed).await;
    assert_eq!(code, 201, "{result}");
    assert_decision(&result, true, "allowed non-resource SAR");
    let denied = json!({"user":"alice","groups":["system:authenticated"],"nonResourceAttributes":{"path":"/metrics","verb":"get"}});
    let (code, result) = post_review_path(&s, s.admin(), SAR, "SubjectAccessReview", denied).await;
    assert_eq!(code, 201, "{result}");
    assert_decision(&result, false, "denied non-resource SAR");
    let empty = json!({"user":"alice","groups":[]});
    let (code, result) = post_review_path(&s, s.admin(), SAR, "SubjectAccessReview", empty).await;
    assert_eq!(code, 201, "{result}");
    assert_decision(&result, false, "missing attributes SAR");
}

/// # Panics
/// Panics when NodeAuthorizer decisions for node identities are wrong.
#[tokio::test]
async fn subject_review_enforces_node_authorizer_for_node_identity() {
    let Some((_dir, s)) = review_server().await else {
        return;
    };
    let own = json!({"user":"system:node:worker","groups":["system:nodes","system:authenticated"],"resourceAttributes":resource_attrs("", "nodes", "", "get", "worker")});
    let (code, result) = post_review_path(&s, s.admin(), SAR, "SubjectAccessReview", own).await;
    assert_eq!(code, 201, "{result}");
    assert_decision(&result, true, "node own-node SAR");
    let foreign = json!({"user":"system:node:worker","groups":["system:nodes","system:authenticated"],"resourceAttributes":resource_attrs("", "nodes", "", "get", "other")});
    let (code, result) = post_review_path(&s, s.admin(), SAR, "SubjectAccessReview", foreign).await;
    assert_eq!(code, 201, "{result}");
    assert_decision(&result, false, "node foreign-node SAR");
    let unknown = json!({"user":"system:node:worker","groups":["system:nodes","system:authenticated"],"resourceAttributes":resource_attrs("example.com", "widgets", "default", "get", "x")});
    let (code, result) = post_review_path(&s, s.admin(), SAR, "SubjectAccessReview", unknown).await;
    assert_eq!(code, 201, "{result}");
    assert_decision(&result, false, "node unknown-resource SAR");
}

/// # Panics
/// Panics when NodeAuthorizer Pod relationship decisions are wrong.
#[tokio::test]
async fn subject_review_node_authorizer_allows_only_related_pods() {
    let Some((_dir, s)) = review_server().await else {
        return;
    };
    let mut pod = restricted_pod("node-pod", &json!({}));
    if let Some(spec) = pod.get_mut("spec").and_then(Value::as_object_mut) {
        spec.insert("nodeName".into(), json!("worker"));
    }
    let _created = create_ok(&s, "/api/v1/namespaces/default/pods", pod).await;
    let groups = json!(["system:nodes", "system:authenticated"]);
    let assigned = json!({"user":"system:node:worker","groups":groups.clone(),"resourceAttributes":resource_attrs("", "pods", "default", "get", "node-pod")});
    let (code, result) =
        post_review_path(&s, s.admin(), SAR, "SubjectAccessReview", assigned).await;
    assert_eq!(code, 201, "{result}");
    assert_decision(&result, true, "node assigned pod SAR");
    let other = json!({"user":"system:node:worker","groups":groups,"resourceAttributes":resource_attrs("", "pods", "default", "get", "other-pod")});
    let (code, result) = post_review_path(&s, s.admin(), SAR, "SubjectAccessReview", other).await;
    assert_eq!(code, 201, "{result}");
    assert_decision(&result, false, "node unassigned pod SAR");
}

/// # Panics
/// Panics when an unprivileged caller can create a SubjectAccessReview.
#[tokio::test]
async fn subject_review_unprivileged_caller_is_forbidden() {
    let Some((_dir, s)) = review_server().await else {
        return;
    };
    let Ok(reviewer) = s.pki.issue_client("reviewer", None) else {
        return;
    };
    let Ok(client) = s.pki.client_config(Some(&reviewer)) else {
        return;
    };
    let spec = json!({"user":"alice","resourceAttributes":resource_attrs("", "configmaps", "default", "get", "settings")});
    let (code, response) = post_review_path(&s, client, SAR, "SubjectAccessReview", spec).await;
    assert_eq!(code, 403, "{response}");
    assert_eq!(
        field(&response, "/reason"),
        Some(&json!("Forbidden")),
        "{response}"
    );
}

/// # Panics
/// Panics when SelfSubjectAccessReview trusts spoofed or wrong subjects.
#[tokio::test]
async fn self_subject_review_evaluates_caller_and_ignores_spoofed_user() {
    let Some((_dir, s)) = review_server().await else {
        return;
    };
    let Ok(reviewer) = s.pki.issue_client("reviewer", None) else {
        return;
    };
    let Ok(client) = s.pki.client_config(Some(&reviewer)) else {
        return;
    };
    let spoofed = json!({"user":"system:admin","groups":["system:masters"],"resourceAttributes":resource_attrs("", "secrets", "default", "get", "any")});
    let (code, result) =
        post_review_path(&s, client.clone(), SSAR, "SelfSubjectAccessReview", spoofed).await;
    assert_eq!(code, 201, "{result}");
    assert_decision(&result, false, "spoofed SSAR must use caller");
    let own_nonresource =
        json!({"user":"nobody","groups":[],"nonResourceAttributes":{"path":"/api","verb":"get"}});
    let (code, result) =
        post_review_path(&s, client, SSAR, "SelfSubjectAccessReview", own_nonresource).await;
    assert_eq!(code, 201, "{result}");
    assert_decision(&result, true, "caller own non-resource permission");
    let admin_spoof = json!({"user":"nobody","groups":[],"resourceAttributes":resource_attrs("", "secrets", "default", "get", "any")});
    let (code, result) =
        post_review_path(&s, s.admin(), SSAR, "SelfSubjectAccessReview", admin_spoof).await;
    assert_eq!(code, 201, "{result}");
    assert_decision(&result, true, "admin caller evaluated as self");
}

const CSR_BASE: &str = "/apis/certificates.k8s.io/v1/certificatesigningrequests";
const CSR_SIGNER: &str = "kubernetes.io/kube-apiserver-client";

fn valid_csr_pem() -> Option<String> {
    let (_key, csr) = h3s_certs::node_key_and_csr().ok()?;
    Some(csr)
}

fn encoded_csr() -> Option<String> {
    Some(STANDARD.encode(valid_csr_pem()?))
}

fn csr_body(name: &str, request: &str) -> Value {
    json!({
        "apiVersion": "certificates.k8s.io/v1",
        "kind": "CertificateSigningRequest",
        "metadata": {"name": name},
        "spec": {
            "request": request,
            "signerName": CSR_SIGNER,
            "usages": ["digital signature", "client auth"]
        }
    })
}

fn csr_envelope(pool: &DescriptorPool, object: &DynamicMessage) -> Option<Vec<u8>> {
    let mut meta =
        DynamicMessage::new(pool.get_message_by_name("k8s.io.apimachinery.pkg.runtime.TypeMeta")?);
    meta.set_field_by_name("apiVersion", Pb::String("certificates.k8s.io/v1".into()));
    meta.set_field_by_name("kind", Pb::String("CertificateSigningRequest".into()));
    let mut envelope =
        DynamicMessage::new(pool.get_message_by_name("k8s.io.apimachinery.pkg.runtime.Unknown")?);
    envelope.set_field_by_name("typeMeta", Pb::Message(meta));
    envelope.set_field_by_name("raw", Pb::Bytes(object.encode_to_vec().into()));
    let mut wire = b"k8s\0".to_vec();
    wire.extend(envelope.encode_to_vec());
    Some(wire)
}

fn csr_protobuf(
    pem: &str,
    name: &str,
    rv: Option<&str>,
    username: Option<&str>,
    groups: &[String],
) -> Option<Vec<u8>> {
    let pool =
        DescriptorPool::decode(include_bytes!("../proto/kubernetes-v1.34.bin").as_ref()).ok()?;
    let mut metadata = DynamicMessage::new(
        pool.get_message_by_name("k8s.io.apimachinery.pkg.apis.meta.v1.ObjectMeta")?,
    );
    metadata.set_field_by_name("name", Pb::String(name.into()));
    if let Some(rv) = rv {
        metadata.set_field_by_name("resourceVersion", Pb::String(rv.into()));
    }
    let mut spec = DynamicMessage::new(
        pool.get_message_by_name("k8s.io.api.certificates.v1.CertificateSigningRequestSpec")?,
    );
    spec.set_field_by_name("request", Pb::Bytes(pem.as_bytes().to_vec().into()));
    spec.set_field_by_name("signerName", Pb::String(CSR_SIGNER.into()));
    if let Some(username) = username {
        spec.set_field_by_name("username", Pb::String(username.into()));
    }
    if !groups.is_empty() {
        spec.set_field_by_name(
            "groups",
            Pb::List(groups.iter().map(|g| Pb::String(g.clone())).collect()),
        );
    }
    let mut object = DynamicMessage::new(
        pool.get_message_by_name("k8s.io.api.certificates.v1.CertificateSigningRequest")?,
    );
    object.set_field_by_name("metadata", Pb::Message(metadata));
    object.set_field_by_name("spec", Pb::Message(spec));
    csr_envelope(&pool, &object)
}

async fn csr_protobuf_request(s: &Server, method: &str, path: &str, body: Vec<u8>) -> (u16, Value) {
    let response = s
        .raw_bytes(
            s.admin(),
            method,
            path,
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

async fn csr_protobuf_create(s: &Server, name: &str, pem: &str) -> Option<(u16, Value)> {
    let wire = csr_protobuf(pem, name, None, None, &[])?;
    Some(csr_protobuf_request(s, "POST", CSR_BASE, wire).await)
}

async fn grant_csr(s: &Server, role: &str, resources: &[&str]) -> bool {
    let rules = json!([{
        "apiGroups": ["certificates.k8s.io"],
        "resources": resources,
        "verbs": ["create", "get", "update", "patch"]
    }]);
    let role_body = json!({
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRole",
        "metadata": {"name": role},
        "rules": rules
    });
    let roles_path = "/apis/rbac.authorization.k8s.io/v1/clusterroles";
    if s.json(s.admin(), "POST", roles_path, role_body).await.0 != 201 {
        return false;
    }
    let binding = json!({
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRoleBinding",
        "metadata": {"name": role},
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role},
        "subjects": [{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "alice"}]
    });
    let bindings_path = "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings";
    s.json(s.admin(), "POST", bindings_path, binding).await.0 == 201
}

async fn alice_client(s: &Server) -> Option<rustls::ClientConfig> {
    let alice = s.pki.issue_client("alice", Some("developers")).ok()?;
    s.pki.client_config(Some(&alice)).ok()
}

fn csr_groups(created: &Value) -> Vec<String> {
    created
        .pointer("/spec/groups")
        .and_then(Value::as_array)
        .map_or(Vec::new(), |list| {
            list.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
}

fn with_spec_field(base: &Value, field: &str, value: Value) -> Value {
    let mut changed = base.clone();
    if let Some(spec) = changed.get_mut("spec").and_then(Value::as_object_mut) {
        spec.insert(field.into(), value);
    }
    changed
}

fn with_status(base: &Value, status: Value) -> Value {
    let mut changed = base.clone();
    if let Some(object) = changed.as_object_mut() {
        object.insert("status".into(), status);
    }
    changed
}

/// # Panics
/// Panics when CSR discovery lacks resource metadata or short name.
#[tokio::test]
async fn csr_discovery_lists_resource_short_name() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let (code, discovery) = s
        .json(s.admin(), "GET", "/apis/certificates.k8s.io/v1", json!({}))
        .await;
    assert_eq!(code, 200, "{discovery}");
    let resources = discovery
        .get("resources")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let entry = resources
        .iter()
        .find(|r| r.pointer("/name") == Some(&json!("certificatesigningrequests")));
    assert_eq!(
        entry.and_then(|v| v.pointer("/kind")),
        Some(&json!("CertificateSigningRequest")),
        "kind"
    );
    assert_eq!(
        entry.and_then(|v| v.pointer("/namespaced")),
        Some(&json!(false)),
        "cluster-scoped"
    );
    assert_eq!(
        entry.and_then(|v| v.pointer("/shortNames/0")),
        Some(&json!("csr")),
        "short name"
    );
}

/// # Panics
/// Panics when CSR discovery omits status/approval subresources or group.
#[tokio::test]
async fn csr_discovery_advertises_group_and_subresources() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let (code, discovery) = s
        .json(s.admin(), "GET", "/apis/certificates.k8s.io/v1", json!({}))
        .await;
    assert_eq!(code, 200, "{discovery}");
    let resources = discovery
        .get("resources")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    for name in [
        "certificatesigningrequests/status",
        "certificatesigningrequests/approval",
    ] {
        assert!(
            resources
                .iter()
                .any(|r| r.pointer("/name") == Some(&json!(name))),
            "discovery includes {name}"
        );
    }
    let (code, groups) = s.json(s.admin(), "GET", "/apis", json!({})).await;
    assert_eq!(code, 200, "{groups}");
    assert!(
        groups
            .pointer("/groups")
            .and_then(Value::as_array)
            .is_some_and(|list| list
                .iter()
                .any(|g| g.pointer("/name") == Some(&json!("certificates.k8s.io")))),
        "certificates group advertised"
    );
}

/// # Panics
/// Panics when JSON CSR create/get breaks or server identity is not populated.
#[tokio::test]
async fn csr_json_create_and_get_populate_identity() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let Some(request) = encoded_csr() else {
        return;
    };
    let body = with_spec_field(
        &with_spec_field(&csr_body("json-csr", &request), "username", json!("forged")),
        "groups",
        json!(["forged-group"]),
    );
    let (code, created) = s.json(s.admin(), "POST", CSR_BASE, body).await;
    assert_eq!(code, 201, "{created}");
    assert_eq!(
        created.pointer("/spec/username"),
        Some(&json!("h3s-admin")),
        "server username"
    );
    let groups = csr_groups(&created);
    assert!(
        groups.iter().any(|g| g == "system:masters") && !groups.iter().any(|g| g == "forged-group"),
        "server groups: {groups:?}"
    );
    let item = format!("{CSR_BASE}/json-csr");
    let (code, read) = s.json(s.admin(), "GET", &item, json!({})).await;
    assert_eq!(code, 200, "{read}");
    assert_eq!(
        read.pointer("/spec/request"),
        created.pointer("/spec/request"),
        "request preserved"
    );
}

/// # Panics
/// Panics when JSON CSR list or delete breaks.
#[tokio::test]
async fn csr_json_list_and_delete() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let Some(request) = encoded_csr() else {
        return;
    };
    let item = format!("{CSR_BASE}/json-list-csr");
    let _created = create_ok(&s, CSR_BASE, csr_body("json-list-csr", &request)).await;
    let (code, listed) = s.json(s.admin(), "GET", CSR_BASE, json!({})).await;
    assert_eq!(code, 200, "{listed}");
    assert!(
        listed
            .pointer("/items")
            .and_then(Value::as_array)
            .is_some_and(|items| items
                .iter()
                .any(|i| { i.pointer("/metadata/name") == Some(&json!("json-list-csr")) })),
        "list contains csr"
    );
    let (code, deleted) = s.json(s.admin(), "DELETE", &item, json!({})).await;
    assert_eq!(code, 200, "{deleted}");
    assert_eq!(
        s.json(s.admin(), "GET", &item, json!({})).await.0,
        404,
        "deleted"
    );
}

/// # Panics
/// Panics when CSR rejects immutable updates or breaks mutable metadata.
#[tokio::test]
async fn csr_update_rejects_immutable_spec_fields() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let (Some(request), Some(other)) = (encoded_csr(), encoded_csr()) else {
        return;
    };
    let created = create_ok(&s, CSR_BASE, csr_body("immutable-csr", &request)).await;
    let item = format!("{CSR_BASE}/immutable-csr");
    for (field, value) in [
        ("request", json!(other)),
        ("signerName", json!("example.com/other-signer")),
        ("username", json!("mallory")),
        ("groups", json!(["evil"])),
    ] {
        let changed = with_spec_field(&created, field, value);
        let (code, rejected) = s.json(s.admin(), "PUT", &item, changed).await;
        assert_eq!(code, 422, "{field}: {rejected}");
        assert_eq!(
            rejected.pointer("/reason"),
            Some(&json!("Invalid")),
            "{field} reason"
        );
    }
    let mut allowed = created;
    if let Some(meta) = allowed.get_mut("metadata").and_then(Value::as_object_mut) {
        meta.insert("labels".into(), json!({"tier": "gold"}));
    }
    let (code, updated) = s.json(s.admin(), "PUT", &item, allowed).await;
    assert_eq!(code, 200, "{updated}");
    assert_eq!(
        updated.pointer("/metadata/labels/tier"),
        Some(&json!("gold")),
        "metadata updated"
    );
}

/// # Panics
/// Panics when invalid CSR base64 or PEM input is not rejected with 422.
#[tokio::test]
async fn csr_create_rejects_invalid_request_pem() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let invalid = [
        "not-base64!!!".to_owned(),
        STANDARD.encode("not a PEM block"),
        STANDARD.encode([0xff_u8, 0xfe]),
        STANDARD.encode("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"),
        STANDARD.encode(
            "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n",
        ),
        STANDARD.encode(
            "-----BEGIN CERTIFICATE REQUEST-----\n@@@\n-----END CERTIFICATE REQUEST-----\n",
        ),
        String::new(),
    ];
    for (index, request) in invalid.iter().enumerate() {
        let body = csr_body(&format!("bad-request-{index}"), request);
        let (code, rejected) = s.json(s.admin(), "POST", CSR_BASE, body).await;
        assert_eq!(code, 422, "case {index}: {rejected}");
    }
}

/// # Panics
/// Panics when CSR accepts empty signerName or unsupported usages.
#[tokio::test]
async fn csr_create_requires_signer_and_valid_usages() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let Some(request) = encoded_csr() else {
        return;
    };
    let no_signer = with_spec_field(&csr_body("no-signer", &request), "signerName", json!(""));
    let (code, rejected) = s.json(s.admin(), "POST", CSR_BASE, no_signer).await;
    assert_eq!(code, 422, "empty signer: {rejected}");
    let bad_usage = with_spec_field(
        &csr_body("bad-usage", &request),
        "usages",
        json!(["digital signature", "teleportation"]),
    );
    let (code, rejected) = s.json(s.admin(), "POST", CSR_BASE, bad_usage).await;
    assert_eq!(code, 422, "bad usage: {rejected}");
    let mut no_usages = csr_body("no-usages", &request);
    if let Some(spec) = no_usages.get_mut("spec").and_then(Value::as_object_mut) {
        spec.remove("usages");
    }
    let (code, created) = s.json(s.admin(), "POST", CSR_BASE, no_usages).await;
    assert_eq!(code, 201, "optional usages: {created}");
    let empty_usage = with_spec_field(&csr_body("empty-usage", &request), "usages", json!([]));
    let (code, created) = s.json(s.admin(), "POST", CSR_BASE, empty_usage).await;
    assert_eq!(code, 201, "empty usages: {created}");
    let non_string = with_spec_field(
        &csr_body("non-string-usage", &request),
        "usages",
        json!([123]),
    );
    let (code, rejected) = s.json(s.admin(), "POST", CSR_BASE, non_string).await;
    assert_eq!(code, 422, "non-string usage: {rejected}");
}

/// # Panics
/// Panics when /status mutates spec or fails to set the certificate.
#[tokio::test]
async fn csr_status_updates_certificate_and_preserves_spec() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let Some(request) = encoded_csr() else {
        return;
    };
    let created = create_ok(&s, CSR_BASE, csr_body("csr-status", &request)).await;
    let item = format!("{CSR_BASE}/csr-status");
    let cert = STANDARD.encode("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n");
    let body = with_status(
        &with_spec_field(&created, "signerName", json!("forged.example.com/signer")),
        json!({"certificate": cert}),
    );
    let (code, updated) = s
        .json(s.admin(), "PUT", &format!("{item}/status"), body)
        .await;
    assert_eq!(code, 200, "{updated}");
    assert_eq!(
        updated.pointer("/spec/signerName"),
        Some(&json!(CSR_SIGNER)),
        "status preserved spec"
    );
    assert_eq!(
        updated.pointer("/status/certificate"),
        Some(&json!(cert)),
        "certificate set"
    );
}

/// # Panics
/// Panics when an unprivileged caller can create a CSR.
#[tokio::test]
async fn csr_rbac_denies_ungranted_create() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let Some(request) = encoded_csr() else {
        return;
    };
    let Some(client) = alice_client(&s).await else {
        return;
    };
    let body = csr_body("alice-denied", &request);
    let (code, denied) = s.json(client, "POST", CSR_BASE, body).await;
    assert_eq!(code, 403, "{denied}");
}

/// # Panics
/// Panics when a creator caller can update CSR status.
#[tokio::test]
async fn csr_rbac_denies_ungranted_status() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let Some(request) = encoded_csr() else {
        return;
    };
    let Some(client) = alice_client(&s).await else {
        return;
    };
    assert!(
        grant_csr(&s, "csr-creators", &["certificatesigningrequests"]).await,
        "grant create"
    );
    let body = csr_body("alice-csr", &request);
    let (code, created) = s.json(client.clone(), "POST", CSR_BASE, body).await;
    assert_eq!(code, 201, "{created}");
    assert_eq!(
        created.pointer("/spec/username"),
        Some(&json!("alice")),
        "server username"
    );
    let item = format!("{CSR_BASE}/alice-csr");
    let status = with_status(&created, json!({"certificate": STANDARD.encode("forged")}));
    let (code, rejected) = s
        .json(client, "PUT", &format!("{item}/status"), status)
        .await;
    assert_eq!(code, 403, "status without grant: {rejected}");
}

/// # Panics
/// Panics when granted status RBAC does not permit the transition.
#[tokio::test]
async fn csr_rbac_allows_granted_status() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let Some(request) = encoded_csr() else {
        return;
    };
    let Some(client) = alice_client(&s).await else {
        return;
    };
    let resources = [
        "certificatesigningrequests",
        "certificatesigningrequests/status",
    ];
    assert!(
        grant_csr(&s, "csr-all", &resources).await,
        "grant CSR status permissions"
    );
    let body = csr_body("alice-allowed", &request);
    let (code, created) = s.json(client.clone(), "POST", CSR_BASE, body).await;
    assert_eq!(code, 201, "{created}");
    let item = format!("{CSR_BASE}/alice-allowed");
    let status = with_status(&created, json!({"certificate": STANDARD.encode("issued")}));
    let (code, updated) = s
        .json(client, "PUT", &format!("{item}/status"), status)
        .await;
    assert_eq!(code, 200, "granted status: {updated}");
}

/// # Panics
/// Panics when CSR protobuf create does not decode and persist through certificates/v1.
#[tokio::test]
async fn csr_protobuf_create_round_trip() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let Some(pem) = valid_csr_pem() else {
        return;
    };
    let Some((code, created)) = csr_protobuf_create(&s, "proto-csr", &pem).await else {
        return;
    };
    assert_eq!(code, 201, "{created}");
    assert_eq!(
        created.pointer("/apiVersion"),
        Some(&json!("certificates.k8s.io/v1")),
        "apiVersion"
    );
    assert_eq!(
        created.pointer("/kind"),
        Some(&json!("CertificateSigningRequest")),
        "kind"
    );
    assert_eq!(
        created.pointer("/spec/signerName"),
        Some(&json!(CSR_SIGNER)),
        "signer"
    );
    assert_eq!(
        created.pointer("/spec/username"),
        Some(&json!("h3s-admin")),
        "username"
    );
}

/// # Panics
/// Panics when CSR protobuf update does not preserve identity or advance revision.
#[tokio::test]
async fn csr_protobuf_update_round_trip() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let Some(pem) = valid_csr_pem() else {
        return;
    };
    let request = STANDARD.encode(&pem);
    let created = create_ok(&s, CSR_BASE, csr_body("proto-update", &request)).await;
    let rv = created
        .pointer("/metadata/resourceVersion")
        .and_then(Value::as_str);
    let groups = csr_groups(&created);
    let Some(wire) = csr_protobuf(&pem, "proto-update", rv, Some("h3s-admin"), &groups) else {
        return;
    };
    let item = format!("{CSR_BASE}/proto-update");
    let (code, updated) = csr_protobuf_request(&s, "PUT", &item, wire).await;
    assert_eq!(code, 200, "{updated}");
    assert_ne!(
        updated.pointer("/metadata/resourceVersion"),
        created.pointer("/metadata/resourceVersion"),
        "resourceVersion advances"
    );
    assert_eq!(
        updated.pointer("/spec/username"),
        Some(&json!("h3s-admin")),
        "username retained"
    );
}

fn table_columns(table: &Value) -> Vec<&str> {
    table
        .pointer("/columnDefinitions")
        .and_then(Value::as_array)
        .map_or(Vec::new(), |columns| {
            columns
                .iter()
                .filter_map(|c| c.pointer("/name").and_then(Value::as_str))
                .collect()
        })
}

/// # Panics
/// Panics when CSR Table output lacks columns or expected cells.
#[tokio::test]
async fn csr_table_renders_columns_and_cells() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let Some(request) = encoded_csr() else {
        return;
    };
    let _created = create_ok(&s, CSR_BASE, csr_body("table-csr", &request)).await;
    let (code, table) =
        get_accept(&s, CSR_BASE, "application/json;as=Table;v=v1;g=meta.k8s.io").await;
    assert_eq!(code, 200, "{table}");
    assert_eq!(table.pointer("/kind"), Some(&json!("Table")), "kind");
    assert_eq!(
        table_columns(&table),
        [
            "NAME",
            "AGE",
            "SIGNERNAME",
            "REQUESTOR",
            "REQUESTEDDURATION",
            "CONDITION"
        ],
        "columns"
    );
    let cells = table
        .pointer("/rows/0/cells")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    for (index, expected) in [
        (0, "table-csr"),
        (2, CSR_SIGNER),
        (3, "h3s-admin"),
        (4, "<none>"),
        (5, "Pending"),
    ] {
        assert_eq!(cells.get(index), Some(&json!(expected)), "cell {index}");
    }
}

fn with_conditions(base: &Value, conditions: &Value) -> Value {
    with_status(base, json!({"conditions": conditions}))
}

fn with_label(base: &Value, key: &str, value: &str) -> Value {
    let mut changed = base.clone();
    if let Some(metadata) = changed.get_mut("metadata").and_then(Value::as_object_mut) {
        metadata.insert(key.into(), json!(value));
    }
    changed
}

/// # Panics
/// Panics when the initial status certificate update fails.
async fn csr_with_certificate(s: &Server, name: &str, cert: &str) -> Option<(String, Value)> {
    let request = encoded_csr()?;
    let created = create_ok(s, CSR_BASE, csr_body(name, &request)).await;
    let item = format!("{CSR_BASE}/{name}");
    let body = with_status(&created, json!({"certificate": cert}));
    let (code, updated) = s
        .json(s.admin(), "PUT", &format!("{item}/status"), body)
        .await;
    assert_eq!(code, 200, "initial status: {updated}");
    Some((item, updated))
}

/// # Panics
/// Panics when preserved approval fields drift from the contract.
fn assert_approval_preserved(approved: &Value, base: &Value, cert: &str) {
    assert_eq!(
        approved.pointer("/spec/signerName"),
        Some(&json!(CSR_SIGNER)),
        "spec"
    );
    assert_eq!(
        approved.pointer("/status/certificate"),
        Some(&json!(cert)),
        "cert"
    );
    assert_eq!(
        approved.pointer("/status/conditions/0/type"),
        Some(&json!("Approved")),
        "condition"
    );
    assert!(
        approved.pointer("/metadata/labels").is_none(),
        "metadata frozen"
    );
    assert_ne!(
        approved.pointer("/metadata/resourceVersion"),
        base.pointer("/metadata/resourceVersion"),
        "resourceVersion advances"
    );
}

/// # Panics
/// Panics when CSR creation auto-approves or auto-signs a certificate.
#[tokio::test]
async fn csr_create_does_not_auto_approve_or_sign() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let Some(request) = encoded_csr() else {
        return;
    };
    let created = create_ok(&s, CSR_BASE, csr_body("not-auto", &request)).await;
    assert!(
        created.pointer("/status/conditions").is_none(),
        "no auto approve"
    );
    assert!(
        created.pointer("/status/certificate").is_none(),
        "no automatic signer"
    );
    let item = format!("{CSR_BASE}/not-auto");
    let (code, read) = s.json(s.admin(), "GET", &item, json!({})).await;
    assert_eq!(code, 200, "{read}");
    assert!(
        read.pointer("/status/conditions/0").is_none(),
        "still pending"
    );
    assert!(
        read.pointer("/status/certificate").is_none(),
        "still unsigned"
    );
}

/// # Panics
/// Panics when approval PUT mutates spec, metadata, or status certificate.
#[tokio::test]
async fn csr_approval_put_preserves_spec_metadata_and_certificate() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let cert = STANDARD.encode("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n");
    let Some((item, base)) = csr_with_certificate(&s, "approve-put", &cert).await else {
        return;
    };
    let forged = with_spec_field(&base, "signerName", json!("forged.example.com/signer"));
    let body = with_status(
        &with_label(&forged, "forged", "yes"),
        json!({
            "certificate": STANDARD.encode("forged"),
            "conditions": [{"type": "Approved", "status": "True", "reason": "ApprovedByAdmin"}]
        }),
    );
    let (code, approved) = s
        .json(s.admin(), "PUT", &format!("{item}/approval"), body)
        .await;
    assert_eq!(code, 200, "{approved}");
    assert_approval_preserved(&approved, &base, &cert);
    let (code, read) = s
        .json(s.admin(), "GET", &format!("{item}/approval"), json!({}))
        .await;
    assert_eq!(code, 200, "{read}");
}

/// # Panics
/// Panics when approval PATCH cannot set Denied or Failed conditions.
#[tokio::test]
async fn csr_approval_patch_sets_denied_and_failed() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let Some(request) = encoded_csr() else {
        return;
    };
    for (name, kind) in [("patch-denied", "Denied"), ("patch-failed", "Failed")] {
        let created = create_ok(&s, CSR_BASE, csr_body(name, &request)).await;
        let path = format!("{CSR_BASE}/{name}/approval");
        let patch = json!({"status": {"conditions": [{"type": kind, "status": "True"}]}});
        let (code, updated) = s
            .patch(s.admin(), &path, "application/merge-patch+json", patch)
            .await;
        assert_eq!(code, 200, "{name}: {updated}");
        assert_eq!(
            updated.pointer("/status/conditions/0/type"),
            Some(&json!(kind)),
            "condition {name}"
        );
        assert_eq!(
            updated.pointer("/spec/request"),
            created.pointer("/spec/request"),
            "spec preserved {name}"
        );
        assert!(
            updated.pointer("/status/certificate").is_none(),
            "no automatic signer {name}"
        );
    }
}

/// # Panics
/// Panics when contradictory Approved+Denied True PUT approval is accepted.
#[tokio::test]
async fn csr_approval_put_rejects_contradictory_conditions() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let Some(request) = encoded_csr() else {
        return;
    };
    let created = create_ok(&s, CSR_BASE, csr_body("contradictory-put", &request)).await;
    let conditions = json!([
        {"type": "Approved", "status": "True"},
        {"type": "Denied", "status": "True"}
    ]);
    let path = format!("{CSR_BASE}/contradictory-put/approval");
    let body = with_conditions(&created, &conditions);
    let (code, rejected) = s.json(s.admin(), "PUT", &path, body).await;
    assert_eq!(code, 422, "{rejected}");
    assert_eq!(
        rejected.pointer("/reason"),
        Some(&json!("Invalid")),
        "reason"
    );
    let item = format!("{CSR_BASE}/contradictory-put");
    let (code, read) = s.json(s.admin(), "GET", &item, json!({})).await;
    assert_eq!(code, 200, "{read}");
    assert!(
        read.pointer("/status/conditions/0").is_none(),
        "nothing stored"
    );
}

/// # Panics
/// Panics when contradictory Approved+Denied True PATCH approval is accepted.
#[tokio::test]
async fn csr_approval_patch_rejects_contradictory_conditions() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let Some(request) = encoded_csr() else {
        return;
    };
    let _created = create_ok(&s, CSR_BASE, csr_body("contradictory-patch", &request)).await;
    let path = format!("{CSR_BASE}/contradictory-patch/approval");
    let patch = json!({"status": {"conditions": [
        {"type": "Approved", "status": "True"},
        {"type": "Denied", "status": "True"}
    ]}});
    let (code, rejected) = s
        .patch(s.admin(), &path, "application/merge-patch+json", patch)
        .await;
    assert_eq!(code, 422, "{rejected}");
    assert_eq!(
        rejected.pointer("/reason"),
        Some(&json!("Invalid")),
        "reason"
    );
}

/// # Panics
/// Panics when /approval is routed for a non-CSR resource.
#[tokio::test]
async fn csr_approval_subresource_is_exclusive_to_csr() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let _cm = s.configmap("cm", "value").await;
    let path = "/api/v1/namespaces/team-a/configmaps/cm/approval";
    let (code, body) = s.json(s.admin(), "GET", path, json!({})).await;
    assert_eq!(code, 404, "{body}");
    let (code, body) = s.json(s.admin(), "PUT", path, json!({})).await;
    assert_eq!(code, 404, "{body}");
}

/// # Panics
/// Panics when a caller without approval permission can approve a CSR.
#[tokio::test]
async fn csr_rbac_denies_ungranted_approval() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let Some(request) = encoded_csr() else {
        return;
    };
    let Some(client) = alice_client(&s).await else {
        return;
    };
    assert!(
        grant_csr(&s, "csr-approval-denied", &["certificatesigningrequests"]).await,
        "grant create"
    );
    let body = csr_body("alice-approval-denied", &request);
    let (code, created) = s.json(client.clone(), "POST", CSR_BASE, body).await;
    assert_eq!(code, 201, "{created}");
    let path = format!("{CSR_BASE}/alice-approval-denied/approval");
    let approval = with_conditions(&created, &json!([{"type": "Approved", "status": "True"}]));
    let (code, rejected) = s.json(client.clone(), "PUT", &path, approval).await;
    assert_eq!(code, 403, "PUT approval: {rejected}");
    let patch = json!({"status": {"conditions": [{"type": "Approved", "status": "True"}]}});
    let (code, rejected) = s
        .patch(client, &path, "application/merge-patch+json", patch)
        .await;
    assert_eq!(code, 403, "PATCH approval: {rejected}");
}

/// # Panics
/// Panics when a caller granted approval RBAC cannot approve a CSR.
#[tokio::test]
async fn csr_rbac_allows_granted_approval() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let Some(request) = encoded_csr() else {
        return;
    };
    let Some(client) = alice_client(&s).await else {
        return;
    };
    let resources = [
        "certificatesigningrequests",
        "certificatesigningrequests/approval",
    ];
    assert!(
        grant_csr(&s, "csr-approval-allowed", &resources).await,
        "grant approval"
    );
    let body = csr_body("alice-approval-allowed", &request);
    let (code, created) = s.json(client.clone(), "POST", CSR_BASE, body).await;
    assert_eq!(code, 201, "{created}");
    let path = format!("{CSR_BASE}/alice-approval-allowed/approval");
    let approval = with_conditions(&created, &json!([{"type": "Approved", "status": "True"}]));
    let (code, approved) = s.json(client, "PUT", &path, approval).await;
    assert_eq!(code, 200, "granted approval: {approved}");
    assert_eq!(
        approved.pointer("/status/conditions/0/type"),
        Some(&json!("Approved")),
        "condition set"
    );
}

/// # Panics
/// Panics when Table CONDITION does not reflect an /approval transition.
#[tokio::test]
async fn csr_table_condition_reflects_approval() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let Some(request) = encoded_csr() else {
        return;
    };
    let _created = create_ok(&s, CSR_BASE, csr_body("table-approved", &request)).await;
    let path = format!("{CSR_BASE}/table-approved/approval");
    let patch = json!({"status": {"conditions": [{"type": "Approved", "status": "True"}]}});
    let (code, approved) = s
        .patch(s.admin(), &path, "application/merge-patch+json", patch)
        .await;
    assert_eq!(code, 200, "{approved}");
    let (code, table) =
        get_accept(&s, CSR_BASE, "application/json;as=Table;v=v1;g=meta.k8s.io").await;
    assert_eq!(code, 200, "{table}");
    let cells = table
        .pointer("/rows")
        .and_then(Value::as_array)
        .and_then(|rows| {
            rows.iter()
                .find(|row| row.pointer("/cells/0") == Some(&json!("table-approved")))
        })
        .and_then(|row| row.pointer("/cells"))
        .and_then(Value::as_array);
    assert_eq!(
        cells.and_then(|cells| cells.get(5)),
        Some(&json!("Approved")),
        "table condition"
    );
}

fn delete_options_protobuf(pool: &DescriptorPool, version: &str) -> Option<Vec<u8>> {
    let mut type_meta =
        DynamicMessage::new(pool.get_message_by_name("k8s.io.apimachinery.pkg.runtime.TypeMeta")?);
    type_meta.set_field_by_name("apiVersion", Pb::String(version.into()));
    type_meta.set_field_by_name("kind", Pb::String("DeleteOptions".into()));
    let mut envelope =
        DynamicMessage::new(pool.get_message_by_name("k8s.io.apimachinery.pkg.runtime.Unknown")?);
    envelope.set_field_by_name("typeMeta", Pb::Message(type_meta));
    envelope.set_field_by_name("raw", Pb::Bytes(Vec::new().into()));
    let mut wire = b"k8s\0".to_vec();
    wire.extend(envelope.encode_to_vec());
    Some(wire)
}

/// # Panics
/// Panics when protobuf DeleteOptions with empty or supported API versions is rejected.
#[tokio::test]
async fn delete_options_protobuf_decodes_for_empty_and_supported_versions() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let pool =
        DescriptorPool::decode(include_bytes!("../proto/kubernetes-v1.34.bin").as_ref()).unwrap();
    for (index, version) in ["", "batch/v1", "networking.k8s.io/v1"]
        .into_iter()
        .enumerate()
    {
        let name = format!("protobuf-delete-{index}");
        s.configmap(&name, "x").await;
        let Some(wire) = delete_options_protobuf(&pool, version) else {
            return;
        };
        let path = format!("/api/v1/namespaces/team-a/configmaps/{name}");
        let response = s
            .raw_bytes(
                s.admin(),
                "DELETE",
                &path,
                wire,
                &[("Content-Type", "application/vnd.kubernetes.protobuf")],
            )
            .await;
        let code = response.status().as_u16();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(code, 200, "delete {version:?}: {body}");
        let (missing, _) = s.json(s.admin(), "GET", &path, json!({})).await;
        assert_eq!(missing, 404, "{version:?} removed");
    }
}

/// # Panics
/// Panics when Service status update fails to default missing condition transition times.
#[tokio::test]
async fn service_status_update_defaults_missing_condition_times() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/services";
    let (code, created) = s
        .json(
            s.admin(),
            "POST",
            base,
            json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"status-default"},"spec":{"ports":[{"port":80}]}}),
        )
        .await;
    assert_eq!(code, 201, "{created}");
    let mut status = created.clone();
    status.as_object_mut().unwrap().insert(
        "status".into(),
        json!({"conditions":[
            {"type":"Pending","status":"True"},
            {"type":"Existing","status":"True","lastTransitionTime":"2020-01-01T00:00:00Z"}
        ]}),
    );
    let path = format!("{base}/status-default/status");
    let (code, updated) = s.json(s.admin(), "PUT", &path, status).await;
    assert_eq!(code, 200, "{updated}");
    let pending = updated
        .pointer("/status/conditions/0/lastTransitionTime")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(
        time::OffsetDateTime::parse(pending, &time::format_description::well_known::Rfc3339)
            .is_ok(),
        "defaulted timestamp {pending:?}"
    );
    assert_eq!(
        updated.pointer("/status/conditions/1/lastTransitionTime"),
        Some(&json!("2020-01-01T00:00:00Z")),
        "existing timestamp preserved"
    );
}

/// # Panics
/// Panics when Service status patch fails to default a missing condition transition time.
#[tokio::test]
async fn service_status_patch_defaults_missing_condition_times() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/services";
    let (code, created) = s
        .json(
            s.admin(),
            "POST",
            base,
            json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"status-default"},"spec":{"ports":[{"port":80}]}}),
        )
        .await;
    assert_eq!(code, 201, "{created}");
    let path = format!("{base}/status-default/status");
    let (code, patched) = s
        .patch(
            s.admin(),
            &path,
            "application/merge-patch+json",
            json!({"status":{"conditions":[{"type":"Patched","status":"True"}]}}),
        )
        .await;
    assert_eq!(code, 200, "{patched}");
    assert!(
        patched
            .pointer("/status/conditions/0/lastTransitionTime")
            .and_then(Value::as_str)
            .is_some_and(|value| !value.is_empty()),
        "patched condition stamped: {patched}"
    );
}

/// # Panics
/// Panics when Ingress status metadata merge drops annotations or labels.
#[tokio::test]
async fn ingress_status_patch_preserves_metadata_labels_and_annotations() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/apis/networking.k8s.io/v1/namespaces/team-a/ingresses";
    let (code, created) = s
        .json(
            s.admin(),
            "POST",
            base,
            json!({"apiVersion":"networking.k8s.io/v1","kind":"Ingress","metadata":{"name":"status-ing"},"spec":{"ingressClassName":"nginx"}}),
        )
        .await;
    assert_eq!(code, 201, "{created}");
    let path = format!("{base}/status-ing/status");
    let (code, patched) = s
        .patch(
            s.admin(),
            &path,
            "application/merge-patch+json",
            json!({"metadata":{"annotations":{"patchedstatus":"true"},"labels":{"tier":"edge"}},"status":{"loadBalancer":{"ingress":[{"ip":"192.0.2.10"}]}}}),
        )
        .await;
    assert_eq!(code, 200, "{patched}");
    assert_eq!(
        patched.pointer("/metadata/annotations/patchedstatus"),
        Some(&json!("true")),
        "status annotation"
    );
    assert_eq!(
        patched.pointer("/metadata/labels/tier"),
        Some(&json!("edge")),
        "status label"
    );
}

/// # Panics
/// Panics when virtual auth reviews return 200 for Table or reject JSON.
#[tokio::test]
async fn virtual_auth_reviews_reject_table_accept_with_406() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let table = "application/json;as=Table;v=v1;g=meta.k8s.io";
    let cases = [
        (
            "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
            json!({"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectAccessReview","spec":{"nonResourceAttributes":{"path":"/","verb":"get"}}}),
        ),
        (
            "/apis/authentication.k8s.io/v1/tokenreviews",
            json!({"apiVersion":"authentication.k8s.io/v1","kind":"TokenReview","spec":{"token":"invalid-token"}}),
        ),
    ];
    for (path, body) in cases {
        let response = s
            .raw(s.admin(), "POST", path, body, &[("accept", table)])
            .await;
        let code = response.status().as_u16();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(code, 406, "{path}: {value}");
        assert_eq!(value.get("reason"), Some(&json!("NotAcceptable")), "{path}");
    }
}

fn lsar_path(namespace: &str) -> String {
    format!("/apis/authorization.k8s.io/v1/namespaces/{namespace}/localsubjectaccessreviews")
}

fn lsar_spec(user: &str, attrs: &Value) -> Value {
    json!({"user": user, "groups": [], "resourceAttributes": attrs})
}

/// # Panics
/// Panics when LocalSubjectAccessReview evaluation, namespace defaulting, or storage isolation fails.
#[tokio::test]
async fn local_subject_review_evaluates_subject_and_defaults_namespace() {
    let Some((_dir, s)) = review_server().await else {
        return;
    };
    s.namespace("team-a").await;
    seed_reader_grant(&s, "alice").await;
    let (_, before) = s
        .json(s.admin(), "GET", "/api/v1/namespaces", json!({}))
        .await;
    let path = lsar_path("team-a");
    for namespace in ["", "team-a"] {
        let spec = lsar_spec(
            "alice",
            &resource_attrs("", "configmaps", namespace, "get", "settings"),
        );
        let (code, result) =
            post_review_path(&s, s.admin(), &path, "LocalSubjectAccessReview", spec).await;
        assert_eq!(code, 201, "{result}");
        assert_eq!(
            field(&result, "/kind"),
            Some(&json!("LocalSubjectAccessReview"))
        );
        assert_decision(&result, true, "LSAR namespace default/match");
    }
    let denied = lsar_spec(
        "alice",
        &resource_attrs("", "configmaps", "", "delete", "settings"),
    );
    let (code, result) =
        post_review_path(&s, s.admin(), &path, "LocalSubjectAccessReview", denied).await;
    assert_eq!(code, 201, "{result}");
    assert_decision(&result, false, "LSAR denied verb");
    let (_, after) = s
        .json(s.admin(), "GET", "/api/v1/namespaces", json!({}))
        .await;
    assert_eq!(revision(&before), revision(&after), "LSAR wrote storage");
}

/// # Panics
/// Panics when LocalSubjectAccessReview accepts mismatched namespaces or non-resource attributes.
#[tokio::test]
async fn local_subject_review_rejects_wrong_namespace_and_non_resource_attributes() {
    let Some((_dir, s)) = review_server().await else {
        return;
    };
    s.namespace("team-a").await;
    let path = lsar_path("team-a");
    let wrong = lsar_spec(
        "alice",
        &resource_attrs("", "configmaps", "team-b", "get", "settings"),
    );
    let (code, body) =
        post_review_path(&s, s.admin(), &path, "LocalSubjectAccessReview", wrong).await;
    assert_eq!(code, 400, "{body}");
    assert_eq!(
        field(&body, "/reason"),
        Some(&json!("BadRequest")),
        "{body}"
    );
    let non_resource =
        json!({"user":"alice","groups":[],"nonResourceAttributes":{"path":"/api","verb":"get"}});
    let (code, body) = post_review_path(
        &s,
        s.admin(),
        &path,
        "LocalSubjectAccessReview",
        non_resource,
    )
    .await;
    assert_eq!(code, 400, "{body}");
    assert_eq!(
        field(&body, "/reason"),
        Some(&json!("BadRequest")),
        "{body}"
    );
}

/// # Panics
/// Panics when LocalSubjectAccessReview rejects missing spec attributes incorrectly.
#[tokio::test]
async fn local_subject_review_denies_missing_resource_attributes() {
    let Some((_dir, s)) = review_server().await else {
        return;
    };
    s.namespace("team-a").await;
    let path = lsar_path("team-a");
    for body in [
        json!({"apiVersion":"authorization.k8s.io/v1","kind":"LocalSubjectAccessReview","spec":{}}),
        json!({"apiVersion":"authorization.k8s.io/v1","kind":"LocalSubjectAccessReview"}),
    ] {
        let (code, result) = s.json(s.admin(), "POST", &path, body).await;
        assert_eq!(code, 201, "{result}");
        assert_decision(&result, false, "missing resourceAttributes");
    }
}

/// # Panics
/// Panics when an unknown resource path does not return 404 NotFound.
#[tokio::test]
async fn unknown_resource_path_returns_404() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let (code, body) = s
        .json(
            s.admin(),
            "GET",
            "/api/v1/namespaces/team-a/unknowns",
            json!({}),
        )
        .await;
    assert_eq!(code, 404, "{body}");
    assert_eq!(field(&body, "/reason"), Some(&json!("NotFound")));
}

/// # Panics
/// Panics when LocalSubjectAccessReview accepts unsupported methods or Table.
#[tokio::test]
async fn local_subject_review_rejects_methods_and_table_accept() {
    let Some((_dir, s)) = review_server().await else {
        return;
    };
    s.namespace("team-a").await;
    let path = lsar_path("team-a");
    for method in ["GET", "DELETE"] {
        let (code, body) = s.json(s.admin(), method, &path, json!({})).await;
        assert_eq!(code, 405, "{method}: {body}");
        assert_eq!(field(&body, "/reason"), Some(&json!("MethodNotAllowed")));
    }
    let body = review_body(
        "LocalSubjectAccessReview",
        &lsar_spec(
            "alice",
            &resource_attrs("", "configmaps", "team-a", "get", "x"),
        ),
    );
    let response = s
        .raw(
            s.admin(),
            "POST",
            &path,
            body,
            &[("accept", "application/json;as=Table;v=v1;g=meta.k8s.io")],
        )
        .await;
    let code = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(code, 406, "{value}");
    assert_eq!(field(&value, "/reason"), Some(&json!("NotAcceptable")));
}

/// # Panics
/// Panics when an unprivileged caller can create a LocalSubjectAccessReview.
#[tokio::test]
async fn local_subject_review_unprivileged_caller_is_forbidden() {
    let Some((_dir, s)) = review_server().await else {
        return;
    };
    s.namespace("team-a").await;
    let reviewer = s.pki.issue_client("lsar-reviewer", None).unwrap();
    let client = s.pki.client_config(Some(&reviewer)).unwrap();
    let spec = lsar_spec(
        "alice",
        &resource_attrs("", "configmaps", "team-a", "get", "x"),
    );
    let (code, response) = post_review_path(
        &s,
        client,
        &lsar_path("team-a"),
        "LocalSubjectAccessReview",
        spec,
    )
    .await;
    assert_eq!(code, 403, "{response}");
    assert_eq!(field(&response, "/reason"), Some(&json!("Forbidden")));
}

/// # Panics
/// Panics when namespaced RBAC for LocalSubjectAccessReview creation is not enforced.
#[tokio::test]
async fn local_subject_review_requires_namespaced_rbac_create() {
    let Some((_dir, s)) = review_server().await else {
        return;
    };
    s.namespace("team-a").await;
    let role = json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"lsar-creator"},"rules":[{"apiGroups":["authorization.k8s.io"],"resources":["localsubjectaccessreviews"],"verbs":["create"]}]});
    let binding = json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"lsar-creator"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"lsar-creator"},"subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"User","name":"lsar-user"}]});
    let _role = create_ok(&s, &format!("{RBAC}/roles"), role).await;
    let _binding = create_ok(&s, &format!("{RBAC}/rolebindings"), binding).await;
    let caller = s.pki.issue_client("lsar-user", None).unwrap();
    let client = s.pki.client_config(Some(&caller)).unwrap();
    let spec = lsar_spec(
        "alice",
        &resource_attrs("", "configmaps", "team-a", "get", "x"),
    );
    let (code, result) = post_review_path(
        &s,
        client.clone(),
        &lsar_path("team-a"),
        "LocalSubjectAccessReview",
        spec.clone(),
    )
    .await;
    assert_eq!(code, 201, "{result}");
    let (code, denied) = post_review_path(
        &s,
        client,
        &lsar_path("team-b"),
        "LocalSubjectAccessReview",
        spec,
    )
    .await;
    assert_eq!(code, 403, "{denied}");
    assert_eq!(field(&denied, "/reason"), Some(&json!("Forbidden")));
}

/// # Panics
/// Panics when LocalSubjectAccessReview evaluation bypasses the NodeAuthorizer.
#[tokio::test]
async fn local_subject_review_enforces_node_authorizer_for_related_pod() {
    let Some((_dir, s)) = review_server().await else {
        return;
    };
    s.namespace("team-a").await;
    s.namespace("team-b").await;
    let mut pod = restricted_pod("node-pod", &json!({}));
    if let Some(spec) = pod.get_mut("spec").and_then(Value::as_object_mut) {
        spec.insert("nodeName".into(), json!("worker"));
    }
    let _created = create_ok(&s, "/api/v1/namespaces/team-a/pods", pod).await;
    let groups = json!(["system:nodes", "system:authenticated"]);
    let spec = json!({"user":"system:node:worker","groups":groups,"resourceAttributes":resource_attrs("","pods","team-a","get","node-pod")});
    let path = lsar_path("team-a");
    let (code, allowed) =
        post_review_path(&s, s.admin(), &path, "LocalSubjectAccessReview", spec).await;
    assert_eq!(code, 201, "{allowed}");
    assert_decision(&allowed, true, "node LSAR related pod");
    let unrelated = json!({"user":"system:node:worker","groups":groups,"resourceAttributes":resource_attrs("","pods","team-a","get","other-pod")});
    let (code, denied) =
        post_review_path(&s, s.admin(), &path, "LocalSubjectAccessReview", unrelated).await;
    assert_eq!(code, 201, "{denied}");
    assert_decision(&denied, false, "node LSAR unrelated pod");
}

/// # Panics
/// Panics when a watched DELETED pod event lacks stamped deletion metadata.
fn assert_pod_deleted_event(object: &Value, grace: i64) {
    assert!(
        object
            .pointer("/metadata/deletionTimestamp")
            .and_then(Value::as_str)
            .is_some_and(|value| !value.is_empty()),
        "{object}"
    );
    assert_eq!(
        object.pointer("/metadata/deletionGracePeriodSeconds"),
        Some(&json!(grace)),
        "{object}"
    );
    assert_eq!(
        object.pointer("/spec/terminationGracePeriodSeconds"),
        Some(&json!(30)),
        "{object}"
    );
}

/// # Panics
/// Panics when graceful Pod deletion omits deletion metadata from the storage event.
#[tokio::test]
async fn pod_graceful_delete_emits_deleted_event_with_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/pods";
    let created = create_ok(&s, base, restricted_pod("graceful", &json!({}))).await;
    let rv = created
        .pointer("/metadata/resourceVersion")
        .and_then(Value::as_str)
        .unwrap();
    let path = format!("{base}/graceful");
    let query = format!("{path}?watch=true&resourceVersion={rv}&timeoutSeconds=1");
    let watch = s.raw(s.admin(), "GET", &query, json!({}), &[]).await;
    assert_eq!(watch.status(), 200);
    let delete = json!({"gracePeriodSeconds": 17});
    let (code, response) = s.json(s.admin(), "DELETE", &path, delete).await;
    assert_eq!(code, 200, "{response}");
    let bytes = watch.into_body().collect().await.unwrap().to_bytes();
    let events: Vec<Value> = std::str::from_utf8(&bytes)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let deleted = events
        .iter()
        .rev()
        .find(|event| event.pointer("/type") == Some(&json!("DELETED")));
    let object = deleted
        .and_then(|event| event.get("object"))
        .expect("DELETED event object");
    assert_pod_deleted_event(object, 17);
    assert_eq!(s.json(s.admin(), "GET", &path, json!({})).await.0, 404);
}

/// # Panics
/// Panics when zero-grace Pod deletion leaves a Pod behind.
#[tokio::test]
async fn pod_zero_grace_delete_removes_immediately() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/pods";
    let mut pod = restricted_pod("instant", &json!({}));
    if let Some(spec) = pod.get_mut("spec").and_then(Value::as_object_mut) {
        spec.insert("terminationGracePeriodSeconds".into(), json!(0));
    }
    let _created = create_ok(&s, base, pod).await;
    let path = format!("{base}/instant");
    let (code, response) = s
        .json(s.admin(), "DELETE", &path, json!({"gracePeriodSeconds": 0}))
        .await;
    assert_eq!(code, 200, "{response}");
    assert_eq!(s.json(s.admin(), "GET", &path, json!({})).await.0, 404);
}
const EVENTS_V1: &str = "/apis/events.k8s.io/v1/namespaces/team-a/events";

fn events_v1_event(name: &str) -> Value {
    json!({
        "apiVersion": "events.k8s.io/v1",
        "kind": "Event",
        "metadata": {"name": name},
        "eventTime": "2026-01-01T00:00:00.000000Z",
        "regarding": {
            "kind": "Pod",
            "namespace": "team-a",
            "name": "web",
            "uid": "uid-1",
            "apiVersion": "v1",
            "resourceVersion": "7",
            "fieldPath": "metadata.name"
        },
        "reason": "Scheduled",
        "type": "Normal",
        "note": "observed regarding",
        "reportingController": "scheduler",
        "reportingInstance": "scheduler-1",
        "action": "Binding"
    })
}

/// # Panics
/// Panics when the Event projection fixtures cannot be created.
async fn seed_projection_fixtures(s: &Server) {
    let core = "/api/v1/namespaces/team-a/events";
    let core_doc = json!({"apiVersion":"v1","kind":"Event","metadata":{"name":"shared"},"involvedObject":{"kind":"Pod","name":"web","uid":"uid-1"},"reason":"CoreReason","type":"Normal","message":"core msg","source":{"component":"test-controller"}});
    let _core = create_ok(s, core, core_doc).await;
    let mut v1_body = events_v1_event("shared-v1");
    if let Some(object) = v1_body.as_object_mut() {
        object.insert("reportingController".into(), json!("test-controller"));
    }
    let _v1 = create_ok(s, EVENTS_V1, v1_body).await;
}

fn core_event_projection_view(item: &Value) -> Value {
    json!({
        "apiVersion": item.pointer("/apiVersion").cloned().unwrap_or_default(),
        "kind": item.pointer("/kind").cloned().unwrap_or_default(),
        "involvedObject": item.pointer("/involvedObject/name").cloned().unwrap_or_default(),
        "message": item.pointer("/message").cloned().unwrap_or_default(),
        "reportingComponent": item.pointer("/reportingComponent").cloned().unwrap_or_default(),
        "sourceComponent": item.pointer("/source/component").cloned().unwrap_or_default(),
        "sourceHost": item.pointer("/source/host").cloned().unwrap_or_default(),
    })
}

async fn events_v1_server() -> Option<(tempfile::TempDir, Server)> {
    let dir = tempfile::tempdir().ok()?;
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    Some((dir, s))
}

fn events_v1_protobuf(name: &str) -> Option<Vec<u8>> {
    let pool =
        DescriptorPool::decode(include_bytes!("../proto/kubernetes-v1.34.bin").as_ref()).ok()?;
    let mut metadata = DynamicMessage::new(
        pool.get_message_by_name("k8s.io.apimachinery.pkg.apis.meta.v1.ObjectMeta")?,
    );
    metadata.set_field_by_name("name", Pb::String(name.into()));
    let mut object = DynamicMessage::new(pool.get_message_by_name("k8s.io.api.events.v1.Event")?);
    object.set_field_by_name("metadata", Pb::Message(metadata));
    object.set_field_by_name("note", Pb::String("protobuf note".into()));
    let mut type_meta =
        DynamicMessage::new(pool.get_message_by_name("k8s.io.apimachinery.pkg.runtime.TypeMeta")?);
    type_meta.set_field_by_name("apiVersion", Pb::String("events.k8s.io/v1".into()));
    type_meta.set_field_by_name("kind", Pb::String("Event".into()));
    let mut envelope =
        DynamicMessage::new(pool.get_message_by_name("k8s.io.apimachinery.pkg.runtime.Unknown")?);
    envelope.set_field_by_name("typeMeta", Pb::Message(type_meta));
    envelope.set_field_by_name("raw", Pb::Bytes(object.encode_to_vec().into()));
    let mut wire = b"k8s\0".to_vec();
    wire.extend(envelope.encode_to_vec());
    Some(wire)
}

/// # Panics
/// Panics when events.k8s.io/v1 discovery omits group, verbs, or shortName.
#[tokio::test]
async fn events_v1_discovery_advertises_group_resource_and_short_name() {
    let Some((_dir, s)) = events_v1_server().await else {
        return;
    };
    let (code, groups) = s.json(s.admin(), "GET", "/apis", json!({})).await;
    assert_eq!(code, 200, "groups: {groups}");
    assert!(
        has_group(&groups, "events.k8s.io"),
        "events.k8s.io group listed: {groups}"
    );
    let (code, list) = s
        .json(s.admin(), "GET", "/apis/events.k8s.io/v1", json!({}))
        .await;
    assert_eq!(code, 200, "events discovery: {list}");
    assert_eq!(
        list.pointer("/groupVersion"),
        Some(&json!("events.k8s.io/v1")),
        "groupVersion"
    );
    let entry = resource_entry(&list, "events").expect("events resource entry");
    assert_eq!(entry.pointer("/kind"), Some(&json!("Event")), "event kind");
    assert_eq!(
        entry.pointer("/namespaced"),
        Some(&json!(true)),
        "namespaced"
    );
    assert_eq!(
        entry.pointer("/shortNames"),
        Some(&json!(["ev"])),
        "shortNames"
    );
    assert!(
        entry
            .pointer("/verbs")
            .and_then(Value::as_array)
            .is_some_and(|verbs| verbs.contains(&json!("deletecollection"))),
        "deletecollection verb"
    );
}

/// # Panics
/// Panics when events.k8s.io/v1 CRUD semantics regress.
#[tokio::test]
async fn events_v1_crud_list_and_delete_round_trip() {
    let Some((_dir, s)) = events_v1_server().await else {
        return;
    };
    let created = create_ok(&s, EVENTS_V1, events_v1_event("ev-a")).await;
    assert_eq!(
        created.pointer("/apiVersion"),
        Some(&json!("events.k8s.io/v1")),
        "apiVersion"
    );
    assert_eq!(created.pointer("/kind"), Some(&json!("Event")), "kind");
    assert_eq!(
        created.pointer("/note"),
        Some(&json!("observed regarding")),
        "note"
    );
    let item = format!("{EVENTS_V1}/ev-a");
    let (code, read) = s.json(s.admin(), "GET", &item, json!({})).await;
    assert_eq!(code, 200, "read: {read}");
    assert_eq!(
        read.pointer("/regarding/name"),
        Some(&json!("web")),
        "regarding name"
    );
    let mut updated = read;
    if let Some(note) = updated.pointer_mut("/note") {
        *note = json!("updated note");
    }
    let (code, saved) = s.json(s.admin(), "PUT", &item, updated).await;
    assert_eq!(code, 200, "update: {saved}");
    assert_eq!(
        saved.pointer("/note"),
        Some(&json!("updated note")),
        "updated note"
    );
    let (code, deleted) = s.json(s.admin(), "DELETE", &item, json!({})).await;
    assert_eq!(code, 200, "delete: {deleted}");
    let (code, missing) = s.json(s.admin(), "GET", &item, json!({})).await;
    assert_eq!(code, 404, "deleted event missing: {missing}");
}

/// # Panics
/// Panics when events.k8s.io/v1 list omits the created event.
#[tokio::test]
async fn events_v1_list_returns_created_event() {
    let Some((_dir, s)) = events_v1_server().await else {
        return;
    };
    let _created = create_ok(&s, EVENTS_V1, events_v1_event("ev-list")).await;
    let (code, list) = s.json(s.admin(), "GET", EVENTS_V1, json!({})).await;
    assert_eq!(code, 200, "list: {list}");
    let names: Vec<_> = list
        .pointer("/items")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .filter_map(|item| item.pointer("/metadata/name").and_then(Value::as_str))
        .collect();
    assert_eq!(names, vec!["ev-list"], "listed event names");
}

/// # Panics
/// Panics when events.k8s.io/v1 merge or strategic patches regress.
#[tokio::test]
async fn events_v1_patch_strategic_and_merge() {
    let Some((_dir, s)) = events_v1_server().await else {
        return;
    };
    let _created = create_ok(&s, EVENTS_V1, events_v1_event("ev-a")).await;
    let item = format!("{EVENTS_V1}/ev-a");
    let (code, patched) = s
        .patch(
            s.admin(),
            &item,
            "application/strategic-merge-patch+json",
            json!({"note": "patched note", "regarding": {"name": "web-2"}}),
        )
        .await;
    assert_eq!(code, 200, "strategic patch: {patched}");
    assert_eq!(
        patched.pointer("/note"),
        Some(&json!("patched note")),
        "patched note"
    );
    assert_eq!(
        patched.pointer("/regarding/name"),
        Some(&json!("web-2")),
        "patched regarding name"
    );
    let (code, merged) = s
        .patch(
            s.admin(),
            &item,
            "application/merge-patch+json",
            json!({"reason": "Merged"}),
        )
        .await;
    assert_eq!(code, 200, "merge patch: {merged}");
    assert_eq!(
        merged.pointer("/reason"),
        Some(&json!("Merged")),
        "merged reason"
    );
}

/// # Panics
/// Panics when events.k8s.io/v1 deletecollection ignores field selection.
#[tokio::test]
async fn events_v1_deletecollection_removes_selected_event() {
    let Some((_dir, s)) = events_v1_server().await else {
        return;
    };
    let _first = create_ok(&s, EVENTS_V1, events_v1_event("ev-a")).await;
    let _second = create_ok(&s, EVENTS_V1, events_v1_event("ev-b")).await;
    let query = format!("{EVENTS_V1}?fieldSelector=metadata.name%3Dev-a");
    let (code, body) = s.json(s.admin(), "DELETE", &query, json!({})).await;
    assert_eq!(code, 200, "deletecollection: {body}");
    let collected = format!("{EVENTS_V1}/ev-a");
    let kept = format!("{EVENTS_V1}/ev-b");
    assert_eq!(
        s.json(s.admin(), "GET", &collected, json!({})).await.0,
        404,
        "ev-a collected"
    );
    assert_eq!(
        s.json(s.admin(), "GET", &kept, json!({})).await.0,
        200,
        "ev-b kept"
    );
}

/// # Panics
/// Panics when events.k8s.io/v1 isolation or core/v1 Event projection drifts.
#[tokio::test]
async fn events_v1_storage_is_isolated_from_core_v1_events() {
    let Some((_dir, s)) = events_v1_server().await else {
        return;
    };
    seed_projection_fixtures(&s).await;
    let core = "/api/v1/namespaces/team-a/events";
    let (code, v1_list) = s.json(s.admin(), "GET", EVENTS_V1, json!({})).await;
    assert_eq!(code, 200, "v1 list");
    assert_eq!(
        item_names(&v1_list),
        ["shared-v1"],
        "v1 list isolated from core"
    );
    assert_eq!(
        v1_list.pointer("/items/0/note"),
        Some(&json!("observed regarding")),
        "v1 note"
    );
    let (code, list) = s.json(s.admin(), "GET", core, json!({})).await;
    assert_eq!(code, 200, "core list");
    assert_eq!(
        item_names(&list),
        ["shared", "shared-v1"],
        "core projects v1"
    );
    let expected = json!({"apiVersion":"v1","kind":"Event","involvedObject":"web","message":"observed regarding","reportingComponent":"test-controller","sourceComponent":"test-controller","sourceHost":"scheduler-1"});
    assert_eq!(
        core_event_projection_view(list.pointer("/items/1").expect("projected")),
        expected,
        "projection"
    );
    let filtered = format!("{core}?fieldSelector=source%3Dtest-controller");
    let (code, list) = s.json(s.admin(), "GET", &filtered, json!({})).await;
    assert_eq!(code, 200, "filtered list");
    assert_eq!(
        item_names(&list),
        ["shared", "shared-v1"],
        "source selector matches core and projected"
    );
}

/// # Panics
/// Panics when cluster-wide core/v1 Event lists omit projected events.k8s.io events.
#[tokio::test]
async fn core_v1_event_cluster_list_projects_events_v1() {
    let Some((_dir, s)) = events_v1_server().await else {
        return;
    };
    let core = "/api/v1/namespaces/team-a/events";
    let _core = create_ok(
        &s,
        core,
        event("cluster-core", "Pod", "web", "uid-1", "Core", "Normal"),
    )
    .await;
    let _v1 = create_ok(&s, EVENTS_V1, events_v1_event("cluster-v1")).await;
    let (code, list) = s.json(s.admin(), "GET", "/api/v1/events", json!({})).await;
    assert_eq!(code, 200, "cluster core events: {list}");
    assert_eq!(
        item_names(&list),
        vec!["cluster-core", "cluster-v1"],
        "cluster core list projects v1"
    );
}

/// # Panics
/// Panics when events.k8s.io/v1 regarding namespace validation drifts.
#[tokio::test]
async fn events_v1_regarding_namespace_mismatch_is_rejected() {
    let Some((_dir, s)) = events_v1_server().await else {
        return;
    };
    let mut bad = events_v1_event("bad-ns");
    if let Some(regarding) = bad.pointer_mut("/regarding").and_then(Value::as_object_mut) {
        regarding.insert("namespace".to_owned(), json!("team-b"));
    }
    let (code, body) = s.json(s.admin(), "POST", EVENTS_V1, bad).await;
    assert_eq!(code, 422, "mismatched regarding namespace: {body}");
    let mut empty = events_v1_event("empty-ns");
    if let Some(regarding) = empty
        .pointer_mut("/regarding")
        .and_then(Value::as_object_mut)
    {
        regarding.remove("namespace");
    }
    let (code, created) = s.json(s.admin(), "POST", EVENTS_V1, empty).await;
    assert_eq!(code, 201, "empty regarding namespace accepted: {created}");
}

/// # Panics
/// Panics when events.k8s.io/v1 field selectors do not filter new Event fields.
#[tokio::test]
async fn events_v1_field_selectors_filter_regarding_controller_and_note() {
    let Some((_dir, s)) = events_v1_server().await else {
        return;
    };
    let _created = create_ok(&s, EVENTS_V1, events_v1_event("ev-select")).await;
    for selector in [
        "regarding.kind%3DPod",
        "regarding.namespace%3Dteam-a",
        "regarding.name%3Dweb",
        "regarding.uid%3Duid-1",
        "regarding.apiVersion%3Dv1",
        "regarding.resourceVersion%3D7",
        "regarding.fieldPath%3Dmetadata.name",
        "reportingController%3Dscheduler",
        "note%3Dobserved%20regarding",
    ] {
        let path = format!("{EVENTS_V1}?fieldSelector={selector}");
        let (code, list) = s.json(s.admin(), "GET", &path, json!({})).await;
        assert_eq!(code, 200, "{selector}: {list}");
        let names: Vec<_> = list
            .get("items")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .filter_map(|item| item.pointer("/metadata/name").and_then(Value::as_str))
            .collect();
        assert_eq!(names, vec!["ev-select"], "{selector} matches event");
    }
}

/// # Panics
/// Panics when events.k8s.io/v1 Table output omits regarding or note cells.
#[tokio::test]
async fn events_v1_table_renders_regarding_and_note() {
    let Some((_dir, s)) = events_v1_server().await else {
        return;
    };
    let _created = create_ok(&s, EVENTS_V1, events_v1_event("ev-table")).await;
    let accept = "application/json;as=Table;v=v1;g=meta.k8s.io";
    let (code, table) = get_accept(&s, EVENTS_V1, accept).await;
    assert_eq!(code, 200, "table: {table}");
    assert_eq!(table.pointer("/kind"), Some(&json!("Table")), "table kind");
    let cells = table
        .pointer("/rows/0/cells")
        .and_then(Value::as_array)
        .expect("table row cells");
    assert_eq!(cells.get(1), Some(&json!("Normal")), "type cell");
    assert_eq!(cells.get(2), Some(&json!("Scheduled")), "reason cell");
    assert_eq!(
        cells.get(3),
        Some(&json!("Pod/web")),
        "regarding object cell"
    );
    assert_eq!(
        cells.get(4),
        Some(&json!("observed regarding")),
        "note cell"
    );
}

/// # Panics
/// Panics when events.k8s.io/v1 watch does not emit added and deleted events.
#[tokio::test]
async fn events_v1_watch_replays_added_and_deleted() {
    let Some((_dir, s)) = events_v1_server().await else {
        return;
    };
    let (code, list) = s.json(s.admin(), "GET", EVENTS_V1, json!({})).await;
    assert_eq!(code, 200, "list before watch: {list}");
    let rv = list
        .pointer("/metadata/resourceVersion")
        .and_then(Value::as_str)
        .expect("resourceVersion");
    let path = format!("{EVENTS_V1}?watch=true&resourceVersion={rv}&timeoutSeconds=1");
    let watch = s.raw(s.admin(), "GET", &path, json!({}), &[]).await;
    assert_eq!(watch.status(), 200, "watch status");
    let created = create_ok(&s, EVENTS_V1, events_v1_event("ev-watch")).await;
    assert_eq!(
        created.pointer("/metadata/name"),
        Some(&json!("ev-watch")),
        "created watched event"
    );
    let item = format!("{EVENTS_V1}/ev-watch");
    let (code, deleted) = s.json(s.admin(), "DELETE", &item, json!({})).await;
    assert_eq!(code, 200, "delete watched event: {deleted}");
    let bytes = watch.into_body().collect().await.unwrap().to_bytes();
    let events: Vec<Value> = std::str::from_utf8(&bytes)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let types: Vec<&str> = events
        .iter()
        .filter_map(|event| event.pointer("/type").and_then(Value::as_str))
        .collect();
    assert_eq!(types, vec!["ADDED", "DELETED"], "watch event types");
    assert!(
        events
            .iter()
            .all(|event| { event.pointer("/object/metadata/name") == Some(&json!("ev-watch")) }),
        "watched object names"
    );
}

/// # Panics
/// Panics when an events.k8s.io/v1 protobuf request does not decode and persist.
#[tokio::test]
async fn events_v1_protobuf_request_round_trip() {
    let Some((_dir, s)) = events_v1_server().await else {
        return;
    };
    let wire = events_v1_protobuf("proto-event").expect("protobuf event wire");
    let response = s
        .raw_bytes(
            s.admin(),
            "POST",
            EVENTS_V1,
            wire,
            &[("Content-Type", "application/vnd.kubernetes.protobuf")],
        )
        .await;
    let code = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let created: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(code, 201, "protobuf create: {created}");
    assert_eq!(
        created.pointer("/apiVersion"),
        Some(&json!("events.k8s.io/v1")),
        "protobuf apiVersion"
    );
    assert_eq!(
        created.pointer("/kind"),
        Some(&json!("Event")),
        "protobuf kind"
    );
    assert_eq!(
        created.pointer("/note"),
        Some(&json!("protobuf note")),
        "protobuf note"
    );
    let read_path = format!("{EVENTS_V1}/proto-event");
    let (code, read) = s.json(s.admin(), "GET", &read_path, json!({})).await;
    assert_eq!(code, 200, "read protobuf event: {read}");
    assert_eq!(
        read.pointer("/note"),
        Some(&json!("protobuf note")),
        "stored protobuf note"
    );
}

async fn networking_server() -> Option<(tempfile::TempDir, Server)> {
    let dir = tempfile::tempdir().ok()?;
    let s = Server::start(dir.path()).await;
    Some((dir, s))
}

fn networking_v1_ipaddress(name: &str) -> Value {
    json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "IPAddress",
        "metadata": {"name": name},
        "spec": {
            "parentRef": {
                "group": "",
                "resource": "services",
                "namespace": "team-a",
                "name": "web"
            }
        }
    })
}

fn item_names(value: &Value) -> Vec<&str> {
    value
        .pointer("/items")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .filter_map(|item| item.pointer("/metadata/name").and_then(Value::as_str))
        .collect()
}

async fn watch_events(response: hyper::Response<hyper::body::Incoming>) -> Option<Vec<Value>> {
    let bytes = response.into_body().collect().await.ok()?.to_bytes();
    let text = std::str::from_utf8(&bytes).ok()?;
    text.lines()
        .map(|line| serde_json::from_str(line).ok())
        .collect()
}

async fn response_json(response: hyper::Response<hyper::body::Incoming>) -> Option<(u16, Value)> {
    let code = response.status().as_u16();
    let bytes = response.into_body().collect().await.ok()?.to_bytes();
    Some((code, serde_json::from_slice(&bytes).ok()?))
}

fn networking_v1_ipaddress_protobuf(name: &str) -> Option<Vec<u8>> {
    let pool =
        DescriptorPool::decode(include_bytes!("../proto/kubernetes-v1.34.bin").as_ref()).ok()?;
    let mut metadata = DynamicMessage::new(
        pool.get_message_by_name("k8s.io.apimachinery.pkg.apis.meta.v1.ObjectMeta")?,
    );
    metadata.set_field_by_name("name", Pb::String(name.into()));
    let mut parent =
        DynamicMessage::new(pool.get_message_by_name("k8s.io.api.networking.v1.ParentReference")?);
    parent.set_field_by_name("resource", Pb::String("services".into()));
    parent.set_field_by_name("namespace", Pb::String("team-a".into()));
    parent.set_field_by_name("name", Pb::String("web".into()));
    let mut spec =
        DynamicMessage::new(pool.get_message_by_name("k8s.io.api.networking.v1.IPAddressSpec")?);
    spec.set_field_by_name("parentRef", Pb::Message(parent));
    let mut object =
        DynamicMessage::new(pool.get_message_by_name("k8s.io.api.networking.v1.IPAddress")?);
    object.set_field_by_name("metadata", Pb::Message(metadata));
    object.set_field_by_name("spec", Pb::Message(spec));
    let mut type_meta =
        DynamicMessage::new(pool.get_message_by_name("k8s.io.apimachinery.pkg.runtime.TypeMeta")?);
    type_meta.set_field_by_name("apiVersion", Pb::String("networking.k8s.io/v1".into()));
    type_meta.set_field_by_name("kind", Pb::String("IPAddress".into()));
    let mut envelope =
        DynamicMessage::new(pool.get_message_by_name("k8s.io.apimachinery.pkg.runtime.Unknown")?);
    envelope.set_field_by_name("typeMeta", Pb::Message(type_meta));
    envelope.set_field_by_name("raw", Pb::Bytes(object.encode_to_vec().into()));
    let mut wire = b"k8s\0".to_vec();
    wire.extend(envelope.encode_to_vec());
    Some(wire)
}

/// # Panics
/// Panics when networking.k8s.io/v1 discovery omits ServiceCIDR/IPAddress entries.
#[tokio::test]
async fn networking_v1_discovery_lists_servicecidrs_status_and_ipaddresses() {
    let Some((_dir, s)) = networking_server().await else {
        return;
    };
    let (code, list) = s
        .json(s.admin(), "GET", "/apis/networking.k8s.io/v1", json!({}))
        .await;
    assert_eq!(code, 200, "networking discovery: {list}");
    for (name, kind) in [
        ("servicecidrs", "ServiceCIDR"),
        ("ipaddresses", "IPAddress"),
    ] {
        let entry = resource_entry(&list, name).expect("networking resource entry");
        assert_eq!(entry.pointer("/kind"), Some(&json!(kind)), "{name} kind");
        assert_eq!(
            entry.pointer("/namespaced"),
            Some(&json!(false)),
            "{name} cluster-scoped"
        );
        let verbs = entry.pointer("/verbs").and_then(Value::as_array);
        assert!(
            verbs.is_some_and(|verbs| verbs.contains(&json!("deletecollection"))),
            "{name} deletecollection"
        );
    }
    let status = resource_entry(&list, "servicecidrs/status").expect("status subresource");
    assert_eq!(
        status.pointer("/verbs"),
        Some(&json!(["get", "update", "patch"])),
        "servicecidrs/status verbs"
    );
    assert!(
        resource_entry(&list, "ipaddresses/status").is_none(),
        "ipaddresses has no status subresource"
    );
}

/// # Panics
/// Panics when the default kubernetes ServiceCIDR contract drifts.
#[tokio::test]
async fn seeded_servicecidr_get_and_status_contract() {
    let Some((_dir, s)) = networking_server().await else {
        return;
    };
    let base = "/apis/networking.k8s.io/v1/servicecidrs";
    let (code, cidr) = s
        .json(s.admin(), "GET", &format!("{base}/kubernetes"), json!({}))
        .await;
    assert_eq!(code, 200, "get ServiceCIDR: {cidr}");
    assert_eq!(
        cidr.pointer("/apiVersion"),
        Some(&json!("networking.k8s.io/v1")),
        "apiVersion"
    );
    assert_eq!(cidr.pointer("/kind"), Some(&json!("ServiceCIDR")), "kind");
    assert_eq!(
        cidr.get("spec"),
        Some(&json!({"cidrs": ["10.43.0.0/16"]})),
        "spec"
    );
    let condition = json!({
        "type": "Ready",
        "status": "True",
        "reason": "Ready",
        "message": "ServiceCIDR is ready",
        "lastTransitionTime": "1970-01-01T00:00:00Z"
    });
    assert_eq!(
        cidr.pointer("/status/conditions/0"),
        Some(&condition),
        "status"
    );
    let status_path = format!("{base}/kubernetes/status");
    let (code, subresource) = s.json(s.admin(), "GET", &status_path, json!({})).await;
    assert_eq!(code, 200, "get ServiceCIDR status: {subresource}");
    assert_eq!(
        subresource.pointer("/status/conditions/0"),
        Some(&condition),
        "status subresource"
    );
}

/// # Panics
/// Panics when the default ServiceCIDR list omits kubernetes.
#[tokio::test]
async fn seeded_servicecidr_list_contract() {
    let Some((_dir, s)) = networking_server().await else {
        return;
    };
    let base = "/apis/networking.k8s.io/v1/servicecidrs";
    let (code, list) = s.json(s.admin(), "GET", base, json!({})).await;
    assert_eq!(code, 200, "list ServiceCIDRs: {list}");
    assert_eq!(
        list.pointer("/kind"),
        Some(&json!("ServiceCIDRList")),
        "list kind"
    );
    assert_eq!(item_names(&list), vec!["kubernetes"], "listed names");
}

/// # Panics
/// Panics when watching the seeded ServiceCIDR misses updates.
#[tokio::test]
async fn seeded_servicecidr_watch_emits_update() {
    let Some((_dir, s)) = networking_server().await else {
        return;
    };
    let base = "/apis/networking.k8s.io/v1/servicecidrs";
    let (code, list) = s.json(s.admin(), "GET", base, json!({})).await;
    assert_eq!(code, 200, "list before watch: {list}");
    let rv = list
        .pointer("/metadata/resourceVersion")
        .and_then(Value::as_str)
        .expect("resourceVersion");
    let path = format!("{base}?watch=true&resourceVersion={rv}&timeoutSeconds=1");
    let watch = s.raw(s.admin(), "GET", &path, json!({}), &[]).await;
    assert_eq!(watch.status(), 200, "watch status");
    let item = format!("{base}/kubernetes");
    let (code, patched) = s
        .patch(
            s.admin(),
            &item,
            "application/merge-patch+json",
            json!({"metadata":{"labels":{"watch":"yes"}}}),
        )
        .await;
    assert_eq!(code, 200, "patch watched ServiceCIDR: {patched}");
    assert_eq!(
        patched.pointer("/metadata/labels/watch"),
        Some(&json!("yes")),
        "patched label"
    );
    let events = watch_events(watch).await.expect("watch events");
    assert!(
        events.iter().any(|event| {
            event.pointer("/type") == Some(&json!("MODIFIED"))
                && event.pointer("/object/metadata/name") == Some(&json!("kubernetes"))
        }),
        "watch MODIFIED event: {events:?}"
    );
}

/// # Panics
/// Panics when IPAddress create accepts invalid names or rejects canonical IPs.
#[tokio::test]
async fn ipaddress_create_accepts_canonical_addresses_and_rejects_invalid_names() {
    let Some((_dir, s)) = networking_server().await else {
        return;
    };
    let base = "/apis/networking.k8s.io/v1/ipaddresses";
    for name in ["255.255.255.255", "fe80::42:1dff:fe84:f9e2"] {
        let (code, created) = s
            .json(s.admin(), "POST", base, networking_v1_ipaddress(name))
            .await;
        assert_eq!(code, 201, "create {name}: {created}");
        assert_eq!(
            created.pointer("/apiVersion"),
            Some(&json!("networking.k8s.io/v1")),
            "{name} apiVersion"
        );
        assert_eq!(
            created.pointer("/kind"),
            Some(&json!("IPAddress")),
            "{name} kind"
        );
        assert_eq!(
            created.pointer("/metadata/name"),
            Some(&json!(name)),
            "{name} name"
        );
        assert_eq!(
            created.pointer("/spec/parentRef/name"),
            Some(&json!("web")),
            "{name} parent"
        );
    }
    for name in ["not-an-ip", "999.1.1.1", "fe80::zzzz"] {
        let (code, rejected) = s
            .json(s.admin(), "POST", base, networking_v1_ipaddress(name))
            .await;
        assert_eq!(code, 422, "reject {name}: {rejected}");
    }
}

/// # Panics
/// Panics when IPAddress strategic patch semantics drift.
#[tokio::test]
async fn ipaddress_strategic_patch_contract() {
    let Some((_dir, s)) = networking_server().await else {
        return;
    };
    let base = "/apis/networking.k8s.io/v1/ipaddresses";
    let name = "fe80::42:1dff:fe84:f9e2";
    let _created = create_ok(&s, base, networking_v1_ipaddress(name)).await;
    let item = format!("{base}/{name}");
    let patch =
        json!({"metadata":{"labels":{"patched":"yes"}},"spec":{"parentRef":{"name":"web-2"}}});
    let (code, patched) = s
        .patch(
            s.admin(),
            &item,
            "application/strategic-merge-patch+json",
            patch,
        )
        .await;
    assert_eq!(code, 200, "strategic patch: {patched}");
    assert_eq!(
        patched.pointer("/metadata/labels/patched"),
        Some(&json!("yes")),
        "patched label"
    );
    assert_eq!(
        patched.pointer("/spec/parentRef/name"),
        Some(&json!("web-2")),
        "patched parent"
    );
    assert_eq!(
        patched.pointer("/spec/parentRef/resource"),
        Some(&json!("services")),
        "patch preserves resource"
    );
}

/// # Panics
/// Panics when IPAddress update semantics drift.
#[tokio::test]
async fn ipaddress_update_contract() {
    let Some((_dir, s)) = networking_server().await else {
        return;
    };
    let base = "/apis/networking.k8s.io/v1/ipaddresses";
    let name = "fe80::42:1dff:fe84:f9e2";
    let created = create_ok(&s, base, networking_v1_ipaddress(name)).await;
    let item = format!("{base}/{name}");
    let uid = created.pointer("/metadata/uid").cloned();
    let mut updated = created;
    *updated
        .pointer_mut("/spec/parentRef/name")
        .expect("parent name field") = json!("web-3");
    let (code, saved) = s.json(s.admin(), "PUT", &item, updated).await;
    assert_eq!(code, 200, "update: {saved}");
    assert_eq!(
        saved.pointer("/spec/parentRef/name"),
        Some(&json!("web-3")),
        "updated parent"
    );
    assert_eq!(saved.pointer("/metadata/uid").cloned(), uid, "uid stable");
}

/// # Panics
/// Panics when IPAddress get or list semantics drift.
#[tokio::test]
async fn ipaddress_get_and_list_contract() {
    let Some((_dir, s)) = networking_server().await else {
        return;
    };
    let base = "/apis/networking.k8s.io/v1/ipaddresses";
    let name = "fe80::42:1dff:fe84:f9e2";
    let _created = create_ok(&s, base, networking_v1_ipaddress(name)).await;
    let item = format!("{base}/{name}");
    let (code, read) = s.json(s.admin(), "GET", &item, json!({})).await;
    assert_eq!(code, 200, "get IPAddress: {read}");
    assert_eq!(
        read.pointer("/metadata/name"),
        Some(&json!(name)),
        "read name"
    );
    assert_eq!(
        read.pointer("/spec/parentRef/name"),
        Some(&json!("web")),
        "read parent"
    );
    let (code, list) = s.json(s.admin(), "GET", base, json!({})).await;
    assert_eq!(code, 200, "list IPAddresses: {list}");
    assert_eq!(
        list.pointer("/kind"),
        Some(&json!("IPAddressList")),
        "list kind"
    );
    assert_eq!(item_names(&list), vec![name], "listed IPAddress names");
}

/// # Panics
/// Panics when IPAddress watch misses added or deleted events.
#[tokio::test]
async fn ipaddress_watch_replays_added_and_deleted() {
    let Some((_dir, s)) = networking_server().await else {
        return;
    };
    let base = "/apis/networking.k8s.io/v1/ipaddresses";
    let name = "192.0.2.10";
    let (code, list) = s.json(s.admin(), "GET", base, json!({})).await;
    assert_eq!(code, 200, "list before watch: {list}");
    let rv = list
        .pointer("/metadata/resourceVersion")
        .and_then(Value::as_str)
        .expect("resourceVersion");
    let path = format!("{base}?watch=true&resourceVersion={rv}&timeoutSeconds=1");
    let watch = s.raw(s.admin(), "GET", &path, json!({}), &[]).await;
    assert_eq!(watch.status(), 200, "watch status");
    let created = create_ok(&s, base, networking_v1_ipaddress(name)).await;
    assert_eq!(
        created.pointer("/metadata/name"),
        Some(&json!(name)),
        "created watched IPAddress"
    );
    let item = format!("{base}/{name}");
    let (code, deleted) = s.json(s.admin(), "DELETE", &item, json!({})).await;
    assert_eq!(code, 200, "delete watched IPAddress: {deleted}");
    let events = watch_events(watch).await.expect("watch events");
    let types: Vec<&str> = events
        .iter()
        .filter_map(|event| event.pointer("/type").and_then(Value::as_str))
        .collect();
    assert_eq!(types, vec!["ADDED", "DELETED"], "watch event types");
    assert!(
        events
            .iter()
            .all(|event| event.pointer("/object/metadata/name") == Some(&json!(name))),
        "watched object names"
    );
}

/// # Panics
/// Panics when IPAddress delete or deletecollection removes the wrong objects.
#[tokio::test]
async fn ipaddress_delete_and_deletecollection_remove_only_selected() {
    let Some((_dir, s)) = networking_server().await else {
        return;
    };
    let base = "/apis/networking.k8s.io/v1/ipaddresses";
    for name in ["192.0.2.1", "192.0.2.2", "192.0.2.3"] {
        let _created = create_ok(&s, base, networking_v1_ipaddress(name)).await;
    }
    let single = format!("{base}/192.0.2.3");
    let (code, deleted) = s.json(s.admin(), "DELETE", &single, json!({})).await;
    assert_eq!(code, 200, "delete IPAddress: {deleted}");
    assert_eq!(
        s.json(s.admin(), "GET", &single, json!({})).await.0,
        404,
        "deleted IPAddress missing"
    );
    let query = format!("{base}?fieldSelector=metadata.name%3D192.0.2.1");
    let (code, body) = s.json(s.admin(), "DELETE", &query, json!({})).await;
    assert_eq!(code, 200, "deletecollection: {body}");
    assert_eq!(
        body.pointer("/kind"),
        Some(&json!("IPAddressList")),
        "deletecollection kind"
    );
    assert_eq!(
        item_names(&body),
        vec!["192.0.2.1"],
        "collected IPAddress names"
    );
    for (name, expected) in [("192.0.2.1", 404), ("192.0.2.2", 200)] {
        let path = format!("{base}/{name}");
        let code = s.json(s.admin(), "GET", &path, json!({})).await.0;
        assert_eq!(code, expected, "post-collection {name}");
    }
}

/// # Panics
/// Panics when an IPAddress protobuf request does not decode and persist.
#[tokio::test]
async fn ipaddress_protobuf_request_round_trip() {
    let Some((_dir, s)) = networking_server().await else {
        return;
    };
    let base = "/apis/networking.k8s.io/v1/ipaddresses";
    let wire = networking_v1_ipaddress_protobuf("192.0.2.50").expect("IPAddress protobuf wire");
    let headers = [("Content-Type", "application/vnd.kubernetes.protobuf")];
    let response = s.raw_bytes(s.admin(), "POST", base, wire, &headers).await;
    let (code, created) = response_json(response).await.expect("protobuf response");
    assert_eq!(code, 201, "protobuf create: {created}");
    assert_eq!(
        created.pointer("/apiVersion"),
        Some(&json!("networking.k8s.io/v1")),
        "apiVersion"
    );
    assert_eq!(created.pointer("/kind"), Some(&json!("IPAddress")), "kind");
    assert_eq!(
        created.pointer("/metadata/name"),
        Some(&json!("192.0.2.50")),
        "name"
    );
    assert_eq!(
        created.pointer("/spec/parentRef"),
        Some(&json!({"resource":"services","namespace":"team-a","name":"web"})),
        "parentRef"
    );
    let (code, read) = s
        .json(s.admin(), "GET", &format!("{base}/192.0.2.50"), json!({}))
        .await;
    assert_eq!(code, 200, "read protobuf IPAddress: {read}");
    assert_eq!(
        read.pointer("/spec/parentRef/name"),
        Some(&json!("web")),
        "stored parent"
    );
}

// G0-1 policy/v1 PodDisruptionBudget API tests.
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

fn pdb_status(healthy: i64, allowed: i64) -> Value {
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
    let mut initial = pdb_status(1, 0);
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
    let (code, updated) = put_status(
        &s,
        "web",
        status_body("web", &rv(&created), pdb_status(3, 1)),
    )
    .await;
    assert_eq!(code, 200, "{updated}");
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
    let (code, updated) = put_status(
        &s,
        "web",
        status_body("web", &rv(&created), pdb_status(3, 1)),
    )
    .await;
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
    let mut full = pdb_status(2, 1);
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
            json!({"status": pdb_status(4, 2)}),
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
    let mut full = pdb_status(2, 1);
    if let Some(object) = full.as_object_mut() {
        object.insert("disruptionsAllowed".into(), json!(-1));
    }
    let (code, rejected) = put_status(&s, "api", status_body("api", &rv(&created), full)).await;
    assert_eq!(code, 422, "{rejected}");
    let mut bad = pdb_status(2, 1);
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
    let (code, updated) = put_status(
        &s,
        "web",
        status_body("web", &rv(&created), pdb_status(4, 1)),
    )
    .await;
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

/// # Panics
/// Panics when the fixture Pod cannot be created.
async fn eviction_pod(s: &Server, namespace: &str, name: &str) -> Value {
    let (code, created) = s
        .json(
            s.admin(),
            "POST",
            &format!("/api/v1/namespaces/{namespace}/pods"),
            restricted_pod(name, &json!({})),
        )
        .await;
    assert_eq!(code, 201, "create fixture Pod: {created}");
    created
}

fn eviction_body(version: &str, pod: &str, namespace: &str, options: Value) -> Value {
    let mut body = json!({
        "apiVersion": version,
        "kind": "Eviction",
        "metadata": {"name": pod, "namespace": namespace}
    });
    if let Some(object) = body.as_object_mut() {
        object.insert("deleteOptions".into(), options);
    }
    body
}

/// # Panics
/// Panics when a Status success response differs from the contract.
fn assert_eviction_success(body: &Value, code: i64, label: &str) {
    assert_eq!(
        body.pointer("/apiVersion"),
        Some(&json!("v1")),
        "{label} apiVersion"
    );
    assert_eq!(
        body.pointer("/kind"),
        Some(&json!("Status")),
        "{label} kind"
    );
    assert_eq!(
        body.pointer("/status"),
        Some(&json!("Success")),
        "{label} status"
    );
    assert_eq!(body.pointer("/code"), Some(&json!(code)), "{label} code");
}

/// # Panics
/// Panics when the eviction grant cannot be created.
async fn grant_eviction_create(s: &Server, namespace: &str) {
    let role = json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"evictor","namespace":namespace},"rules":[{"apiGroups":[""],"resources":["pods/eviction"],"verbs":["create"]}]});
    let binding = json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"evictor","namespace":namespace},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"evictor"},"subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"User","name":"alice"}]});
    create_ok(
        s,
        &format!("/apis/rbac.authorization.k8s.io/v1/namespaces/{namespace}/roles"),
        role,
    )
    .await;
    create_ok(
        s,
        &format!("/apis/rbac.authorization.k8s.io/v1/namespaces/{namespace}/rolebindings"),
        binding,
    )
    .await;
}

async fn pod_exists(s: &Server, namespace: &str, name: &str) -> bool {
    s.json(
        s.admin(),
        "GET",
        &format!("/api/v1/namespaces/{namespace}/pods/{name}"),
        json!({}),
    )
    .await
    .0 == 200
}

/// # Panics
/// Panics when `/api/v1` discovery omits the Pod eviction subresource.
#[tokio::test]
async fn eviction_discovery_advertises_pod_eviction_subresource() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let (code, discovery) = s.json(s.admin(), "GET", "/api/v1", json!({})).await;
    assert_eq!(code, 200, "{discovery}");
    let entries = discovery
        .get("resources")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let entry = entries
        .iter()
        .find(|entry| entry.pointer("/name") == Some(&json!("pods/eviction")))
        .unwrap_or(&Value::Null);
    assert_eq!(entry.pointer("/group"), Some(&json!("policy")), "group");
    assert_eq!(entry.pointer("/version"), Some(&json!("v1")), "version");
    assert_eq!(entry.pointer("/kind"), Some(&json!("Eviction")), "kind");
    assert_eq!(entry.pointer("/verbs"), Some(&json!(["create"])), "verbs");
    assert_eq!(
        entry.pointer("/namespaced"),
        Some(&json!(true)),
        "namespaced"
    );
}

/// # Panics
/// Panics when v1 or v1beta1 JSON Eviction requests do not delete Pods.
#[tokio::test]
async fn eviction_route_deletes_pod_for_v1_and_v1beta1_json() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("evict-ns").await;
    eviction_pod(&s, "evict-ns", "web").await;
    let path = "/api/v1/namespaces/evict-ns/pods/web/eviction";
    let body = eviction_body(
        "policy/v1",
        "web",
        "evict-ns",
        json!({"gracePeriodSeconds": 0, "propagationPolicy": "Background"}),
    );
    let (code, deleted) = s.json(s.admin(), "POST", path, body).await;
    assert_eq!(code, 200, "{deleted}");
    assert_eviction_success(&deleted, 200, "v1 eviction");
    let (code, gone) = s
        .json(
            s.admin(),
            "GET",
            "/api/v1/namespaces/evict-ns/pods/web",
            json!({}),
        )
        .await;
    assert_eq!(code, 404, "{gone}");
    eviction_pod(&s, "evict-ns", "beta").await;
    let beta_path = "/api/v1/namespaces/evict-ns/pods/beta/eviction";
    let beta = json!({
        "apiVersion": "policy/v1beta1",
        "kind": "Eviction",
        "metadata": {"name": "", "namespace": ""},
        "deleteOptions": {"gracePeriodSeconds": 0}
    });
    let (code, deleted) = s.json(s.admin(), "POST", beta_path, beta).await;
    assert_eq!(code, 200, "{deleted}");
    assert_eviction_success(&deleted, 200, "v1beta1 eviction");
}

/// # Panics
/// Panics when query dry-run eviction mutates the Pod or returns the wrong status.
#[tokio::test]
async fn eviction_route_query_dry_run_keeps_pod() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("evict-ns").await;
    eviction_pod(&s, "evict-ns", "web").await;
    let body = eviction_body("policy/v1", "web", "evict-ns", json!({}));
    let path = "/api/v1/namespaces/evict-ns/pods/web/eviction?dryRun=All";
    let (code, dry) = s.json(s.admin(), "POST", path, body).await;
    assert_eq!(code, 201, "{dry}");
    assert_eviction_success(&dry, 201, "query dry-run eviction");
    let (code, kept) = s
        .json(
            s.admin(),
            "GET",
            "/api/v1/namespaces/evict-ns/pods/web",
            json!({}),
        )
        .await;
    assert_eq!(code, 200, "{kept}");
}

/// # Panics
/// Panics when body dry-run eviction mutates the Pod or returns the wrong status.
#[tokio::test]
async fn eviction_route_body_dry_run_keeps_pod() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("evict-ns").await;
    eviction_pod(&s, "evict-ns", "web").await;
    let body = eviction_body(
        "policy/v1",
        "web",
        "evict-ns",
        json!({"dryRun": ["All"], "gracePeriodSeconds": 0}),
    );
    let path = "/api/v1/namespaces/evict-ns/pods/web/eviction";
    let (code, dry) = s.json(s.admin(), "POST", path, body).await;
    assert_eq!(code, 201, "{dry}");
    assert_eviction_success(&dry, 201, "body dry-run eviction");
    let (code, kept) = s
        .json(
            s.admin(),
            "GET",
            "/api/v1/namespaces/evict-ns/pods/web",
            json!({}),
        )
        .await;
    assert_eq!(code, 200, "{kept}");
}

/// # Panics
/// Panics when Eviction preconditions do not gate Pod deletion.
#[tokio::test]
async fn eviction_route_honors_preconditions() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("evict-ns").await;
    let created = eviction_pod(&s, "evict-ns", "web").await;
    let path = "/api/v1/namespaces/evict-ns/pods/web/eviction";
    let wrong = eviction_body(
        "policy/v1",
        "web",
        "evict-ns",
        json!({"gracePeriodSeconds": 0, "preconditions": {"uid": "wrong"}}),
    );
    let (code, conflict) = s.json(s.admin(), "POST", path, wrong).await;
    assert_eq!(code, 409, "{conflict}");
    let uid = created
        .pointer("/metadata/uid")
        .cloned()
        .unwrap_or(Value::Null);
    let rv = created
        .pointer("/metadata/resourceVersion")
        .cloned()
        .unwrap_or(Value::Null);
    let correct = eviction_body(
        "policy/v1",
        "web",
        "evict-ns",
        json!({"gracePeriodSeconds": 0, "preconditions": {"uid": uid, "resourceVersion": rv}}),
    );
    let (code, deleted) = s.json(s.admin(), "POST", path, correct).await;
    assert_eq!(code, 200, "{deleted}");
    assert_eviction_success(&deleted, 200, "preconditions eviction");
}

/// # Panics
/// Panics when invalid Eviction payloads are accepted or mutate the Pod.
#[tokio::test]
async fn eviction_route_rejects_invalid_payloads_with_400() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("evict-ns").await;
    eviction_pod(&s, "evict-ns", "web").await;
    let path = "/api/v1/namespaces/evict-ns/pods/web/eviction";
    let cases = [
        json!({"apiVersion": "apps/v1", "kind": "Eviction"}),
        json!({"apiVersion": "policy/v1", "kind": "Pod"}),
        json!({"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"name": "other"}}),
        json!({"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"namespace": "other"}}),
        json!({"apiVersion": "policy/v1", "kind": "Eviction", "metadata": "bad"}),
        json!({"apiVersion": "policy/v1", "kind": "Eviction", "deleteOptions": "bad"}),
        eviction_body(
            "policy/v1",
            "web",
            "evict-ns",
            json!({"gracePeriodSeconds": -1}),
        ),
        eviction_body(
            "policy/v1",
            "web",
            "evict-ns",
            json!({"preconditions": "bad"}),
        ),
    ];
    for body in cases {
        let (code, rejected) = s.json(s.admin(), "POST", path, body).await;
        assert_eq!(code, 400, "{rejected}");
    }
    assert!(pod_exists(&s, "evict-ns", "web").await, "Pod must remain");
}

/// # Panics
/// Panics when invalid Eviction dryRun options are accepted.
#[tokio::test]
async fn eviction_route_rejects_invalid_dry_run_with_400() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("evict-ns").await;
    eviction_pod(&s, "evict-ns", "web").await;
    let path = "/api/v1/namespaces/evict-ns/pods/web/eviction";
    let cases = [
        (
            eviction_body("policy/v1", "web", "evict-ns", json!({"dryRun": ["None"]})),
            "",
        ),
        (
            eviction_body(
                "policy/v1",
                "web",
                "evict-ns",
                json!({"dryRun": ["All", "All"]}),
            ),
            "?dryRun=All",
        ),
        (
            eviction_body("policy/v1", "web", "evict-ns", json!({"dryRun": "All"})),
            "",
        ),
    ];
    for (body, query) in cases {
        let url = format!("{path}{query}");
        let (code, rejected) = s.json(s.admin(), "POST", &url, body).await;
        assert_eq!(code, 400, "{url}: {rejected}");
    }
    assert!(pod_exists(&s, "evict-ns", "web").await, "Pod must remain");
}

/// # Panics
/// Panics when eviction misses Pod existence or RBAC create checks.
#[tokio::test]
async fn eviction_route_requires_pod_and_rbac_create() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("evict-ns").await;
    let path = "/api/v1/namespaces/evict-ns/pods/web/eviction";
    let body = eviction_body(
        "policy/v1",
        "web",
        "evict-ns",
        json!({"gracePeriodSeconds": 0}),
    );
    let (code, missing) = s.json(s.admin(), "POST", path, body.clone()).await;
    assert_eq!(code, 404, "{missing}");
    eviction_pod(&s, "evict-ns", "web").await;
    let Ok(identity) = s.pki.issue_client("alice", None) else {
        return;
    };
    let Ok(client) = s.pki.client_config(Some(&identity)) else {
        return;
    };
    let (code, denied) = s.json(client.clone(), "POST", path, body.clone()).await;
    assert_eq!(code, 403, "{denied}");
    grant_eviction_create(&s, "evict-ns").await;
    let (code, deleted) = s.json(client, "POST", path, body).await;
    assert_eq!(code, 200, "{deleted}");
    assert_eviction_success(&deleted, 200, "rbac eviction");
}

/// # Panics
/// Panics when eviction accepts an unsupported delete propagation policy.
#[tokio::test]
async fn eviction_route_rejects_unsupported_delete_policy() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("evict-ns").await;
    eviction_pod(&s, "evict-ns", "fg").await;
    let unsupported = eviction_body(
        "policy/v1",
        "fg",
        "evict-ns",
        json!({"gracePeriodSeconds": 0, "propagationPolicy": "Foreground"}),
    );
    let path = "/api/v1/namespaces/evict-ns/pods/fg/eviction";
    let (code, rejected) = s.json(s.admin(), "POST", path, unsupported).await;
    assert_eq!(code, 422, "{rejected}");
    let (code, kept) = s
        .json(
            s.admin(),
            "GET",
            "/api/v1/namespaces/evict-ns/pods/fg",
            json!({}),
        )
        .await;
    assert_eq!(code, 200, "{kept}");
}

/// # Panics
/// Panics when protobuf descriptor lookups fail while building the fixture.
fn protobuf_eviction(name: &str) -> Option<Vec<u8>> {
    let pool =
        DescriptorPool::decode(include_bytes!("../proto/kubernetes-v1.34.bin").as_ref()).ok()?;
    let mut metadata = DynamicMessage::new(
        pool.get_message_by_name("k8s.io.apimachinery.pkg.apis.meta.v1.ObjectMeta")?,
    );
    metadata.set_field_by_name("name", Pb::String(name.into()));
    let mut options = DynamicMessage::new(
        pool.get_message_by_name("k8s.io.apimachinery.pkg.apis.meta.v1.DeleteOptions")?,
    );
    options.set_field_by_name("gracePeriodSeconds", Pb::I64(0));
    let mut object =
        DynamicMessage::new(pool.get_message_by_name("k8s.io.api.policy.v1.Eviction")?);
    object.set_field_by_name("metadata", Pb::Message(metadata));
    object.set_field_by_name("deleteOptions", Pb::Message(options));
    let mut type_meta =
        DynamicMessage::new(pool.get_message_by_name("k8s.io.apimachinery.pkg.runtime.TypeMeta")?);
    type_meta.set_field_by_name("apiVersion", Pb::String("policy/v1".into()));
    type_meta.set_field_by_name("kind", Pb::String("Eviction".into()));
    let mut envelope =
        DynamicMessage::new(pool.get_message_by_name("k8s.io.apimachinery.pkg.runtime.Unknown")?);
    envelope.set_field_by_name("typeMeta", Pb::Message(type_meta));
    envelope.set_field_by_name("raw", Pb::Bytes(object.encode_to_vec().into()));
    let mut wire = b"k8s\0".to_vec();
    wire.extend(envelope.encode_to_vec());
    Some(wire)
}

/// # Panics
/// Panics when a protobuf policy/v1 Eviction request fails to delete the Pod.
#[tokio::test]
async fn eviction_route_decodes_policy_v1_protobuf() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("evict-ns").await;
    eviction_pod(&s, "evict-ns", "web").await;
    let wire = protobuf_eviction("web").unwrap_or_default();
    assert!(!wire.is_empty(), "protobuf eviction fixture");
    let path = "/api/v1/namespaces/evict-ns/pods/web/eviction";
    let response = s
        .raw_bytes(
            s.admin(),
            "POST",
            path,
            wire,
            &[("Content-Type", "application/vnd.kubernetes.protobuf")],
        )
        .await;
    let Some((code, deleted)) = response_json(response).await else {
        return;
    };
    assert_eq!(code, 200, "{deleted}");
    assert_eviction_success(&deleted, 200, "protobuf eviction");
    let (code, gone) = s
        .json(
            s.admin(),
            "GET",
            "/api/v1/namespaces/evict-ns/pods/web",
            json!({}),
        )
        .await;
    assert_eq!(code, 404, "{gone}");
}

async fn pdb_eviction_pod(s: &Server, name: &str, labels: Value) -> Value {
    create_ok(
        s,
        "/api/v1/namespaces/pdb-ns/pods",
        restricted_pod(name, &labels),
    )
    .await
}

/// # Panics
/// Panics when the Pod cannot be fetched or its status update is rejected.
async fn set_pdb_pod_status(s: &Server, name: &str, phase: &str, ready: Option<&str>) {
    let path = format!("/api/v1/namespaces/pdb-ns/pods/{name}");
    let (code, mut pod) = admin(s, "GET", &path, json!({})).await;
    assert_eq!(code, 200, "fetch Pod {name}: {pod}");
    let conditions = ready.map_or_else(
        || json!([]),
        |state| {
            json!([{"type": "Ready", "status": state,
                    "lastTransitionTime": "2026-01-01T00:00:00Z"}])
        },
    );
    if let Some(object) = pod.as_object_mut() {
        object.insert(
            "status".into(),
            json!({"phase": phase, "conditions": conditions}),
        );
    }
    let (code, updated) = admin(s, "PUT", &format!("{path}/status"), pod).await;
    assert_eq!(code, 200, "update Pod status {name}: {updated}");
}

/// # Panics
/// Panics when the PDB fixture cannot be created or its status update fails.
async fn seed_pdb(s: &Server, name: &str, spec: Value, status: Value) -> Value {
    let created = create_pdb(s, pdb(name, spec)).await;
    let (code, updated) = put_status(s, name, status_body(name, &rv(&created), status)).await;
    assert_eq!(code, 200, "seed PDB {name} status: {updated}");
    updated
}

/// # Panics
/// Panics when the PDB cannot be fetched.
async fn get_pdb(s: &Server, name: &str) -> Value {
    let path = format!("{COLLECTION}/{name}");
    let (code, pdb) = admin(s, "GET", &path, json!({})).await;
    assert_eq!(code, 200, "get PDB {name}: {pdb}");
    pdb
}

fn observed_status(observed: i64, desired: i64, current: i64, allowed: i64) -> Value {
    json!({
        "observedGeneration": observed,
        "desiredHealthy": desired,
        "currentHealthy": current,
        "disruptionsAllowed": allowed,
        "expectedPods": current
    })
}

async fn evict_pdb_pod(s: &Server, name: &str, query: &str) -> (u16, Value) {
    let path = format!("/api/v1/namespaces/pdb-ns/pods/{name}/eviction{query}");
    let body = eviction_body(
        "policy/v1",
        name,
        "pdb-ns",
        json!({"gracePeriodSeconds": 0}),
    );
    admin(s, "POST", &path, body).await
}

fn matching_pdb_spec() -> Value {
    json!({
        "minAvailable": 1,
        "selector": {"matchLabels": {"app": "web"}}
    })
}

/// # Panics
/// Panics when seeding the running PDB Pod fixture fails.
async fn seed_pdb_running_pod(s: &Server, spec: Value, status: Value) {
    seed_pdb(s, "guard", spec, status).await;
    pdb_eviction_pod(s, "web", json!({"app": "web"})).await;
    set_pdb_pod_status(s, "web", "Running", Some("True")).await;
}

fn status_with_allowed_condition(allowed: i64) -> Value {
    let mut status = observed_status(1, 1, 1, allowed);
    if let Some(object) = status.as_object_mut() {
        object.insert(
            "conditions".into(),
            json!([{
                "type": "DisruptionAllowed",
                "status": "True",
                "observedGeneration": 1,
                "lastTransitionTime": "2026-01-01T00:00:00Z",
                "reason": "SufficientPods",
                "message": "enough"
            }]),
        );
    }
    status
}

/// # Panics
/// Panics when the 429 disruption-budget denial shape drifts.
fn assert_disruption_denial(body: &Value, cause_fragment: &str) {
    assert_eq!(
        body.pointer("/reason"),
        Some(&json!("TooManyRequests")),
        "reason"
    );
    assert_eq!(
        body.pointer("/message"),
        Some(&json!(
            "Cannot evict pod as it would violate the pod's disruption budget."
        )),
        "message"
    );
    assert_eq!(
        body.pointer("/details/causes/0/reason"),
        Some(&json!("DisruptionBudget")),
        "cause type"
    );
    assert!(
        body.pointer("/details/causes/0/message")
            .and_then(Value::as_str)
            .is_some_and(|message| message.contains(cause_fragment)),
        "cause message: {body}"
    );
}

/// # Panics
/// Panics when the decremented PDB status fields drift.
fn assert_pdb_budget_consumed(pdb: &Value) {
    assert_eq!(
        pdb.pointer("/status/disruptionsAllowed"),
        Some(&json!(0)),
        "budget"
    );
    assert_eq!(
        pdb.pointer("/status/disruptedPods/old"),
        Some(&json!("2026-01-01T00:00:00Z")),
        "old disrupted pod preserved"
    );
    assert!(
        pdb.pointer("/status/disruptedPods/web")
            .and_then(Value::as_str)
            .is_some(),
        "evicted pod recorded: {pdb}"
    );
    assert_eq!(
        pdb.pointer("/status/conditions/0/status"),
        Some(&json!("False")),
        "condition"
    );
    assert_eq!(
        pdb.pointer("/status/conditions/0/reason"),
        Some(&json!("InsufficientPods")),
        "reason"
    );
    assert_eq!(
        pdb.pointer("/status/conditions/0/observedGeneration"),
        Some(&json!(1)),
        "generation"
    );
}

/// # Panics
/// Panics when dry-run eviction does not return 201 Status Success.
async fn assert_dry_run_variants(s: &Server) {
    let (code, dry) = evict_pdb_pod(s, "web", "?dryRun=All").await;
    assert_eq!(code, 201, "{dry}");
    assert_eviction_success(&dry, 201, "query dry-run eviction");
    let path = "/api/v1/namespaces/pdb-ns/pods/web/eviction";
    let body = eviction_body(
        "policy/v1",
        "web",
        "pdb-ns",
        json!({"gracePeriodSeconds": 0, "dryRun": ["All"]}),
    );
    let (code, dry) = admin(s, "POST", path, body).await;
    assert_eq!(code, 201, "{dry}");
    assert_eviction_success(&dry, 201, "body dry-run eviction");
}

/// # Panics
/// Panics when an eviction with no allowed disruptions mutates Pod or PDB.
#[tokio::test]
async fn pdb_eviction_returns_429_when_budget_exhausted() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("pdb-ns").await;
    let status = observed_status(1, 1, 1, 0);
    seed_pdb(&s, "guard", matching_pdb_spec(), status).await;
    pdb_eviction_pod(&s, "web", json!({"app": "web"})).await;
    set_pdb_pod_status(&s, "web", "Running", Some("True")).await;
    let (code, blocked) = evict_pdb_pod(&s, "web", "").await;
    assert_eq!(code, 429, "{blocked}");
    assert_disruption_denial(&blocked, "needs 1 healthy pods and has 1 currently");
    assert!(pod_exists(&s, "pdb-ns", "web").await, "Pod remains");
    let pdb = get_pdb(&s, "guard").await;
    assert_eq!(
        pdb.pointer("/status/disruptionsAllowed"),
        Some(&json!(0)),
        "unchanged"
    );
    assert_eq!(
        pdb.pointer("/status/disruptedPods"),
        None,
        "no disruption recorded"
    );
}

/// # Panics
/// Panics when a stale PDB generation does not block eviction with 429.
#[tokio::test]
async fn pdb_eviction_returns_429_when_observed_generation_is_stale() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("pdb-ns").await;
    let status = observed_status(0, 1, 1, 1);
    let created = seed_pdb(&s, "guard", matching_pdb_spec(), status).await;
    assert_eq!(
        created.pointer("/metadata/generation"),
        Some(&json!(1)),
        "PDB generation"
    );
    pdb_eviction_pod(&s, "web", json!({"app": "web"})).await;
    set_pdb_pod_status(&s, "web", "Running", Some("True")).await;
    let (code, blocked) = evict_pdb_pod(&s, "web", "").await;
    assert_eq!(code, 429, "{blocked}");
    assert!(
        blocked
            .pointer("/message")
            .and_then(Value::as_str)
            .is_some_and(|message| {
                message.contains("guard") && message.contains("still being processed")
            }),
        "message: {blocked}"
    );
    assert_eq!(
        blocked.pointer("/details/causes/0/reason"),
        Some(&json!("DisruptionBudget")),
        "generation cause"
    );
    assert!(pod_exists(&s, "pdb-ns", "web").await, "Pod remains");
    let pdb = get_pdb(&s, "guard").await;
    assert_eq!(
        pdb.pointer("/status/disruptionsAllowed"),
        Some(&json!(1)),
        "PDB budget remains"
    );
}

/// # Panics
/// Panics when two matching PDBs do not fail eviction without mutation.
#[tokio::test]
async fn pdb_eviction_rejects_multiple_matching_pdbs() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("pdb-ns").await;
    let status = observed_status(1, 1, 1, 2);
    seed_pdb(&s, "one", matching_pdb_spec(), status.clone()).await;
    seed_pdb(&s, "two", matching_pdb_spec(), status).await;
    pdb_eviction_pod(&s, "web", json!({"app": "web"})).await;
    set_pdb_pod_status(&s, "web", "Running", Some("True")).await;
    let (code, blocked) = evict_pdb_pod(&s, "web", "").await;
    assert_eq!(code, 500, "{blocked}");
    assert_eq!(
        blocked.pointer("/message"),
        Some(&json!(
            "This pod has more than one PodDisruptionBudget, which the eviction subresource does not support."
        )),
        "multiple PDB message"
    );
    assert!(pod_exists(&s, "pdb-ns", "web").await, "Pod remains");
    for name in ["one", "two"] {
        let pdb = get_pdb(&s, name).await;
        assert_eq!(
            pdb.pointer("/status/disruptionsAllowed"),
            Some(&json!(2)),
            "{name} budget unchanged"
        );
        assert_eq!(
            pdb.pointer("/status/disruptedPods"),
            None,
            "{name} no disrupted pod"
        );
    }
}

/// # Panics
/// Panics when allowed eviction fails to decrement PDB and delete Pod.
#[tokio::test]
async fn pdb_eviction_decrements_budget_records_disruption_and_deletes_pod() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("pdb-ns").await;
    let mut status = status_with_allowed_condition(1);
    if let Some(object) = status.as_object_mut() {
        object.insert(
            "disruptedPods".into(),
            json!({"old": "2026-01-01T00:00:00Z"}),
        );
    }
    seed_pdb_running_pod(&s, matching_pdb_spec(), status).await;
    let (code, deleted) = evict_pdb_pod(&s, "web", "").await;
    assert_eq!(code, 200, "{deleted}");
    assert_eviction_success(&deleted, 200, "PDB allowed eviction");
    assert!(!pod_exists(&s, "pdb-ns", "web").await, "Pod deleted");
    let pdb = get_pdb(&s, "guard").await;
    assert_pdb_budget_consumed(&pdb);
}

/// # Panics
/// Panics when dry-run eviction mutates PDB status or deletes the Pod.
#[tokio::test]
async fn pdb_eviction_dry_run_leaves_pdb_and_pod_untouched() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("pdb-ns").await;
    seed_pdb_running_pod(&s, matching_pdb_spec(), status_with_allowed_condition(1)).await;
    assert_dry_run_variants(&s).await;
    assert!(pod_exists(&s, "pdb-ns", "web").await, "Pod untouched");
    let pdb = get_pdb(&s, "guard").await;
    assert_eq!(
        pdb.pointer("/status/disruptionsAllowed"),
        Some(&json!(1)),
        "budget untouched"
    );
    assert_eq!(
        pdb.pointer("/status/disruptedPods"),
        None,
        "no disruption recorded"
    );
    assert_eq!(
        pdb.pointer("/status/conditions/0/status"),
        Some(&json!("True")),
        "condition kept"
    );
}

/// # Panics
/// Panics when IfHealthyBudget unhealthy Pod eviction policy is not enforced.
#[tokio::test]
async fn pdb_eviction_if_healthy_budget_unhealthy_policy() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("pdb-ns").await;
    let mut spec = matching_pdb_spec();
    if let Some(object) = spec.as_object_mut() {
        object.insert(
            "unhealthyPodEvictionPolicy".into(),
            json!("IfHealthyBudget"),
        );
    }
    seed_pdb(&s, "guard", spec, observed_status(1, 1, 0, 1)).await;
    pdb_eviction_pod(&s, "web", json!({"app": "web"})).await;
    set_pdb_pod_status(&s, "web", "Running", Some("False")).await;
    let (code, blocked) = evict_pdb_pod(&s, "web", "").await;
    assert_eq!(code, 429, "{blocked}");
    assert!(pod_exists(&s, "pdb-ns", "web").await, "unhealthy blocked");
    let current = get_pdb(&s, "guard").await;
    let body = status_body("guard", &rv(&current), observed_status(1, 1, 1, 1));
    assert_eq!(
        put_status(&s, "guard", body).await.0,
        200,
        "raise healthy count"
    );
    let (code, allowed) = evict_pdb_pod(&s, "web", "").await;
    assert_eq!(code, 200, "{allowed}");
    assert_eviction_success(&allowed, 200, "healthy-budget unhealthy eviction");
    let pdb = get_pdb(&s, "guard").await;
    assert_eq!(
        pdb.pointer("/status/disruptionsAllowed"),
        Some(&json!(1)),
        "budget kept"
    );
    assert_eq!(pdb.pointer("/status/disruptedPods"), None, "no disruption");
}

/// # Panics
/// Panics when AlwaysAllow unhealthy Pod eviction policy is not enforced.
#[tokio::test]
async fn pdb_eviction_always_allow_unhealthy_policy() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("pdb-ns").await;
    let always = json!({
        "minAvailable": 1,
        "selector": {"matchLabels": {"app": "slow"}},
        "unhealthyPodEvictionPolicy": "AlwaysAllow"
    });
    seed_pdb(&s, "always", always, observed_status(1, 1, 0, 1)).await;
    pdb_eviction_pod(&s, "slow", json!({"app": "slow"})).await;
    set_pdb_pod_status(&s, "slow", "Running", Some("False")).await;
    let (code, allowed) = evict_pdb_pod(&s, "slow", "").await;
    assert_eq!(code, 200, "{allowed}");
    assert_eviction_success(&allowed, 200, "always-allow eviction");
    assert!(!pod_exists(&s, "pdb-ns", "slow").await, "slow Pod deleted");
    let pdb = get_pdb(&s, "always").await;
    assert_eq!(
        pdb.pointer("/status/disruptionsAllowed"),
        Some(&json!(1)),
        "budget kept"
    );
    assert_eq!(pdb.pointer("/status/disruptedPods"), None, "no disruption");
}

/// # Panics
/// Panics when terminal Pods consume PDB budget.
#[tokio::test]
async fn pdb_eviction_bypasses_terminal_pod() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("pdb-ns").await;
    seed_pdb(
        &s,
        "guard",
        matching_pdb_spec(),
        observed_status(1, 1, 1, 0),
    )
    .await;
    pdb_eviction_pod(&s, "done", json!({"app": "web"})).await;
    set_pdb_pod_status(&s, "done", "Succeeded", None).await;
    let (code, done) = evict_pdb_pod(&s, "done", "").await;
    assert_eq!(code, 200, "{done}");
    assert_eviction_success(&done, 200, "terminal Pod eviction");
    assert!(!pod_exists(&s, "pdb-ns", "done").await, "terminal deleted");
    let pdb = get_pdb(&s, "guard").await;
    assert_eq!(
        pdb.pointer("/status/disruptionsAllowed"),
        Some(&json!(0)),
        "budget kept"
    );
    assert_eq!(pdb.pointer("/status/disruptedPods"), None, "no disruption");
}

/// # Panics
/// Panics when already-deleting Pods consume PDB budget.
#[tokio::test]
async fn pdb_eviction_bypasses_deleting_pod() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("pdb-ns").await;
    seed_pdb(
        &s,
        "guard",
        matching_pdb_spec(),
        observed_status(1, 1, 1, 0),
    )
    .await;
    let mut body = restricted_pod("dying", &json!({"app": "web"}));
    if let Some(meta) = body.pointer_mut("/metadata").and_then(Value::as_object_mut) {
        meta.insert("finalizers".into(), json!(["test.io/hold"]));
    }
    create_ok(&s, "/api/v1/namespaces/pdb-ns/pods", body).await;
    set_pdb_pod_status(&s, "dying", "Running", Some("True")).await;
    let path = "/api/v1/namespaces/pdb-ns/pods/dying";
    let (code, deleting) = admin(&s, "DELETE", path, json!({"gracePeriodSeconds": 30})).await;
    assert_eq!(code, 200, "mark deleting: {deleting}");
    let (code, dying) = admin(&s, "GET", path, json!({})).await;
    assert_eq!(code, 200, "dying Pod kept: {dying}");
    assert!(
        dying.pointer("/metadata/deletionTimestamp").is_some(),
        "timestamp set"
    );
    assert_eq!(
        evict_pdb_pod(&s, "dying", "").await.0,
        200,
        "deleting allowed"
    );
    let pdb = get_pdb(&s, "guard").await;
    assert_eq!(
        pdb.pointer("/status/disruptionsAllowed"),
        Some(&json!(0)),
        "budget kept"
    );
    assert_eq!(pdb.pointer("/status/disruptedPods"), None, "no disruption");
}

/// # Panics
/// Panics when the disruption controller reconcile fails.
async fn run_disruption_once(s: &Server) {
    let Ok(identity) = s
        .pki
        .issue_client(h3s_controllers::DISRUPTION_CONTROLLER_ID, None)
    else {
        return;
    };
    let Ok(kubeconfig) = s.pki.kubeconfig(&s.endpoint(), &identity) else {
        return;
    };
    let Ok(client) = h3s_controllers::client_from_kubeconfig(&kubeconfig).await else {
        return;
    };
    let result = h3s_controllers::disruption_once(&client, "pdb-ns", "guard").await;
    assert!(result.is_ok(), "disruption_once: {result:?}");
}

/// # Panics
/// Panics when controller status does not block eviction with 429.
#[tokio::test]
async fn disruption_controller_status_blocks_eviction_with_429() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("pdb-ns").await;
    create_pdb(&s, pdb("guard", matching_pdb_spec())).await;
    pdb_eviction_pod(&s, "web", json!({"app": "web"})).await;
    set_pdb_pod_status(&s, "web", "Running", Some("True")).await;
    run_disruption_once(&s).await;
    let pdb = get_pdb(&s, "guard").await;
    assert_eq!(pdb.pointer("/status/observedGeneration"), Some(&json!(1)));
    assert_eq!(pdb.pointer("/status/expectedPods"), Some(&json!(1)));
    assert_eq!(pdb.pointer("/status/currentHealthy"), Some(&json!(1)));
    assert_eq!(pdb.pointer("/status/desiredHealthy"), Some(&json!(1)));
    assert_eq!(pdb.pointer("/status/disruptionsAllowed"), Some(&json!(0)));
    assert_eq!(
        pdb.pointer("/status/conditions/0/status"),
        Some(&json!("False"))
    );
    assert_eq!(
        pdb.pointer("/status/conditions/0/reason"),
        Some(&json!("InsufficientPods"))
    );
    let rv = pdb.pointer("/metadata/resourceVersion").cloned();
    run_disruption_once(&s).await;
    let again = get_pdb(&s, "guard").await;
    assert_eq!(
        again.pointer("/metadata/resourceVersion"),
        rv.as_ref(),
        "no idle write"
    );
    let (code, blocked) = evict_pdb_pod(&s, "web", "").await;
    assert_eq!(code, 429, "{blocked}");
    assert!(pod_exists(&s, "pdb-ns", "web").await, "blocked Pod remains");
}

/// # Panics
/// Panics when controller status does not allow eviction with 200.
#[tokio::test]
async fn disruption_controller_status_allows_eviction_with_200() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("pdb-ns").await;
    create_pdb(&s, pdb("guard", matching_pdb_spec())).await;
    pdb_eviction_pod(&s, "web", json!({"app": "web"})).await;
    set_pdb_pod_status(&s, "web", "Running", Some("True")).await;
    pdb_eviction_pod(&s, "second", json!({"app": "web"})).await;
    set_pdb_pod_status(&s, "second", "Running", Some("True")).await;
    run_disruption_once(&s).await;
    let pdb = get_pdb(&s, "guard").await;
    assert_eq!(pdb.pointer("/status/expectedPods"), Some(&json!(2)));
    assert_eq!(pdb.pointer("/status/currentHealthy"), Some(&json!(2)));
    assert_eq!(pdb.pointer("/status/disruptionsAllowed"), Some(&json!(1)));
    assert_eq!(
        pdb.pointer("/status/conditions/0/status"),
        Some(&json!("True"))
    );
    assert_eq!(
        pdb.pointer("/status/conditions/0/reason"),
        Some(&json!("SufficientPods"))
    );
    let (code, allowed) = evict_pdb_pod(&s, "web", "").await;
    assert_eq!(code, 200, "{allowed}");
    assert_eviction_success(&allowed, 200, "controller-allowed eviction");
    assert!(
        !pod_exists(&s, "pdb-ns", "web").await,
        "evicted Pod deleted"
    );
    assert!(
        pod_exists(&s, "pdb-ns", "second").await,
        "other Pod remains"
    );
    let pdb = get_pdb(&s, "guard").await;
    assert_eq!(pdb.pointer("/status/disruptionsAllowed"), Some(&json!(0)));
    assert!(pdb
        .pointer("/status/disruptedPods/web")
        .and_then(Value::as_str)
        .is_some());
}
