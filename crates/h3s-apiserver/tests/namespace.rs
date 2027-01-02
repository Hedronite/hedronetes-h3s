mod common;
use common::Server;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::time::Duration;

#[tokio::test]
async fn system_namespaces_cannot_be_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    for name in ["default", "kube-system", "kube-public", "kube-node-lease"] {
        let (code, body) = s
            .json(
                s.admin(),
                "DELETE",
                &format!("/api/v1/namespaces/{name}"),
                json!({}),
            )
            .await;
        assert_eq!(code, 403, "{name}: {body}");
    }
}

#[tokio::test]
async fn namespace_delete_marks_terminating_until_controller_collects() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-del").await;
    let (code, cm) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/team-del/configmaps",
            json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"keep"},"data":{"k":"v"}}),
        )
        .await;
    assert_eq!(code, 201, "{cm}");
    let (code, deleted) = s
        .json(
            s.admin(),
            "DELETE",
            "/api/v1/namespaces/team-del",
            json!({}),
        )
        .await;
    assert_eq!(code, 200, "{deleted}");
    assert_eq!(deleted["status"]["phase"], "Terminating");
    assert!(
        deleted["metadata"]["deletionTimestamp"]
            .as_str()
            .is_some_and(|t| !t.is_empty()),
        "{deleted}"
    );
    assert_eq!(deleted["metadata"]["finalizers"], json!(["kubernetes"]));
    let (code, still) = s
        .json(s.admin(), "GET", "/api/v1/namespaces/team-del", json!({}))
        .await;
    assert_eq!(code, 200, "{still}");
    let (code, cm) = s
        .json(
            s.admin(),
            "GET",
            "/api/v1/namespaces/team-del/configmaps/keep",
            json!({}),
        )
        .await;
    assert_eq!(code, 200, "{cm}");
}

#[tokio::test]
async fn namespace_controller_deletes_children_and_removes_namespace() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start_with_controllers(dir.path()).await;
    s.namespace("team-gc").await;
    let (code, cm) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/team-gc/configmaps",
            json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"gone"},"data":{"k":"v"}}),
        )
        .await;
    assert_eq!(code, 201, "{cm}");
    let (code, deleted) = s
        .json(s.admin(), "DELETE", "/api/v1/namespaces/team-gc", json!({}))
        .await;
    assert_eq!(code, 200, "{deleted}");
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let (code, _) = s
                .json(s.admin(), "GET", "/api/v1/namespaces/team-gc", json!({}))
                .await;
            if code == 404 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("namespace controller did not finish deletion");
    let (code, cm) = s
        .json(
            s.admin(),
            "GET",
            "/api/v1/namespaces/team-gc/configmaps/gone",
            json!({}),
        )
        .await;
    assert_eq!(code, 404, "{cm}");
}

#[tokio::test]
async fn discovery_advertises_namespace_short_name_ns() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let (code, discovery) = s.json(s.admin(), "GET", "/api/v1", json!({})).await;
    assert_eq!(code, 200, "{discovery}");
    let ns = discovery["resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["kind"] == "Namespace")
        .expect("Namespace in /api/v1");
    let short_names: Vec<_> = ns["shortNames"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(short_names.contains(&"ns"), "{ns}");
}

const TABLE_V1: &str = "application/json;as=Table;v=v1;g=meta.k8s.io";
const TABLE_KUBECTL: &str = "application/json;as=Table;v=v1;g=meta.k8s.io,application/json;as=Table;g=meta.k8s.io;v=v1beta1,application/json";
const TABLE_BETA: &str = "application/json;as=Table;g=meta.k8s.io;v=v1beta1";

/// Fetches a JSON body with explicit `Accept` header.
async fn get_with_accept(s: &Server, path: &str, accept: &str) -> (u16, Value) {
    let resp = s
        .raw(s.admin(), "GET", path, json!({}), &[("accept", accept)])
        .await;
    let status = resp.status().as_u16();
    let Ok(collected) = resp.into_body().collect().await else {
        return (status, Value::Null);
    };
    (
        status,
        serde_json::from_slice(&collected.to_bytes()).unwrap_or(Value::Null),
    )
}

fn expected_short_names() -> [(&'static str, &'static [&'static str]); 32] {
    [
        ("Namespace", &["ns"]),
        ("ConfigMap", &["cm"]),
        ("Pod", &["po"]),
        ("Node", &["no"]),
        ("Service", &["svc"]),
        ("Endpoints", &["ep"]),
        ("ServiceAccount", &["sa"]),
        ("Deployment", &["deploy"]),
        ("ReplicaSet", &["rs"]),
        ("DaemonSet", &["ds"]),
        ("StatefulSet", &["sts"]),
        ("Job", &[]),
        ("CronJob", &["cj"]),
        ("NetworkPolicy", &["netpol"]),
        ("PersistentVolume", &["pv"]),
        ("PersistentVolumeClaim", &["pvc"]),
        ("StorageClass", &["sc"]),
        ("Ingress", &["ing"]),
        ("Secret", &[]),
        ("EndpointSlice", &[]),
        ("Lease", &[]),
        ("Role", &[]),
        ("RoleBinding", &[]),
        ("ClusterRole", &[]),
        ("ClusterRoleBinding", &[]),
        ("RuntimeClass", &[]),
        ("Event", &["ev"]),
        ("IngressClass", &[]),
        ("PodTemplate", &[]),
        ("ServiceCIDR", &[]),
        ("IPAddress", &[]),
        ("PodDisruptionBudget", &["pdb"]),
    ]
}

fn collect_short_names(doc: &Value, found: &mut std::collections::BTreeMap<String, Vec<String>>) {
    let Some(entries) = doc.get("resources").and_then(Value::as_array) else {
        return;
    };
    for entry in entries {
        let name = entry.get("name").and_then(Value::as_str).unwrap_or("");
        if name.contains('/') {
            continue;
        }
        let kind = entry.get("kind").and_then(Value::as_str).unwrap_or("");
        let shorts: Vec<String> = entry
            .get("shortNames")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        found.insert(kind.to_owned(), shorts);
    }
}

/// # Panics
/// Panics when discovery shortNames differ from standard Kubernetes definitions.
#[tokio::test]
async fn discovery_advertises_standard_short_names_only_for_shipped_kinds() {
    let Ok(dir) = tempfile::tempdir() else { return };
    let s = Server::start(dir.path()).await;
    let mut found = std::collections::BTreeMap::new();
    for path in [
        "/api/v1",
        "/apis/apps/v1",
        "/apis/batch/v1",
        "/apis/discovery.k8s.io/v1",
        "/apis/coordination.k8s.io/v1",
        "/apis/rbac.authorization.k8s.io/v1",
        "/apis/storage.k8s.io/v1",
        "/apis/networking.k8s.io/v1",
        "/apis/node.k8s.io/v1",
        "/apis/policy/v1",
    ] {
        let (code, doc) = s.json(s.admin(), "GET", path, json!({})).await;
        assert_eq!(code, 200, "{path}: {doc}");
        collect_short_names(&doc, &mut found);
    }
    let expected = expected_short_names();
    assert_eq!(found.len(), expected.len(), "only shipped kinds advertised");
    for (kind, shorts) in expected {
        assert_eq!(
            found.get(kind),
            Some(&shorts.iter().map(|v| (*v).to_owned()).collect()),
            "kind={kind}"
        );
    }
}

fn restricted_sc() -> Value {
    json!({"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"runAsNonRoot":true,"runAsUser":65534,"seccompProfile":{"type":"RuntimeDefault"}})
}

fn workload_fixtures() -> Vec<(&'static str, Value)> {
    let sc = restricted_sc();
    let tpl = |lbl: &str| json!({"metadata":{"labels":{"app":lbl}},"spec":{"containers":[{"name":"app","image":"nginx:1","securityContext":sc}]}});
    let pod = json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod1"},"spec":{"containers":[{"name":"c","image":"busybox:1","securityContext":sc}]}});
    let dep = json!({"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"dep1"},"spec":{"replicas":2,"selector":{"matchLabels":{"app":"d"}},"template":tpl("d")}});
    let rs = json!({"apiVersion":"apps/v1","kind":"ReplicaSet","metadata":{"name":"rs1"},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"r"}},"template":tpl("r")}});
    vec![
        ("/api/v1/namespaces/default/pods", pod),
        ("/apis/apps/v1/namespaces/default/deployments", dep),
        ("/apis/apps/v1/namespaces/default/replicasets", rs),
    ]
}

fn other_table_fixtures() -> Vec<(&'static str, Value)> {
    let node = json!({"apiVersion":"v1","kind":"Node","metadata":{"name":"n1","labels":{"node-role.kubernetes.io/control-plane":""}}});
    let cm = json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm1"},"data":{"a":"1","b":"2"}});
    let sec = json!({"apiVersion":"v1","kind":"Secret","metadata":{"name":"sec1"},"type":"Opaque","data":{"k":"dg=="}});
    let svc = json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"svc1"},"spec":{"ports":[{"port":80,"protocol":"TCP"}],"selector":{"app":"web"}}});
    let rc = json!({"apiVersion":"node.k8s.io/v1","kind":"RuntimeClass","metadata":{"name":"rc1"},"handler":"runc"});
    let lease = json!({"apiVersion":"coordination.k8s.io/v1","kind":"Lease","metadata":{"name":"n1"},"spec":{"holderIdentity":"n1"}});
    let role = json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"r1"},"rules":[{"verbs":["get"],"apiGroups":[""],"resources":["pods"]}]});
    let event = json!({"apiVersion":"v1","kind":"Event","metadata":{"name":"ev1"},"involvedObject":{"kind":"Pod","name":"pod1","uid":"u1"},"reason":"Scheduled","type":"Normal","message":"assigned to n1"});
    let ic = json!({"apiVersion":"networking.k8s.io/v1","kind":"IngressClass","metadata":{"name":"ic1"},"spec":{"controller":"k8s.io/ingress-nginx","parameters":{"apiGroup":"k8s.example.com","kind":"IngressParameters","name":"external-lb"}}});
    let pt = json!({"apiVersion":"v1","kind":"PodTemplate","metadata":{"name":"pt1"},"template":{"metadata":{"labels":{"app":"web"}},"spec":{"containers":[{"name":"c","image":"example.invalid/c:v1"}]}}});
    vec![
        ("/api/v1/nodes", node),
        ("/api/v1/namespaces/default/configmaps", cm),
        ("/api/v1/namespaces/default/secrets", sec),
        ("/api/v1/namespaces/default/services", svc),
        ("/apis/node.k8s.io/v1/runtimeclasses", rc),
        (
            "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases",
            lease,
        ),
        (
            "/apis/rbac.authorization.k8s.io/v1/namespaces/default/roles",
            role,
        ),
        ("/api/v1/namespaces/default/events", event),
        ("/apis/networking.k8s.io/v1/ingressclasses", ic),
        ("/api/v1/namespaces/default/podtemplates", pt),
    ]
}

const TABLE_CASES: &[(&str, &str, &[&str])] = &[
    (
        "/api/v1/namespaces/default/pods",
        "/api/v1/namespaces/default/pods/pod1",
        &["NAME", "READY", "STATUS", "RESTARTS", "AGE", "IP", "NODE"],
    ),
    (
        "/api/v1/nodes",
        "/api/v1/nodes/n1",
        &[
            "NAME",
            "STATUS",
            "ROLES",
            "AGE",
            "VERSION",
            "INTERNAL-IP",
            "OS-IMAGE",
            "CONTAINER-RUNTIME",
        ],
    ),
    (
        "/api/v1/namespaces/default/services",
        "/api/v1/namespaces/default/services/svc1",
        &[
            "NAME",
            "TYPE",
            "CLUSTER-IP",
            "EXTERNAL-IP",
            "PORT(S)",
            "AGE",
            "SELECTOR",
        ],
    ),
    (
        "/apis/apps/v1/namespaces/default/deployments",
        "/apis/apps/v1/namespaces/default/deployments/dep1",
        &[
            "NAME",
            "READY",
            "UP-TO-DATE",
            "AVAILABLE",
            "AGE",
            "CONTAINERS",
            "IMAGES",
        ],
    ),
    (
        "/apis/apps/v1/namespaces/default/replicasets",
        "/apis/apps/v1/namespaces/default/replicasets/rs1",
        &[
            "NAME",
            "DESIRED",
            "CURRENT",
            "READY",
            "AGE",
            "CONTAINERS",
            "IMAGES",
        ],
    ),
    (
        "/api/v1/namespaces/default/configmaps",
        "/api/v1/namespaces/default/configmaps/cm1",
        &["NAME", "DATA", "AGE"],
    ),
    (
        "/api/v1/namespaces/default/secrets",
        "/api/v1/namespaces/default/secrets/sec1",
        &["NAME", "TYPE", "DATA", "AGE"],
    ),
    (
        "/api/v1/namespaces",
        "/api/v1/namespaces/default",
        &["NAME", "STATUS", "AGE"],
    ),
    (
        "/apis/node.k8s.io/v1/runtimeclasses",
        "/apis/node.k8s.io/v1/runtimeclasses/rc1",
        &["NAME", "HANDLER", "AGE"],
    ),
    (
        "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases",
        "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/n1",
        &["NAME", "HOLDER", "AGE"],
    ),
    (
        "/apis/rbac.authorization.k8s.io/v1/namespaces/default/roles",
        "/apis/rbac.authorization.k8s.io/v1/namespaces/default/roles/r1",
        &["NAME", "AGE"],
    ),
    (
        "/api/v1/namespaces/default/events",
        "/api/v1/namespaces/default/events/ev1",
        &["LAST SEEN", "TYPE", "REASON", "OBJECT", "MESSAGE"],
    ),
    (
        "/apis/networking.k8s.io/v1/ingressclasses",
        "/apis/networking.k8s.io/v1/ingressclasses/ic1",
        &["NAME", "CONTROLLER", "PARAMETERS", "AGE"],
    ),
    (
        "/api/v1/namespaces/default/podtemplates",
        "/api/v1/namespaces/default/podtemplates/pt1",
        &["NAME", "CONTAINERS", "IMAGES", "POD LABELS"],
    ),
];

/// # Panics
/// Panics if the Table envelope or columns do not match expectations.
fn assert_table_shape(tbl: &Value, expected_api: &str, expected_cols: &[&str]) {
    assert_eq!(
        tbl.get("kind").and_then(Value::as_str),
        Some("Table"),
        "{tbl}"
    );
    assert_eq!(
        tbl.get("apiVersion").and_then(Value::as_str),
        Some(expected_api),
        "{tbl}"
    );
    let rv = tbl
        .get("metadata")
        .and_then(|m| m.get("resourceVersion"))
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(!rv.is_empty(), "resourceVersion populated: {tbl}");
    let cols: Vec<&str> = tbl
        .get("columnDefinitions")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .filter_map(|c| c.get("name").and_then(Value::as_str))
        .collect();
    assert_eq!(cols, expected_cols, "column names");
    let rows = tbl
        .get("rows")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    assert!(!rows.is_empty(), "rows nonempty: {tbl}");
    for row in rows {
        assert_eq!(
            row.get("cells").and_then(Value::as_array).map(Vec::len),
            Some(expected_cols.len()),
            "arity: {row}"
        );
    }
}

/// # Panics
/// Panics when GET or LIST Table rendering breaks for any representative resource kind.
#[tokio::test]
async fn table_get_and_list_render_across_shipped_kinds() {
    let Ok(dir) = tempfile::tempdir() else { return };
    let s = Server::start(dir.path()).await;
    for (path, body) in other_table_fixtures()
        .into_iter()
        .chain(workload_fixtures())
    {
        let (code, resp) = s.json(s.admin(), "POST", path, body).await;
        assert_eq!(code, 201, "{path}: {resp}");
    }
    for (list_path, get_path, cols) in TABLE_CASES {
        let (lc, ltbl) = get_with_accept(&s, list_path, TABLE_KUBECTL).await;
        assert_eq!(lc, 200, "LIST {list_path}: {ltbl}");
        assert_table_shape(&ltbl, "meta.k8s.io/v1", cols);
        let list_name = ltbl
            .get("rows")
            .and_then(Value::as_array)
            .and_then(|rows| rows.first())
            .and_then(|row| row.get("cells"))
            .and_then(Value::as_array)
            .and_then(|cells| cells.first())
            .and_then(Value::as_str);
        assert!(
            list_name.is_some_and(|name| !name.is_empty()),
            "LIST {list_path}: {ltbl}"
        );
        let (gc, gtbl) = get_with_accept(&s, get_path, TABLE_V1).await;
        assert_eq!(gc, 200, "GET {get_path}: {gtbl}");
        assert_table_shape(&gtbl, "meta.k8s.io/v1", cols);
    }
}

fn first_row_object(v: &Value) -> Option<Value> {
    v.get("rows")?.as_array()?.first()?.get("object").cloned()
}

/// # Panics
/// Panics if fixture creation fails.
async fn seed_cm(s: &Server) {
    let cm =
        json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm1"},"data":{"k":"v"}});
    let (code, _) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/default/configmaps",
            cm,
        )
        .await;
    assert_eq!(code, 201, "create cm");
}

/// # Panics
/// Panics when includeObject modes or v1beta1 fallback misbehave.
#[tokio::test]
async fn table_include_object_modes_and_v1beta1_fallback() {
    let Ok(dir) = tempfile::tempdir() else { return };
    let s = Server::start(dir.path()).await;
    seed_cm(&s).await;
    let base = "/api/v1/namespaces/default/configmaps/cm1?includeObject=";
    let (_, full) = get_with_accept(&s, &format!("{base}Object"), TABLE_V1).await;
    assert!(
        first_row_object(&full)
            .and_then(|o| o.get("data").cloned())
            .is_some(),
        "full"
    );
    let (_, meta) = get_with_accept(&s, &format!("{base}Metadata"), TABLE_V1).await;
    let mo = first_row_object(&meta);
    assert!(
        mo.as_ref().and_then(|o| o.get("metadata")).is_some(),
        "meta"
    );
    assert!(mo.as_ref().and_then(|o| o.get("data")).is_none(), "no data");
    let (_, none) = get_with_accept(&s, &format!("{base}None"), TABLE_V1).await;
    assert!(first_row_object(&none).is_none(), "none");
    let (bc, beta) = get_with_accept(&s, "/api/v1/namespaces/default/configmaps", TABLE_BETA).await;
    assert_eq!(bc, 200, "v1beta1");
    assert_table_shape(&beta, "meta.k8s.io/v1beta1", &["NAME", "DATA", "AGE"]);
}

/// # Panics
/// Panics when plain JSON reads or watch streams are altered by Table support.
#[tokio::test]
async fn plain_json_and_watch_bypass_table_rendering() {
    let Ok(dir) = tempfile::tempdir() else { return };
    let s = Server::start(dir.path()).await;
    seed_cm(&s).await;
    let (pc, plain) = get_with_accept(
        &s,
        "/api/v1/namespaces/default/configmaps",
        "application/json",
    )
    .await;
    assert_eq!(pc, 200, "plain");
    assert_eq!(
        plain.get("kind").and_then(Value::as_str),
        Some("ConfigMapList"),
        "unchanged"
    );
    let path = "/api/v1/namespaces/default/configmaps?watch=true&timeoutSeconds=1";
    let resp = s
        .raw(s.admin(), "GET", path, json!({}), &[("accept", TABLE_V1)])
        .await;
    assert_eq!(resp.status().as_u16(), 200, "watch 200");
    let Ok(collected) = resp.into_body().collect().await else {
        return;
    };
    let bytes = collected.to_bytes();
    let line = std::str::from_utf8(&bytes)
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("");
    let ev: Value = serde_json::from_str(line).unwrap_or(Value::Null);
    assert_eq!(
        ev.get("type").and_then(Value::as_str),
        Some("ADDED"),
        "watch"
    );
}

/// # Panics
/// Panics when `watch=false` or `watch=0` enters the watch stream path.
#[tokio::test]
async fn watch_false_and_zero_return_normal_list_response() {
    let Ok(dir) = tempfile::tempdir() else { return };
    let s = Server::start(dir.path()).await;
    seed_cm(&s).await;
    for q in ["watch=false", "watch=0"] {
        let path = format!("/api/v1/namespaces/default/configmaps?{q}&timeoutSeconds=1");
        let (code, body) = get_with_accept(&s, &path, "application/json").await;
        assert_eq!(code, 200, "{q}: {body}");
        assert_eq!(
            body.get("kind").and_then(Value::as_str),
            Some("ConfigMapList"),
            "{q}: {body}"
        );
    }
}

fn new_workload_and_netpol_fixtures() -> Vec<(&'static str, &'static str, Value, Option<Value>)> {
    vec![
        (
            "/apis/apps/v1/namespaces/wn-ns/daemonsets",
            "agent",
            json!({"apiVersion":"apps/v1","kind":"DaemonSet","metadata":{"name":"agent"},"spec":{"selector":{"matchLabels":{"app":"agent"}},"template":{"metadata":{"labels":{"app":"agent"}},"spec":{"containers":[{"name":"a","image":"a:1"}]}}}}),
            Some(json!({"desiredNumberScheduled": 2, "numberReady": 1})),
        ),
        (
            "/apis/apps/v1/namespaces/wn-ns/statefulsets",
            "db",
            json!({"apiVersion":"apps/v1","kind":"StatefulSet","metadata":{"name":"db"},"spec":{"serviceName":"db","replicas":3,"selector":{"matchLabels":{"app":"db"}},"template":{"metadata":{"labels":{"app":"db"}},"spec":{"containers":[{"name":"p","image":"pg:18"}]}}}}),
            Some(json!({"readyReplicas": 2})),
        ),
        (
            "/apis/batch/v1/namespaces/wn-ns/jobs",
            "once",
            json!({"apiVersion":"batch/v1","kind":"Job","metadata":{"name":"once"},"spec":{"completions":1,"template":{"spec":{"restartPolicy":"Never","containers":[{"name":"j","image":"j:1"}]}}}}),
            Some(json!({"succeeded": 1, "conditions": [{"type": "Complete", "status": "True"}]})),
        ),
        (
            "/apis/batch/v1/namespaces/wn-ns/cronjobs",
            "nightly",
            json!({"apiVersion":"batch/v1","kind":"CronJob","metadata":{"name":"nightly"},"spec":{"schedule":"0 * * * *","jobTemplate":{"spec":{"template":{"spec":{"restartPolicy":"Never","containers":[{"name":"c","image":"c:1"}]}}}}}}),
            Some(json!({"active": []})),
        ),
        (
            "/apis/networking.k8s.io/v1/namespaces/wn-ns/networkpolicies",
            "deny-all",
            json!({"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"deny-all"},"spec":{"podSelector":{"matchLabels":{"app":"api"}},"policyTypes":["Ingress"]}}),
            None,
        ),
    ]
}

/// Verifies `/apis` and `/apis/batch/v1` discovery expose new resources and status subresources.
///
/// # Panics
/// Panics if discovery omits `batch`, `jobs`, `cronjobs`, or their `/status` entries.
#[tokio::test]
async fn discovery_exposes_batch_v1_group_and_status_subresources() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let (_, apis) = s.json(s.admin(), "GET", "/apis", json!({})).await;
    let has_batch = apis
        .get("groups")
        .and_then(Value::as_array)
        .is_some_and(|groups| {
            groups
                .iter()
                .any(|g| g.get("name").and_then(Value::as_str) == Some("batch"))
        });
    assert!(has_batch, "missing batch group in {apis}");
    let (code, batch) = s.json(s.admin(), "GET", "/apis/batch/v1", json!({})).await;
    assert_eq!(code, 200, "{batch}");
    let names: Vec<&str> = batch
        .get("resources")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .filter_map(|r| r.get("name").and_then(Value::as_str))
        .collect();
    for expected in ["jobs", "jobs/status", "cronjobs", "cronjobs/status"] {
        assert!(names.contains(&expected), "missing {expected} in {names:?}");
    }
}

/// Verifies CRUD, `/status` routing, and server-side Table rendering for all five kinds.
///
/// # Panics
/// Panics if create, status update/rejection, or Table response differs from expectation.
#[tokio::test]
async fn new_workload_and_netpol_kinds_support_crud_status_and_table() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("wn-ns").await;
    for (collection, name, manifest, status_patch) in new_workload_and_netpol_fixtures() {
        let (code, created) = s.json(s.admin(), "POST", collection, manifest).await;
        assert_eq!(code, 201, "{collection}: {created}");
        if let Some(status) = status_patch {
            let status_path = format!("{collection}/{name}/status");
            let rv = created
                .pointer("/metadata/resourceVersion")
                .cloned()
                .unwrap_or(Value::Null);
            let body = json!({"apiVersion":created.get("apiVersion"),"kind":created.get("kind"),"metadata":{"name":name,"namespace":"wn-ns","resourceVersion":rv},"status":status});
            let (code, updated) = s.json(s.admin(), "PUT", &status_path, body).await;
            assert_eq!(code, 200, "{status_path}: {updated}");
        } else {
            let (code, _) = s
                .json(
                    s.admin(),
                    "GET",
                    &format!("{collection}/{name}/status"),
                    json!({}),
                )
                .await;
            assert_eq!(code, 404, "{collection} must not expose /status");
        }
        let (code, table) = get_with_accept(&s, collection, TABLE_V1).await;
        assert_eq!(code, 200, "table {collection}: {table}");
        assert_eq!(table.get("kind").and_then(Value::as_str), Some("Table"));
        assert_eq!(
            table.pointer("/rows/0/cells/0").and_then(Value::as_str),
            Some(name)
        );
    }
}

/// Verifies seeded ClusterRoles and ClusterRoleBindings exist for all new controllers.
///
/// # Panics
/// Panics if any expected controller ClusterRole or ClusterRoleBinding is missing.
#[tokio::test]
async fn seeded_controller_clusterroles_cover_new_workloads_and_netpol() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    for role in [
        "h3s-daemonset-controller",
        "h3s-statefulset-controller",
        "h3s-job-controller",
        "h3s-cronjob-controller",
        "h3s-coredns-controller",
        "h3s-namespace-controller",
        "h3s-workload-gc",
    ] {
        let (code, body) = s
            .json(
                s.admin(),
                "GET",
                &format!("/apis/rbac.authorization.k8s.io/v1/clusterroles/{role}"),
                json!({}),
            )
            .await;
        assert_eq!(code, 200, "{role}: {body}");
        let (code, binding) = s
            .json(
                s.admin(),
                "GET",
                &format!("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/{role}"),
                json!({}),
            )
            .await;
        assert_eq!(code, 200, "binding {role}: {binding}");
    }
}

/// # Panics
/// Panics when the seeded scheduler role lacks or widens Event write verbs.
#[tokio::test]
async fn seeded_scheduler_role_grants_event_writes_only() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let (code, role) = s
        .json(
            s.admin(),
            "GET",
            "/apis/rbac.authorization.k8s.io/v1/clusterroles/h3s-scheduler",
            json!({}),
        )
        .await;
    assert_eq!(code, 200, "{role}");
    let rule = role
        .get("rules")
        .and_then(Value::as_array)
        .and_then(|rules| {
            rules
                .iter()
                .find(|rule| rule.pointer("/resources") == Some(&json!(["events"])))
        });
    assert_eq!(
        rule.and_then(|value| value.pointer("/apiGroups")),
        Some(&json!([""])),
        "core events group"
    );
    assert_eq!(
        rule.and_then(|value| value.pointer("/verbs")),
        Some(&json!(["create", "patch", "update"])),
        "event write verbs only"
    );
}

/// Verifies auto-allocated ClusterIPs skip `10.43.0.10` while explicit reservation succeeds.
///
/// # Panics
/// Panics if auto-allocation assigns `10.43.0.10` or explicit reservation fails.
#[tokio::test]
async fn cluster_ip_allocator_skips_dns_ip_and_allows_explicit_kube_dns() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("dns-ns").await;
    for i in 0..11 {
        let manifest = json!({"apiVersion":"v1","kind":"Service","metadata":{"name":format!("svc-{i}")},"spec":{"ports":[{"port":80}]}});
        let (code, body) = s
            .json(
                s.admin(),
                "POST",
                "/api/v1/namespaces/dns-ns/services",
                manifest,
            )
            .await;
        assert_eq!(code, 201, "svc-{i}: {body}");
        assert_ne!(
            body.pointer("/spec/clusterIP").and_then(Value::as_str),
            Some("10.43.0.10"),
            "svc-{i} stole reserved DNS IP"
        );
    }
    let dns = json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"kube-dns"},"spec":{"clusterIP":"10.43.0.10","ports":[{"port":53,"protocol":"UDP"}]}});
    let (code, body) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/kube-system/services",
            dns.clone(),
        )
        .await;
    assert_eq!(code, 201, "kube-dns: {body}");
    assert_eq!(
        body.pointer("/spec/clusterIP").and_then(Value::as_str),
        Some("10.43.0.10")
    );
    let (code, dup) = s
        .json(s.admin(), "POST", "/api/v1/namespaces/dns-ns/services", dns)
        .await;
    assert_eq!(code, 422, "duplicate 10.43.0.10 must fail: {dup}");
}

const KUBE_SVC: &str = "/api/v1/namespaces/default/services/kubernetes";
const KUBE_EP: &str = "/api/v1/namespaces/default/endpoints/kubernetes";
const KUBE_SLICE: &str = "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes";

fn at<'a>(value: &'a Value, path: &str) -> &'a Value {
    value.pointer(path).unwrap_or(&Value::Null)
}
/// # Panics
/// Panics when GET does not return 200.
async fn get_ok(s: &Server, path: &str) -> Value {
    let (code, body) = s.json(s.admin(), "GET", path, json!({})).await;
    assert_eq!(code, 200, "{path}: {body}");
    body
}
/// # Panics
/// Panics when the seeded Service fields differ from the API contract.
#[tokio::test]
async fn default_kubernetes_service_is_seeded() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let port: u64 = s
        .endpoint()
        .rsplit(':')
        .next()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let svc = get_ok(&s, KUBE_SVC).await;
    assert_eq!(at(&svc, "/spec/clusterIP"), &json!("10.43.0.1"));
    assert_eq!(at(&svc, "/spec/clusterIPs"), &json!(["10.43.0.1"]));
    assert_eq!(at(&svc, "/spec/type"), &json!("ClusterIP"));
    assert_eq!(at(&svc, "/spec/sessionAffinity"), &json!("None"));
    assert_eq!(at(&svc, "/spec/ports/0/name"), &json!("https"));
    assert_eq!(at(&svc, "/spec/ports/0/port"), &json!(443));
    assert_eq!(at(&svc, "/spec/ports/0/targetPort"), &json!(port));
    assert_eq!(at(&svc, "/metadata/labels/component"), &json!("apiserver"));
    assert_eq!(at(&svc, "/metadata/labels/provider"), &json!("kubernetes"));
}
/// # Panics
/// Panics when seeded Endpoints or EndpointSlice fields differ.
#[tokio::test]
async fn default_kubernetes_endpoints_and_slice_are_seeded() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let port: u64 = s
        .endpoint()
        .rsplit(':')
        .next()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let endpoints = get_ok(&s, KUBE_EP).await;
    assert_eq!(
        at(&endpoints, "/subsets/0/addresses/0/ip"),
        &json!("127.0.0.1")
    );
    assert_eq!(at(&endpoints, "/subsets/0/ports/0/port"), &json!(port));
    let slice = get_ok(&s, KUBE_SLICE).await;
    assert_eq!(at(&slice, "/addressType"), &json!("IPv4"));
    assert_eq!(
        at(&slice, "/metadata/labels/kubernetes.io~1service-name"),
        &json!("kubernetes")
    );
    assert_eq!(at(&slice, "/ports/0/port"), &json!(port));
    assert_eq!(at(&slice, "/endpoints/0/addresses/0"), &json!("127.0.0.1"));
}
/// # Panics
/// Panics when the reserved address is assignable to another Service.
#[tokio::test]
async fn default_kubernetes_ip_is_restricted_to_that_service() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let other = json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"other"},"spec":{"clusterIP":"10.43.0.1","ports":[{"port":80}]}});
    let (code, _) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/default/services",
            other,
        )
        .await;
    assert_eq!(code, 422, "default/other must not take 10.43.0.1");
    let kube_system = json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"kubernetes"},"spec":{"clusterIP":"10.43.0.1","ports":[{"port":80}]}});
    let (code, _) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/kube-system/services",
            kube_system,
        )
        .await;
    assert_eq!(code, 422, "kube-system/kubernetes must not take 10.43.0.1");
    let plain = json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"plain"},"spec":{"ports":[{"port":80}]}});
    let (code, allocated) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/default/services",
            plain,
        )
        .await;
    assert_eq!(code, 201, "{allocated}");
    assert_eq!(at(&allocated, "/spec/clusterIP"), &json!("10.43.0.2"));
}
/// # Panics
/// Panics when restarting replaces the seeded Service or duplicates slices.
#[tokio::test]
async fn default_kubernetes_seed_survives_restart_without_duplicates() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let svc = get_ok(&s, KUBE_SVC).await;
    let uid = at(&svc, "/metadata/uid").clone();
    let s = s.restart(dir.path()).await;
    let again = get_ok(&s, KUBE_SVC).await;
    assert_eq!(
        at(&again, "/metadata/uid"),
        &uid,
        "restart keeps Service uid"
    );
    let (code, list) = s
        .json(
            s.admin(),
            "GET",
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices",
            json!({}),
        )
        .await;
    assert_eq!(code, 200, "{list}");
    let seeded = list
        .pointer("/items")
        .and_then(Value::as_array)
        .map_or(0, |items| {
            items
                .iter()
                .filter(|item| {
                    item.pointer("/metadata/name").and_then(Value::as_str) == Some("kubernetes")
                })
                .count()
        });
    assert_eq!(seeded, 1, "no duplicate EndpointSlice: {list}");
}

/// Checks that apps/v1 discovery advertises `/scale` and seeds a StatefulSet.
///
/// # Panics
/// Panics if discovery omits scale entries or StatefulSet creation fails.
async fn assert_scale_discovery_and_seed_sts(s: &Server) {
    let (_, apps) = s.json(s.admin(), "GET", "/apis/apps/v1", json!({})).await;
    let names: Vec<&str> = apps
        .get("resources")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .filter_map(|r| r.get("name").and_then(Value::as_str))
        .collect();
    for expected in [
        "deployments/scale",
        "replicasets/scale",
        "statefulsets/scale",
    ] {
        assert!(names.contains(&expected), "missing {expected} in {names:?}");
    }
    let sts = json!({"apiVersion":"apps/v1","kind":"StatefulSet","metadata":{"name":"db"},"spec":{"serviceName":"db","replicas":1,"selector":{"matchLabels":{"app":"db"}},"template":{"metadata":{"labels":{"app":"db"}},"spec":{"containers":[{"name":"p","image":"pg:18"}]}}}});
    let (code, _) = s
        .json(
            s.admin(),
            "POST",
            "/apis/apps/v1/namespaces/sc-ns/statefulsets",
            sts,
        )
        .await;
    assert_eq!(code, 201, "create sts");
}

/// Checks negative/missing/unsupported `/scale` rejections.
///
/// # Panics
/// Panics if any rejection status differs from expectation.
async fn assert_scale_rejections(s: &Server, scale_path: &str) {
    let neg = json!({"spec":{"replicas":-1}});
    let (code, body) = s.json(s.admin(), "PUT", scale_path, neg).await;
    assert_eq!(code, 422, "negative replicas: {body}");
    let miss_path = "/apis/apps/v1/namespaces/sc-ns/statefulsets/nope/scale";
    let (code, miss) = s.json(s.admin(), "GET", miss_path, json!({})).await;
    assert_eq!(code, 404, "missing scale: {miss}");
    let ds_path = "/apis/apps/v1/namespaces/sc-ns/daemonsets/ds/scale";
    let (code, bad_kind) = s.json(s.admin(), "GET", ds_path, json!({})).await;
    assert_eq!(code, 404, "daemonset scale: {bad_kind}");
}

/// Verifies `GET`/`PUT`/`PATCH` on `/scale` for Deployment, ReplicaSet, and StatefulSet.
///
/// # Panics
/// Panics if `/scale` discovery, roundtrip, validation, or unsupported-kind rejection drifts.
#[tokio::test]
async fn scale_subresource_supports_get_put_patch_and_rejects_invalid_requests() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("sc-ns").await;
    assert_scale_discovery_and_seed_sts(&s).await;
    let scale_path = "/apis/apps/v1/namespaces/sc-ns/statefulsets/db/scale";
    let (code, sc) = s.json(s.admin(), "GET", scale_path, json!({})).await;
    assert_eq!(code, 200, "get scale: {sc}");
    assert_eq!(
        sc.pointer("/spec/replicas").and_then(Value::as_i64),
        Some(1)
    );
    let put_body = json!({"apiVersion":"autoscaling/v1","kind":"Scale","spec":{"replicas":3}});
    let (code, put) = s.json(s.admin(), "PUT", scale_path, put_body).await;
    assert_eq!(code, 200, "put scale: {put}");
    assert_eq!(
        put.pointer("/spec/replicas").and_then(Value::as_i64),
        Some(3)
    );
    let patch_ct = [("content-type", "application/merge-patch+json")];
    let resp = s
        .raw(
            s.admin(),
            "PATCH",
            scale_path,
            json!({"spec":{"replicas":2}}),
            &patch_ct,
        )
        .await;
    assert_eq!(resp.status().as_u16(), 200, "patch scale");
    assert_scale_rejections(&s, scale_path).await;
}

/// Builds a node mTLS config for `/v1-h3s/netpol` integration tests.
fn netpol_node_tls(s: &Server, name: &str) -> Option<rustls::ClientConfig> {
    let id = s
        .pki
        .issue_client(&format!("system:node:{name}"), Some("system:nodes"))
        .ok()?;
    s.pki.client_config(Some(&id)).ok()
}

fn netpol_fixture_pod(name: &str, node: &str) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": name,
            "namespace": "default",
            "labels": {"app": name},
            "annotations": {"secret.example/note": "DO_NOT_LEAK"}
        },
        "spec": {
            "nodeName": node,
            "containers": [{
                "name": "c",
                "image": "img:v1",
                "env": [{"name": "API_TOKEN", "value": "SUPER_SECRET_VALUE"}],
                "ports": [{"name": "http", "containerPort": 8080, "protocol": "TCP"}],
                "securityContext": {
                    "runAsNonRoot": true,
                    "runAsUser": 1000,
                    "allowPrivilegeEscalation": false,
                    "readOnlyRootFilesystem": true,
                    "seccompProfile": {"type": "RuntimeDefault"},
                    "capabilities": {"drop": ["ALL"]}
                }
            }]
        }
    })
}

/// Seeds worker pods (local and peer) for `/v1-h3s/netpol` tests.
///
/// # Panics
/// Panics if seeding Pods or setting their status fails.
async fn seed_netpol_fixtures(s: &Server) {
    for (name, node, ip) in [
        ("local-a", "worker-1", "10.42.0.5"),
        ("peer-b", "worker-2", "10.42.1.9"),
    ] {
        let pod = netpol_fixture_pod(name, node);
        let r1 = s
            .json(s.admin(), "POST", "/api/v1/namespaces/default/pods", pod)
            .await;
        assert_eq!(r1.0, 201, "create {name}");
        let mut upd = s
            .json(
                s.admin(),
                "GET",
                &format!("/api/v1/namespaces/default/pods/{name}"),
                json!({}),
            )
            .await
            .1;
        if let Some(m) = upd.as_object_mut() {
            m.insert(
                "status".into(),
                json!({"phase": "Running", "podIP": ip, "podIPs": [{"ip": ip}]}),
            );
        }
        let r2 = s
            .json(
                s.admin(),
                "PUT",
                &format!("/api/v1/namespaces/default/pods/{name}/status"),
                upd,
            )
            .await;
        assert_eq!(r2.0, 200, "status {name}");
    }
}

/// Checks auth, method, query guards and intact `NodeRestriction`.
///
/// # Panics
/// Panics if any access-control or query-validation status differs from expected.
async fn assert_netpol_guards(s: &Server, w1: &rustls::ClientConfig) {
    assert_eq!(
        s.json(s.admin(), "GET", "/v1-h3s/netpol", json!({}))
            .await
            .0,
        403,
        "admin denied"
    );
    assert_eq!(
        s.json(w1.clone(), "POST", "/v1-h3s/netpol", json!({}))
            .await
            .0,
        405,
        "POST denied"
    );
    assert_eq!(
        s.json(w1.clone(), "GET", "/v1-h3s/netpol?bogus=1", json!({}))
            .await
            .0,
        400,
        "bad query"
    );
    assert_eq!(
        s.json(w1.clone(), "GET", "/api/v1/pods", json!({})).await.0,
        403,
        "NodeRestriction intact"
    );
}

/// Verifies auth, method, query guards, sanitized projection, and intact `NodeRestriction`.
///
/// # Panics
/// Panics if `/v1-h3s/netpol` leaks sensitive fields or weakens `NodeRestriction`.
#[tokio::test]
async fn netpol_projection_auth_guards_and_sanitization() {
    let Ok(dir) = tempfile::tempdir() else { return };
    let s = Server::start(dir.path()).await;
    seed_netpol_fixtures(&s).await;
    let w1_opt = netpol_node_tls(&s, "worker-1");
    assert!(w1_opt.is_some(), "issue worker-1 cert");
    let Some(w1) = w1_opt else { return };
    assert_netpol_guards(&s, &w1).await;
    let (code, body) = s.json(w1, "GET", "/v1-h3s/netpol", json!({})).await;
    assert_eq!(code, 200, "node projection 200");
    let raw = body.to_string();
    assert!(
        !raw.contains("SUPER_SECRET_VALUE")
            && !raw.contains("DO_NOT_LEAK")
            && !raw.contains("API_TOKEN"),
        "sanitized"
    );
    assert_eq!(
        body.get("localPods")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(1),
        "one local pod"
    );
    assert_eq!(
        body.pointer("/localPods/0/name"),
        Some(&json!("local-a")),
        "local pod name"
    );
    assert_eq!(
        body.get("peerPods").and_then(Value::as_array).map(Vec::len),
        Some(1),
        "one peer pod"
    );
    assert!(
        body.pointer("/peerPods/0/name").is_none(),
        "peer omits name"
    );
}

/// Verifies `GET /v1-h3s/netpol?watch=true` emits initial snapshot and live updates.
///
/// # Panics
/// Panics if the watch stream fails to emit the created `NetworkPolicy`.
#[tokio::test]
async fn netpol_watch_streams_initial_and_updated_snapshots() {
    let Ok(dir) = tempfile::tempdir() else { return };
    let s = Server::start(dir.path()).await;
    let w1_opt = netpol_node_tls(&s, "worker-1");
    assert!(w1_opt.is_some(), "issue worker-1 cert");
    let Some(w1) = w1_opt else { return };
    let resp = s
        .raw(
            w1,
            "GET",
            "/v1-h3s/netpol?watch=true&timeoutSeconds=2",
            json!({}),
            &[],
        )
        .await;
    assert_eq!(resp.status().as_u16(), 200, "watch 200");
    let np = json!({"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"deny-default","namespace":"default"},"spec":{"podSelector":{},"policyTypes":["Ingress"]}});
    let created = s
        .json(
            s.admin(),
            "POST",
            "/apis/networking.k8s.io/v1/namespaces/default/networkpolicies",
            np,
        )
        .await;
    assert_eq!(created.0, 201, "create netpol");
    let collected = http_body_util::BodyExt::collect(resp.into_body()).await;
    assert!(collected.is_ok(), "collect watch body");
    let Ok(body) = collected else { return };
    let bytes = body.to_bytes();
    let text = String::from_utf8_lossy(&bytes);
    assert!(
        text.lines().count() >= 2,
        "expected initial + updated snapshots, got: {text}"
    );
    assert!(
        text.contains("deny-default"),
        "updated snapshot contains new policy: {text}"
    );
}

/// # Panics
/// Panics when Namespace finalize does not clear finalizers and finish deletion.
#[tokio::test]
async fn namespace_finalize_updates_finalizers_and_removes_namespace() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let create = json!({"apiVersion":"v1","kind":"Namespace","metadata":{"name":"team-fin"},"spec":{"finalizers":["example.com/hold"]}});
    let (code, created) = s
        .json(s.admin(), "POST", "/api/v1/namespaces", create)
        .await;
    assert_eq!(code, 201, "{created}");
    let (code, terminating) = s
        .json(
            s.admin(),
            "DELETE",
            "/api/v1/namespaces/team-fin",
            json!({}),
        )
        .await;
    assert_eq!(code, 200, "{terminating}");
    let rv = terminating
        .pointer("/metadata/resourceVersion")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(!rv.is_empty(), "terminating resourceVersion: {terminating}");
    let finalize = json!({"apiVersion":"v1","kind":"Namespace","metadata":{"name":"team-fin","resourceVersion":rv},"spec":{"finalizers":[]}});
    let (code, finalized) = s
        .json(
            s.admin(),
            "PUT",
            "/api/v1/namespaces/team-fin/finalize",
            finalize,
        )
        .await;
    assert_eq!(code, 200, "{finalized}");
    let (code, missing) = s
        .json(s.admin(), "GET", "/api/v1/namespaces/team-fin", json!({}))
        .await;
    assert_eq!(code, 404, "{missing}");
}

/// # Panics
/// Panics when discovery omits the Namespace finalize subresource.
#[tokio::test]
async fn discovery_advertises_namespace_finalize() {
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
        .find(|entry| entry.pointer("/name") == Some(&json!("namespaces/finalize")));
    assert_eq!(
        entry.and_then(|value| value.pointer("/verbs")),
        Some(&json!(["update"])),
        "finalize verbs: {doc}"
    );
    assert_eq!(
        entry.and_then(|value| value.pointer("/kind")),
        Some(&json!("Namespace")),
        "finalize kind"
    );
}

/// # Panics
/// Panics when Namespace status metadata merge drops labels or annotations.
#[tokio::test]
async fn namespace_status_patch_merges_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-status").await;
    let path = "/api/v1/namespaces/team-status/status";
    let patch = json!({"metadata":{"annotations":{"note":"merged"},"labels":{"team":"ops"}},"status":{"phase":"Active"}});
    let (code, patched) = s
        .patch(s.admin(), path, "application/merge-patch+json", patch)
        .await;
    assert_eq!(code, 200, "{patched}");
    assert_eq!(
        patched.pointer("/metadata/annotations/note"),
        Some(&json!("merged")),
        "status annotation"
    );
    assert_eq!(
        patched.pointer("/metadata/labels/team"),
        Some(&json!("ops")),
        "status label"
    );
    let (_, stored) = s
        .json(
            s.admin(),
            "GET",
            "/api/v1/namespaces/team-status",
            json!({}),
        )
        .await;
    assert_eq!(
        stored.pointer("/metadata/annotations/note"),
        Some(&json!("merged")),
        "stored annotation"
    );
}

/// # Panics
/// Panics when Namespace status bypasses PSA label validation.
#[tokio::test]
async fn namespace_status_patch_rejects_invalid_psa_label() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-status").await;
    let path = "/api/v1/namespaces/team-status/status";
    let good = json!({"metadata":{"labels":{"team":"ops"}}});
    let (code, patched) = s
        .patch(s.admin(), path, "application/merge-patch+json", good)
        .await;
    assert_eq!(code, 200, "{patched}");
    let bad = json!({"metadata":{"labels":{"pod-security.kubernetes.io/enforce":"bogus"}}});
    let (code, rejected) = s
        .patch(s.admin(), path, "application/merge-patch+json", bad)
        .await;
    assert_eq!(code, 422, "{rejected}");
    let (_, after) = s
        .json(
            s.admin(),
            "GET",
            "/api/v1/namespaces/team-status",
            json!({}),
        )
        .await;
    assert_eq!(
        after.pointer("/metadata/labels/team"),
        Some(&json!("ops")),
        "label preserved"
    );
    assert!(
        after
            .pointer("/metadata/labels/pod-security.kubernetes.io~1enforce")
            .is_none(),
        "bogus enforce label rejected: {after}"
    );
}
