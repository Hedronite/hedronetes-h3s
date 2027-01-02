mod common;
use common::Server;
use http_body_util::BodyExt;
use serde_json::{json, Value};

fn worker(s: &Server, name: &str) -> rustls::ClientConfig {
    let id = s
        .pki
        .issue_client(&format!("system:node:{name}"), Some("system:nodes"))
        .unwrap();
    s.pki.client_config(Some(&id)).unwrap()
}
fn node(name: &str) -> Value {
    json!({"apiVersion":"v1","kind":"Node","metadata":{"name":name,"labels":{"kubernetes.io/hostname":name,"kubernetes.io/os":"linux","kubernetes.io/arch":"arm64"}}})
}
fn pod(name: &str, node: &str) -> Value {
    json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":name},"spec":{"nodeName":node,"automountServiceAccountToken":false,"securityContext":{"runAsNonRoot":true,"runAsUser":65534,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"web","image":"example.invalid/web:v1","securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}})
}
async fn broad_node_role(s: &Server) {
    for (resource, value) in [
        (
            "clusterroles",
            json!({"kind":"ClusterRole","metadata":{"name":"test-overbroad-node"},"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]}),
        ),
        (
            "clusterrolebindings",
            json!({"kind":"ClusterRoleBinding","metadata":{"name":"test-overbroad-node"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"test-overbroad-node"},"subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"Group","name":"system:nodes"}]}),
        ),
    ] {
        let mut value = value;
        value["apiVersion"] = "rbac.authorization.k8s.io/v1".into();
        assert_eq!(
            s.json(
                s.admin(),
                "POST",
                &format!("/apis/rbac.authorization.k8s.io/v1/{resource}"),
                value
            )
            .await
            .0,
            201
        );
    }
}

#[tokio::test]
async fn node_registers_own_identity_status_and_lease_without_rbac_grants() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    assert_eq!(
        s.json(worker(&s, "a"), "GET", "/api/v1/nodes/a", json!({}))
            .await
            .0,
        404
    );
    let (code, created) = s
        .json(worker(&s, "a"), "POST", "/api/v1/nodes", node("a"))
        .await;
    assert_eq!(code, 201, "{created}");
    assert_eq!(created["status"], json!({}));
    assert_eq!(s.patch(worker(&s,"a"), "/api/v1/nodes/a", "application/merge-patch+json", json!({"spec":{"podCIDR":"","podCIDRs":[],"taints":[]},"metadata":{"finalizers":[],"ownerReferences":[]}})).await.0, 200);
    assert_eq!(
        s.json(worker(&s, "a"), "POST", "/api/v1/nodes", node("b"))
            .await
            .0,
        403
    );
    let (_, created) = s
        .json(worker(&s, "a"), "GET", "/api/v1/nodes/a", json!({}))
        .await;
    let (code, status) = s.patch(worker(&s,"a"), "/api/v1/nodes/a/status", "application/merge-patch+json", json!({"spec":{"podCIDR":"10.42.99.0/24"},"status":{"conditions":[{"type":"Ready","status":"False","reason":"RuntimeNotReady","message":"runtime not started"}]}})).await;
    assert_eq!(code, 200, "{status}");
    assert_eq!(status["spec"], created["spec"]);
    assert_eq!(status["metadata"]["labels"], created["metadata"]["labels"]);
    assert_eq!(status["status"]["conditions"][0]["status"], "False");
    for path in [
        "/api/v1/nodes",
        "/api/v1/nodes/b",
        "/api/v1/nodes?fieldSelector=metadata.name%3Db",
    ] {
        assert_eq!(
            s.json(worker(&s, "a"), "GET", path, json!({})).await.0,
            403,
            "{path}"
        );
    }
    let (code, list) = s
        .json(
            worker(&s, "a"),
            "GET",
            "/api/v1/nodes?fieldSelector=metadata.name%3Da",
            json!({}),
        )
        .await;
    assert_eq!(code, 200, "{list}");
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    let lease = json!({"apiVersion":"coordination.k8s.io/v1","kind":"Lease","metadata":{"name":"a"},"spec":{"holderIdentity":"a","leaseDurationSeconds":40}});
    let base = "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases";
    assert_eq!(
        s.json(worker(&s, "a"), "POST", base, lease.clone()).await.0,
        201
    );
    let mut bad = lease.clone();
    bad["metadata"]["name"] = "b".into();
    assert_eq!(s.json(worker(&s, "a"), "POST", base, bad).await.0, 403);
    assert_eq!(
        s.json(
            worker(&s, "a"),
            "POST",
            &base.replace("kube-node-lease", "default"),
            lease
        )
        .await
        .0,
        403
    );
    assert_eq!(
        s.patch(
            worker(&s, "a"),
            &format!("{base}/a"),
            "application/merge-patch+json",
            json!({"spec":{"leaseDurationSeconds":45}})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        s.json(worker(&s, "a"), "DELETE", &format!("{base}/a"), json!({}))
            .await
            .0,
        200
    );
    // Identity requires both the node username and verified node group.
    for (name, group) in [("system:node:a", None), ("a", Some("system:nodes"))] {
        let id = s.pki.issue_client(name, group).unwrap();
        assert_eq!(
            s.json(
                s.pki.client_config(Some(&id)).unwrap(),
                "GET",
                "/api/v1/nodes/a",
                json!({})
            )
            .await
            .0,
            403
        );
    }
    let uid = created["metadata"]["uid"].clone();
    drop(s);
    let s = Server::start(dir.path()).await;
    let (code, reopened) = s
        .json(worker(&s, "a"), "GET", "/api/v1/nodes/a", json!({}))
        .await;
    assert_eq!(code, 200);
    assert_eq!(reopened["metadata"]["uid"], uid);
    assert_eq!(reopened["status"], status["status"]);
}

#[tokio::test]
async fn node_restrictions_survive_overbroad_rbac_and_patch_forms() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    for label in [
        "node-restriction.kubernetes.io/trusted",
        "corp.node-restriction.kubernetes.io/trusted",
        "node-role.kubernetes.io/control-plane",
        "k8s.io/private",
        "corp.kubernetes.io/private",
    ] {
        let mut n = node("a");
        n["metadata"]["labels"][label] = "true".into();
        assert_eq!(
            s.json(worker(&s, "a"), "POST", "/api/v1/nodes", n).await.0,
            403,
            "{label}"
        );
    }
    let mut n = node("a");
    n["metadata"]["labels"]["node-restriction.kubernetes.io/trusted"] = "true".into();
    n["spec"] =
        json!({"podCIDR":"10.42.0.0/24","taints":[{"key":"maintenance","effect":"NoSchedule"}]});
    assert_eq!(s.json(s.admin(), "POST", "/api/v1/nodes", n).await.0, 201);
    assert_eq!(
        s.json(s.admin(), "POST", "/api/v1/nodes", node("b"))
            .await
            .0,
        201
    );
    broad_node_role(&s).await;
    for (path, patch) in [
        (
            "/api/v1/nodes/a",
            json!({"metadata":{"labels":{"node-restriction.kubernetes.io/trusted":null}}}),
        ),
        ("/api/v1/nodes/a", json!({"spec":{"taints":[]}})),
        (
            "/api/v1/nodes/a",
            json!({"spec":{"podCIDR":"10.42.2.0/24"}}),
        ),
        (
            "/api/v1/nodes/a",
            json!({"metadata":{"finalizers":["node.example/hold"]}}),
        ),
        (
            "/api/v1/nodes/b/status",
            json!({"status":{"conditions":[]}}),
        ),
        (
            "/api/v1/nodes/b",
            json!({"metadata":{"labels":{"custom":"value"}}}),
        ),
    ] {
        let result = s
            .patch(worker(&s, "a"), path, "application/merge-patch+json", patch)
            .await;
        assert_eq!(result.0, 403, "{path}: {}", result.1);
    }
    assert_eq!(s.patch(worker(&s,"a"), "/api/v1/nodes/a", "application/json-patch+json", json!([{"op":"remove","path":"/metadata/labels/node-restriction.kubernetes.io~1trusted"}])).await.0, 403);
    assert_eq!(
        s.json(worker(&s, "a"), "DELETE", "/api/v1/nodes/a", json!({}))
            .await
            .0,
        403
    );
    let (code, allowed) = s.patch(worker(&s,"a"), "/api/v1/nodes/a", "application/merge-patch+json", json!({"metadata":{"labels":{"example.org/rack":"r1","node.kubernetes.io/instance-type":"studio","topology.kubernetes.io/zone":"local"}}})).await;
    assert_eq!(code, 200, "{allowed}");
    assert_eq!(
        allowed["metadata"]["labels"]["node-restriction.kubernetes.io/trusted"],
        "true"
    );
    let mut replacement = allowed.clone();
    replacement["spec"]["taints"] = json!([]);
    assert_eq!(
        s.json(worker(&s, "a"), "PUT", "/api/v1/nodes/a", replacement)
            .await
            .0,
        403
    );
}

#[tokio::test]
async fn node_reads_only_assigned_pods_and_typed_namespaced_references() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    s.namespace("team-b").await;
    let mut p = pod("owned", "a");
    // Projected and CSI volumes, pull secrets and init containers are outside
    // the runtime profile and can no longer be persisted, so the typed
    // references a node can hold are volumes, env and envFrom.
    p["spec"]["volumes"] = json!([
        {"name":"settings","configMap":{"name":"cm-volume"}},
        {"name":"credentials","secret":{"secretName":"secret-volume"}}
    ]);
    p["spec"]["containers"][0]["env"] = json!([
        {"name":"CM","valueFrom":{"configMapKeyRef":{"name":"cm-env","key":"value"}}},
        {"name":"SECRET","valueFrom":{"secretKeyRef":{"name":"secret-env","key":"value"}}},
        {"name":"LITERAL","value":"unrelated"}
    ]);
    p["spec"]["containers"][0]["envFrom"] =
        json!([{"configMapRef":{"name":"cm-all"}},{"secretRef":{"name":"secret-all"}}]);
    p["metadata"]["annotations"]["unrelated"] = "unrelated".into();
    let (code, owned) = s
        .json(s.admin(), "POST", "/api/v1/namespaces/team-a/pods", p)
        .await;
    assert_eq!(code, 201, "{owned}");
    for p in [pod("foreign", "b"), pod("unscheduled", "")] {
        assert_eq!(
            s.json(s.admin(), "POST", "/api/v1/namespaces/team-a/pods", p)
                .await
                .0,
            201
        );
    }
    for (kind, resource, names) in [
        (
            "ConfigMap",
            "configmaps",
            vec!["cm-volume", "cm-env", "cm-all"],
        ),
        (
            "Secret",
            "secrets",
            vec!["secret-volume", "secret-env", "secret-all"],
        ),
    ] {
        for name in names.into_iter().chain(["unrelated"]) {
            let value = json!({"apiVersion":"v1","kind":kind,"metadata":{"name":name},"data":{"value":"dGVzdA=="}});
            let base = format!("/api/v1/namespaces/team-a/{resource}");
            assert_eq!(s.json(s.admin(), "POST", &base, value.clone()).await.0, 201);
            assert_eq!(
                s.json(s.admin(), "POST", &base.replace("team-a", "team-b"), value)
                    .await
                    .0,
                201
            );
            let expected = if name == "unrelated" { 403 } else { 200 };
            for path in [
                format!("{base}/{name}"),
                format!("{base}?fieldSelector=metadata.name%3D{name}"),
            ] {
                assert_eq!(
                    s.json(worker(&s, "a"), "GET", &path, json!({})).await.0,
                    expected,
                    "{path}"
                );
                assert_eq!(
                    s.json(worker(&s, "b"), "GET", &path, json!({})).await.0,
                    403
                );
                assert_eq!(
                    s.json(
                        worker(&s, "a"),
                        "GET",
                        &path.replace("team-a", "team-b"),
                        json!({})
                    )
                    .await
                    .0,
                    403
                );
            }
        }
        assert_eq!(
            s.json(
                worker(&s, "a"),
                "GET",
                &format!("/api/v1/namespaces/team-a/{resource}"),
                json!({})
            )
            .await
            .0,
            403
        );
    }
    for path in [
        "/api/v1/pods",
        "/api/v1/namespaces/team-a/pods/foreign",
        "/api/v1/namespaces/team-a/pods/unscheduled",
        "/api/v1/pods?fieldSelector=spec.nodeName%21%3Db",
        "/api/v1/pods?labelSelector=node%3Da",
    ] {
        assert_eq!(
            s.json(worker(&s, "a"), "GET", path, json!({})).await.0,
            403,
            "{path}"
        );
    }
    let (code, list) = s
        .json(
            worker(&s, "a"),
            "GET",
            "/api/v1/pods?fieldSelector=spec.nodeName%3Da&limit=1",
            json!({}),
        )
        .await;
    assert_eq!(code, 200, "{list}");
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        list["items"][0]["metadata"]["uid"],
        owned["metadata"]["uid"]
    );
    assert_eq!(
        s.json(
            s.admin(),
            "DELETE",
            "/api/v1/namespaces/team-a/pods/owned",
            json!({})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        s.json(
            worker(&s, "a"),
            "GET",
            "/api/v1/namespaces/team-a/secrets/secret-env",
            json!({})
        )
        .await
        .0,
        403
    );
}

#[tokio::test]
async fn pod_status_and_deletion_are_bound_to_persisted_assignment() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/pods";
    for p in [
        pod("owned", "a"),
        pod("foreign", "b"),
        pod("unscheduled", ""),
    ] {
        assert_eq!(s.json(s.admin(), "POST", base, p).await.0, 201);
    }
    let (code, changed) = s.patch(worker(&s,"a"), &format!("{base}/owned/status"), "application/merge-patch+json", json!({"spec":{"nodeName":"b"},"metadata":{"labels":{"owner":"spoof"},"annotations":{"spoof":"yes"}},"status":{"phase":"Running"}})).await;
    assert_eq!(code, 200, "{changed}");
    assert_eq!(changed["spec"]["nodeName"], "a");
    assert!(changed["metadata"]["labels"].is_null());
    assert!(changed
        .pointer("/metadata/annotations")
        .is_none_or(Value::is_null));
    broad_node_role(&s).await;
    for name in ["foreign", "unscheduled"] {
        assert_eq!(
            s.patch(
                worker(&s, "a"),
                &format!("{base}/{name}/status"),
                "application/merge-patch+json",
                json!({"spec":{"nodeName":"a"},"status":{"phase":"Running"}})
            )
            .await
            .0,
            403
        );
        assert_eq!(
            s.json(
                worker(&s, "a"),
                "DELETE",
                &format!("{base}/{name}"),
                json!({})
            )
            .await
            .0,
            403
        );
    }
    assert_eq!(
        s.patch(
            worker(&s, "a"),
            &format!("{base}/owned"),
            "application/json-patch+json",
            json!([{"op":"replace","path":"/spec/containers/0/image","value":"example.invalid/changed:v1"}])
        )
        .await
        .0,
        403
    );
    assert_eq!(s.json(worker(&s,"a"), "POST", &format!("{base}/unscheduled/binding"), json!({"apiVersion":"v1","kind":"Binding","metadata":{"name":"unscheduled"},"target":{"kind":"Node","name":"a"}})).await.0, 403);
    assert_eq!(
        s.json(worker(&s, "a"), "POST", base, pod("injected", "a"))
            .await
            .0,
        403
    );
    assert_eq!(
        s.json(
            worker(&s, "a"),
            "DELETE",
            &format!("{base}/owned"),
            json!({"preconditions":{"uid":"wrong"}})
        )
        .await
        .0,
        409
    );
    assert_eq!(
        s.json(
            worker(&s, "a"),
            "DELETE",
            &format!("{base}/owned"),
            json!({})
        )
        .await
        .0,
        200
    );
}

#[tokio::test]
async fn node_pod_watch_filters_recreated_foreign_assignment() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/pods";
    let (_, list) = s.json(s.admin(), "GET", base, json!({})).await;
    let rv = list["metadata"]["resourceVersion"].as_str().unwrap();
    for (name, node) in [("owned", "a"), ("foreign", "b")] {
        let created = s.json(s.admin(), "POST", base, pod(name, node)).await;
        assert_eq!(created.0, 201);
    }
    // Name-only read is related at admission. Subsequently recreating that name
    // on another node cannot broaden an already authorized watch.
    let config = worker(&s, "a");
    let watch = s.raw(config, "GET", &format!("{base}?watch=true&fieldSelector=metadata.name%3Downed&resourceVersion={rv}&timeoutSeconds=1"), json!({}), &[]).await;
    assert_eq!(watch.status(), 200);
    let deleted = s
        .json(s.admin(), "DELETE", &format!("{base}/owned"), json!({}))
        .await;
    assert_eq!(deleted.0, 200);
    let recreated = s.json(s.admin(), "POST", base, pod("owned", "b")).await;
    assert_eq!(recreated.0, 201);
    let data = watch.into_body().collect().await.unwrap().to_bytes();
    let events: Vec<Value> = String::from_utf8(data.to_vec())
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(
        events
            .iter()
            .map(|v| v["type"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["ADDED", "MODIFIED", "DELETED"]
    );
    for event in events {
        assert_eq!(event["object"]["spec"]["nodeName"], "a");
    }
}

#[tokio::test]
async fn node_secret_watch_stops_before_delivering_data_after_relationship_revocation() {
    secret_watch_revocation(false).await;
}

#[tokio::test]
async fn node_initial_secret_watch_stops_after_relationship_revocation() {
    secret_watch_revocation(true).await;
}

async fn secret_watch_revocation(initial: bool) {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let mut p = pod("owned", "a");
    p["spec"]["volumes"] = json!([{"name":"pull","secret":{"secretName":"pull"}}]);
    assert_eq!(
        s.json(s.admin(), "POST", "/api/v1/namespaces/team-a/pods", p)
            .await
            .0,
        201
    );
    let base = "/api/v1/namespaces/team-a/secrets";
    let (_, list) = s.json(s.admin(), "GET", base, json!({})).await;
    let rv = list["metadata"]["resourceVersion"].as_str().unwrap();
    assert_eq!(s.json(s.admin(), "POST", base, json!({"apiVersion":"v1","kind":"Secret","metadata":{"name":"pull"},"data":{"value":"YmVmb3Jl"}})).await.0, 201);
    let extra = if initial {
        "&sendInitialEvents=true&resourceVersionMatch=NotOlderThan"
    } else {
        ""
    };
    let response = s.raw(worker(&s,"a"), "GET", &format!("{base}?watch=true&fieldSelector=metadata.name%3Dpull&resourceVersion={rv}&timeoutSeconds=2{extra}"), json!({}), &[]).await;
    assert_eq!(response.status(), 200);
    let mut body = response.into_body();
    let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert!(String::from_utf8(first.to_vec()).unwrap().contains("ADDED"));
    assert_eq!(
        s.json(
            s.admin(),
            "DELETE",
            "/api/v1/namespaces/team-a/pods/owned",
            json!({})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        s.patch(
            s.admin(),
            &format!("{base}/pull"),
            "application/merge-patch+json",
            json!({"data":{"value":"YWZ0ZXI="}})
        )
        .await
        .0,
        200
    );
    let rest = body.collect().await.unwrap().to_bytes();
    let text = String::from_utf8(rest.to_vec()).unwrap();
    assert!(!text.contains("YWZ0ZXI="), "revoked data leaked");
    let events: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let errors: Vec<_> = events
        .iter()
        .filter(|event| event["type"] != "BOOKMARK")
        .collect();
    assert_eq!(errors.len(), 1, "{events:?}");
    let event = errors[0];
    assert_eq!(event["type"], "ERROR");
    assert_eq!(event["object"]["code"], 403);
}

#[tokio::test]
async fn flannel_status_patches_preserve_conditions_and_enforce_node_boundaries() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    for name in ["network-a", "network-b"] {
        let (code, value) = s
            .json(worker(&s, name), "POST", "/api/v1/nodes", node(name))
            .await;
        assert_eq!(code, 201, "{value}");
    }
    broad_node_role(&s).await;
    let main = "/api/v1/nodes/network-a";
    let status = format!("{main}/status");
    let smp = "application/strategic-merge-patch+json";
    let (code, allocated) = s.patch(s.admin(), main, smp, json!({"spec":{"podCIDR":"10.42.1.0/24","podCIDRs":["10.42.1.0/24"],"taints":[{"key":"test","effect":"NoSchedule"}]},"metadata":{"annotations":{"preserve":"value"},"labels":{"node-restriction.kubernetes.io/trusted":"existing"}}})).await;
    assert_eq!(code, 200, "{allocated}");
    assert_eq!(s.patch(worker(&s,"network-a"), &status, smp, json!({"status":{"conditions":[{"type":"Ready","status":"True","reason":"KubeletReady"},{"type":"NetworkUnavailable","status":"True","reason":"NoRouteCreated"}]}})).await.0, 200);
    // The actual fields and request shape emitted by Flannel's kube subnet
    // manager, plus its NetworkUnavailable condition update. No admin identity.
    let patch = json!({"metadata":{"annotations":{"flannel.alpha.coreos.com/backend-data":"{\"VNI\":1,\"VtepMAC\":\"de:ad:be:ef:00:01\"}","flannel.alpha.coreos.com/backend-type":"vxlan","flannel.alpha.coreos.com/public-ip":"192.168.104.3","flannel.alpha.coreos.com/kube-subnet-manager":"true"}},"status":{"conditions":[{"type":"NetworkUnavailable","status":"False","reason":"FlannelIsUp"}]}});
    let (code, ready) = s.patch(worker(&s, "network-a"), &status, smp, patch).await;
    assert_eq!(code, 200, "{ready}");
    assert_eq!(ready["metadata"]["annotations"]["preserve"], "value");
    assert_eq!(
        ready["metadata"]["annotations"]["flannel.alpha.coreos.com/backend-type"],
        "vxlan"
    );
    assert_eq!(ready["spec"], allocated["spec"]);
    let conditions = ready["status"]["conditions"].as_array().unwrap();
    assert_eq!(conditions.len(), 2);
    assert!(conditions
        .iter()
        .any(|c| c["type"] == "Ready" && c["status"] == "True" && c["reason"] == "KubeletReady"));
    assert!(conditions
        .iter()
        .any(|c| c["type"] == "NetworkUnavailable" && c["status"] == "False"));
    for metadata in [
        json!({"labels":null}),
        json!({"labels":{"node-restriction.kubernetes.io/trusted":"true"}}),
        json!({"labels":{"node-role.kubernetes.io/control-plane":"true"}}),
        json!({"ownerReferences":[{"apiVersion":"v1","kind":"Node","name":"network-b","uid":"foreign","controller":true}]}),
        json!({"finalizers":["test/hold"]}),
        json!({"deletionTimestamp":"2026-09-08T00:00:00Z"}),
        json!({"deletionGracePeriodSeconds":0}),
    ] {
        for kind in [smp, "application/merge-patch+json"] {
            let (code, value) = s
                .patch(
                    worker(&s, "network-a"),
                    &status,
                    kind,
                    json!({"metadata":metadata}),
                )
                .await;
            assert_eq!(code, 403, "{value}");
        }
    }
    assert_eq!(
        s.patch(
            worker(&s, "network-b"),
            &status,
            smp,
            json!({"metadata":{"annotations":{"takeover":"yes"}}})
        )
        .await
        .0,
        403
    );
    assert_eq!(s.patch(worker(&s,"network-a"),&status,smp,json!({"metadata":{"resourceVersion":allocated["metadata"]["resourceVersion"]},"status":{"conditions":[]}})).await.0,409);
    // Desired-state writes through /status are reset, while the same network
    // allocation change through the main endpoint is denied even with broad RBAC.
    assert_eq!(
        s.patch(
            worker(&s, "network-a"),
            main,
            smp,
            json!({"spec":{"podCIDR":"10.42.9.0/24"}})
        )
        .await
        .0,
        403
    );
    let (code, unchanged) = s
        .patch(
            worker(&s, "network-a"),
            &status,
            smp,
            json!({"spec":{"podCIDR":"10.42.9.0/24","taints":[]}}),
        )
        .await;
    assert_eq!(code, 200, "{unchanged}");
    assert_eq!(unchanged["spec"], allocated["spec"]);
    assert_eq!(
        unchanged["metadata"]["annotations"],
        ready["metadata"]["annotations"]
    );
    drop(s);
    let s = Server::start(dir.path()).await;
    let (code, reopened) = s
        .json(worker(&s, "network-a"), "GET", main, json!({}))
        .await;
    assert_eq!(code, 200);
    assert_eq!(reopened, unchanged);
}

fn at<'a>(value: &'a Value, path: &[&str]) -> &'a Value {
    static NULL: Value = Value::Null;
    path.iter()
        .fold(value, |current, key| current.get(*key).unwrap_or(&NULL))
}

fn with_annotation(mut value: Value, key: &str, val: &str) -> Value {
    if let Some(metadata) = value.get_mut("metadata").and_then(Value::as_object_mut) {
        let annotations = metadata.entry("annotations").or_insert_with(|| json!({}));
        if let Some(map) = annotations.as_object_mut() {
            map.insert(key.into(), json!(val));
        }
    }
    value
}
fn with_spec_field(mut value: Value, field: &str, val: Value) -> Value {
    if let Some(object) = value.as_object_mut() {
        let spec = object.entry("spec").or_insert_with(|| json!({}));
        if let Some(map) = spec.as_object_mut() {
            map.insert(field.into(), val);
        }
    }
    value
}
fn with_metadata_field(mut value: Value, field: &str, val: Value) -> Value {
    if let Some(metadata) = value.get_mut("metadata").and_then(Value::as_object_mut) {
        metadata.insert(field.into(), val);
    }
    value
}
fn spec_patch(field: &str, value: Value) -> Value {
    let mut spec = serde_json::Map::new();
    spec.insert(field.into(), value);
    let mut root = serde_json::Map::new();
    root.insert("spec".into(), Value::Object(spec));
    Value::Object(root)
}
fn annotation_patch(key: &str, value: Value) -> Value {
    let mut annotations = serde_json::Map::new();
    annotations.insert(key.into(), value);
    let mut metadata = serde_json::Map::new();
    metadata.insert("annotations".into(), Value::Object(annotations));
    let mut root = serde_json::Map::new();
    root.insert("metadata".into(), Value::Object(metadata));
    Value::Object(root)
}

fn with_metadata_label(mut value: Value, key: &str, val: &str) -> Value {
    if let Some(meta) = value.get_mut("metadata").and_then(Value::as_object_mut) {
        let labels = meta.entry("labels").or_insert_with(|| json!({}));
        if let Some(map) = labels.as_object_mut() {
            map.insert(key.into(), json!(val));
        }
    }
    value
}

/// Create an administrative Node with policy-owned fields and restricted annotations.
///
/// # Panics
/// Panics when the administrative Node fixture cannot be created.
async fn admin_policy_node(s: &Server) {
    let admin_node = json!({"apiVersion":"v1","kind":"Node","metadata":{"name":"a","labels":{"kubernetes.io/hostname":"a","kubernetes.io/os":"linux","kubernetes.io/arch":"arm64"},"annotations":{"preserve":"value","node-restriction.kubernetes.io/trusted":"existing"}},"spec":{"podCIDR":"10.42.0.0/24","podCIDRs":["10.42.0.0/24"],"taints":[{"key":"admin","effect":"NoSchedule"}],"unschedulable":true,"externalID":"old","providerID":"old://id","configSource":{"configMap":{"name":"admin"}}}});
    let (code, created) = s.json(s.admin(), "POST", "/api/v1/nodes", admin_node).await;
    assert_eq!(code, 201, "{created}");
}

/// Seed read-only objects a node may inspect.
///
/// # Panics
/// Panics when an administrative read-only fixture cannot be created.
async fn seed_node_read_only_objects(s: &Server) {
    for (path, body) in [
        (
            "/api/v1/namespaces/team-a/services",
            json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"svc"},"spec":{"ports":[{"port":80}]}}),
        ),
        (
            "/apis/discovery.k8s.io/v1/namespaces/team-a/endpointslices",
            json!({"apiVersion":"discovery.k8s.io/v1","kind":"EndpointSlice","metadata":{"name":"slice"},"addressType":"IPv4","endpoints":[]}),
        ),
        (
            "/api/v1/persistentvolumes",
            json!({"apiVersion":"v1","kind":"PersistentVolume","metadata":{"name":"pv"},"spec":{"capacity":{"storage":"1Gi"},"accessModes":["ReadWriteOnce"],"local":{"path":"/tmp/worker-pv"}}}),
        ),
        (
            "/api/v1/namespaces/team-a/persistentvolumeclaims",
            json!({"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{"name":"claim"},"spec":{"accessModes":["ReadWriteOnce"],"resources":{"requests":{"storage":"1Gi"}}}}),
        ),
        (
            "/apis/node.k8s.io/v1/runtimeclasses",
            json!({"apiVersion":"node.k8s.io/v1","kind":"RuntimeClass","metadata":{"name":"kata-clh"},"handler":"kata-clh"}),
        ),
    ] {
        let (code, response) = s.json(s.admin(), "POST", path, body).await;
        assert_eq!(code, 201, "{path}: {response}");
    }
}

/// # Panics
/// Panics when a node can create a Node with administrative fields or annotations.
#[tokio::test]
async fn node_create_rejects_admin_fields_and_restricted_annotations() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    for (field, value) in [
        (
            "taints",
            json!([{"key":"maintenance","effect":"NoSchedule"}]),
        ),
        ("unschedulable", json!(true)),
        ("externalID", json!("node-1")),
        ("providerID", json!("provider://node-1")),
        ("podCIDR", json!("10.42.0.0/24")),
        ("podCIDRs", json!(["10.42.0.0/24"])),
        ("configSource", json!({"configMap":{"name":"admin"}})),
    ] {
        let body = with_spec_field(node("a"), field, value);
        let (code, response) = s.json(worker(&s, "a"), "POST", "/api/v1/nodes", body).await;
        assert_eq!(code, 403, "{field}: {response}");
    }
    for key in [
        "node-restriction.kubernetes.io/trusted",
        "corp.node-restriction.kubernetes.io/trusted",
        "kubernetes.io/private",
        "k8s.io/private",
    ] {
        let body = with_annotation(node("a"), key, "true");
        let (code, response) = s.json(worker(&s, "a"), "POST", "/api/v1/nodes", body).await;
        assert_eq!(code, 403, "{key}: {response}");
    }
}

/// # Panics
/// Panics when a node can create a Node with protected metadata.
#[tokio::test]
async fn node_create_rejects_protected_metadata() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    for (field, value) in [
        (
            "ownerReferences",
            json!([{"apiVersion":"v1","kind":"Node","name":"b","uid":"foreign","controller":true}]),
        ),
        ("finalizers", json!(["example.test/hold"])),
        ("deletionTimestamp", json!("2026-09-08T00:00:00Z")),
        ("deletionGracePeriodSeconds", json!(0)),
    ] {
        let body = with_metadata_field(node("a"), field, value);
        let (code, response) = s.json(worker(&s, "a"), "POST", "/api/v1/nodes", body).await;
        assert_eq!(code, 403, "{field}: {response}");
    }
}

/// # Panics
/// Panics when a node can change administrative Node spec fields.
#[tokio::test]
async fn node_update_rejects_admin_spec_changes() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    admin_policy_node(&s).await;
    for (field, value) in [
        ("podCIDR", json!("10.42.9.0/24")),
        ("podCIDRs", json!(["10.42.9.0/24"])),
        ("configSource", Value::Null),
        ("taints", json!([])),
        ("unschedulable", json!(false)),
        ("externalID", json!("other")),
        ("providerID", json!("other://id")),
    ] {
        let patch = spec_patch(field, value);
        let (code, response) = s
            .patch(
                worker(&s, "a"),
                "/api/v1/nodes/a",
                "application/merge-patch+json",
                patch,
            )
            .await;
        assert_eq!(code, 403, "{field}: {response}");
    }
}

/// # Panics
/// Panics when a node can change restricted annotations or flannel updates fail.
#[tokio::test]
async fn node_update_denies_restricted_annotations_and_allows_flannel() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    admin_policy_node(&s).await;
    for (key, value) in [
        ("node-restriction.kubernetes.io/trusted", Value::Null),
        ("kubernetes.io/private", json!("true")),
        ("k8s.io/private", json!("true")),
    ] {
        let patch = annotation_patch(key, value);
        let (code, response) = s
            .patch(
                worker(&s, "a"),
                "/api/v1/nodes/a",
                "application/merge-patch+json",
                patch,
            )
            .await;
        assert_eq!(code, 403, "{key}: {response}");
    }
    let patch = annotation_patch("flannel.alpha.coreos.com/backend-type", json!("vxlan"));
    let (code, updated) = s
        .patch(
            worker(&s, "a"),
            "/api/v1/nodes/a",
            "application/merge-patch+json",
            patch,
        )
        .await;
    assert_eq!(code, 200, "{updated}");
    assert_eq!(
        updated
            .pointer("/metadata/annotations/preserve")
            .and_then(Value::as_str),
        Some("value")
    );
}

/// # Panics
/// Panics when broad additive RBAC opens node writes or unlisted resource access.
#[tokio::test]
async fn node_default_deny_holds_under_overbroad_rbac() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    broad_node_role(&s).await;
    for (method, path) in [
        ("GET", "/api/v1/namespaces"),
        ("GET", "/api/v1/namespaces/team-a/serviceaccounts"),
        ("GET", "/apis/apps/v1/namespaces/team-a/deployments"),
        ("GET", "/apis/apps/v1/namespaces/team-a/replicasets"),
        (
            "GET",
            "/apis/rbac.authorization.k8s.io/v1/namespaces/team-a/roles",
        ),
        ("GET", "/apis/rbac.authorization.k8s.io/v1/clusterroles"),
        ("GET", "/apis/storage.k8s.io/v1/storageclasses"),
        (
            "GET",
            "/apis/networking.k8s.io/v1/namespaces/team-a/ingresses",
        ),
        ("GET", "/api/v1/namespaces/team-a/secrets/unrelated"),
        ("POST", "/api/v1/namespaces/team-a/secrets"),
        ("POST", "/api/v1/namespaces/team-a/configmaps"),
        ("DELETE", "/api/v1/persistentvolumes/pv"),
        ("POST", "/api/v1/namespaces/team-a/persistentvolumeclaims"),
        ("DELETE", "/api/v1/namespaces/team-a/services/svc"),
        ("POST", "/apis/node.k8s.io/v1/runtimeclasses"),
        (
            "POST",
            "/apis/coordination.k8s.io/v1/namespaces/default/leases",
        ),
        (
            "GET",
            "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/other",
        ),
    ] {
        let body = json!({"apiVersion":"v1","kind":"Secret","metadata":{"name":"probe"}});
        let (code, response) = s.json(worker(&s, "a"), method, path, body).await;
        assert_eq!(code, 403, "{method} {path}: {response}");
    }
}

/// # Panics
/// Panics when a node cannot read allowlisted resources.
#[tokio::test]
async fn node_read_only_resources_stay_available() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    seed_node_read_only_objects(&s).await;
    for path in [
        "/api/v1/namespaces/team-a/services",
        "/api/v1/namespaces/team-a/services/svc",
        "/apis/discovery.k8s.io/v1/namespaces/team-a/endpointslices",
        "/api/v1/persistentvolumes",
        "/api/v1/persistentvolumes/pv",
        "/api/v1/namespaces/team-a/persistentvolumeclaims",
        "/api/v1/namespaces/team-a/persistentvolumeclaims/claim",
        "/apis/node.k8s.io/v1/runtimeclasses",
        "/apis/node.k8s.io/v1/runtimeclasses/kata-clh",
    ] {
        let (code, response) = s.json(worker(&s, "a"), "GET", path, json!({})).await;
        assert_eq!(code, 200, "{path}: {response}");
    }
}

/// # Panics
/// Panics when a node can mutate allowlisted read-only resources.
#[tokio::test]
async fn node_read_only_resource_writes_are_denied() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    for (method, path) in [
        ("POST", "/api/v1/namespaces/team-a/services"),
        ("PATCH", "/api/v1/namespaces/team-a/services/svc"),
        ("DELETE", "/api/v1/persistentvolumes/pv"),
        (
            "DELETE",
            "/api/v1/namespaces/team-a/persistentvolumeclaims/claim",
        ),
        ("POST", "/apis/node.k8s.io/v1/runtimeclasses"),
        ("DELETE", "/apis/node.k8s.io/v1/runtimeclasses/kata-clh"),
    ] {
        let body = json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"denied"}});
        let (code, response) = s.json(worker(&s, "a"), method, path, body).await;
        assert_eq!(code, 403, "{method} {path}: {response}");
    }
}

/// # Panics
/// Panics when a node cannot mint a bound token for its assigned Pod.
#[tokio::test]
async fn node_bound_token_request_requires_its_assigned_pod() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let (code, owned) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/team-a/pods",
            pod("owned", "a"),
        )
        .await;
    assert_eq!(code, 201, "{owned}");
    let uid = owned
        .pointer("/metadata/uid")
        .and_then(Value::as_str)
        .unwrap_or("");
    let base = "/api/v1/namespaces/team-a/serviceaccounts/default/token";
    let bound = json!({"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":600,"boundObjectRef":{"apiVersion":"v1","kind":"Pod","name":"owned","uid":uid}}});
    let (code, issued) = s.json(worker(&s, "a"), "POST", base, bound).await;
    assert_eq!(code, 201, "{issued}");
    assert!(
        issued
            .pointer("/status/token")
            .and_then(Value::as_str)
            .is_some_and(|token| token.len() >= 32),
        "{issued}"
    );
    let unbound = json!({"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":600}});
    assert_eq!(s.json(worker(&s, "a"), "POST", base, unbound).await.0, 403);
    let wrong = json!({"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":600,"boundObjectRef":{"apiVersion":"v1","kind":"Pod","name":"owned","uid":"wrong"}}});
    assert_eq!(s.json(worker(&s, "a"), "POST", base, wrong).await.0, 403);
}

/// # Panics
/// Panics when a node can mutate foreign or own-delete Nodes.
#[tokio::test]
async fn node_rejects_foreign_node_mutations() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    for name in ["a", "b"] {
        let (code, response) = s.json(s.admin(), "POST", "/api/v1/nodes", node(name)).await;
        assert_eq!(code, 201, "{name}: {response}");
    }
    let foreign = spec_patch("podCIDR", json!("10.42.1.0/24"));
    assert_eq!(
        s.patch(
            worker(&s, "a"),
            "/api/v1/nodes/b",
            "application/merge-patch+json",
            foreign
        )
        .await
        .0,
        403
    );
    assert_eq!(
        s.json(worker(&s, "a"), "DELETE", "/api/v1/nodes/b", json!({}))
            .await
            .0,
        403
    );
    assert_eq!(
        s.json(worker(&s, "a"), "DELETE", "/api/v1/nodes/a", json!({}))
            .await
            .0,
        403
    );
}

/// # Panics
/// Panics when a node can write Secret or ConfigMap objects under broad RBAC.
#[tokio::test]
async fn node_rejects_secret_and_configmap_writes_under_overbroad_rbac() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    broad_node_role(&s).await;
    for (kind, path, body) in [
        (
            "Secret",
            "/api/v1/namespaces/team-a/secrets",
            json!({"apiVersion":"v1","kind":"Secret","metadata":{"name":"s"},"stringData":{"k":"v"}}),
        ),
        (
            "ConfigMap",
            "/api/v1/namespaces/team-a/configmaps",
            json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"c"},"data":{"k":"v"}}),
        ),
    ] {
        let (code, response) = s.json(worker(&s, "a"), "POST", path, body).await;
        assert_eq!(code, 403, "{kind}: {response}");
    }
}

/// # Panics
/// Panics when a node can read less than RuntimeClasses or can mutate them.
async fn node_runtimeclass_probe(
    s: &Server,
    config: rustls::ClientConfig,
    base: &str,
    path: &str,
    new_class: &Value,
    updated: &Value,
) {
    for target in [base.to_string(), path.to_string()] {
        let (code, got) = s.json(config.clone(), "GET", &target, json!({})).await;
        assert_eq!(code, 200, "{target}: {got}");
    }
    let created = s
        .json(config.clone(), "POST", base, new_class.clone())
        .await;
    assert_eq!(created.0, 403, "{base}: {}", created.1);
    let saved = s.json(config.clone(), "PUT", path, updated.clone()).await;
    assert_eq!(saved.0, 403, "{path}: {}", saved.1);
    let patched = s
        .patch(
            config.clone(),
            path,
            "application/merge-patch+json",
            json!({"metadata":{"labels":{"tier":"attempt"}}}),
        )
        .await;
    assert_eq!(patched.0, 403, "{path}: {}", patched.1);
    let deleted = s.json(config, "DELETE", path, json!({})).await;
    assert_eq!(deleted.0, 403, "{path}: {}", deleted.1);
}

#[tokio::test]
/// # Panics
/// Panics when RuntimeClass reads are denied or a node write/delete is allowed.
async fn node_runtimeclass_reads_allowed_but_writes_and_deletes_denied_even_with_broad_rbac() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let base = "/apis/node.k8s.io/v1/runtimeclasses";
    let class = json!({
        "apiVersion": "node.k8s.io/v1",
        "kind": "RuntimeClass",
        "metadata": {"name": "kata-clh"},
        "handler": "kata-clh"
    });
    let (code, created) = s.json(s.admin(), "POST", base, class).await;
    assert_eq!(code, 201, "{created}");
    let rv = at(&created, &["metadata", "resourceVersion"])
        .as_str()
        .unwrap_or("");
    let path = format!("{base}/kata-clh");
    let updated = with_metadata_label(created.clone(), "tier", "microvm");
    let new_class = json!({
        "apiVersion": "node.k8s.io/v1",
        "kind": "RuntimeClass",
        "metadata": {"name": "node-created"},
        "handler": "kata-clh"
    });
    node_runtimeclass_probe(&s, worker(&s, "a"), base, &path, &new_class, &updated).await;
    broad_node_role(&s).await;
    node_runtimeclass_probe(&s, worker(&s, "b"), base, &path, &new_class, &updated).await;
    let (_, unchanged) = s.json(s.admin(), "GET", &path, json!({})).await;
    assert_eq!(at(&unchanged, &["handler"]), "kata-clh");
    assert!(at(&unchanged, &["metadata", "labels"]).is_null());
    assert_eq!(
        at(&unchanged, &["metadata", "resourceVersion"]).as_str(),
        Some(rv)
    );
    let (code, _) = s
        .json(s.admin(), "GET", &format!("{base}/node-created"), json!({}))
        .await;
    assert_eq!(code, 404, "node-created should not exist");
}

/// # Panics
/// Panics when a node identity can evict a Pod even with wildcard RBAC.
#[tokio::test]
async fn node_eviction_is_denied_even_with_wildcard_rbac() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let (code, created) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/team-a/pods",
            pod("victim", "a"),
        )
        .await;
    assert_eq!(code, 201, "create Pod: {created}");
    broad_node_role(&s).await;
    let body = json!({
        "apiVersion": "policy/v1",
        "kind": "Eviction",
        "metadata": {"name": "victim", "namespace": "team-a"},
        "deleteOptions": {"gracePeriodSeconds": 0}
    });
    let path = "/api/v1/namespaces/team-a/pods/victim/eviction";
    let (code, denied) = s.json(worker(&s, "a"), "POST", path, body).await;
    assert_eq!(code, 403, "{denied}");
    let (code, kept) = s
        .json(
            s.admin(),
            "GET",
            "/api/v1/namespaces/team-a/pods/victim",
            json!({}),
        )
        .await;
    assert_eq!(code, 200, "{kept}");
}
