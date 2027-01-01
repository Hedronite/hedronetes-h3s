mod common;
use common::Server;
use http_body_util::BodyExt;
use prost::Message;
use prost_reflect::{DescriptorPool, DynamicMessage, Value as Pb};
use serde_json::{json, Value};
use std::{collections::BTreeSet, sync::Arc};

fn pod(name: &str) -> Value {
    json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":name},"spec":{"securityContext":{"runAsNonRoot":true,"runAsUser":65534,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"web","image":"example.invalid/web:v1","securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}})
}
fn deployment(kind: &str, name: &str) -> Value {
    json!({"apiVersion":"apps/v1","kind":kind,"metadata":{"name":name},"spec":{"selector":{"matchLabels":{"app":"web"}},"template":{"metadata":{"labels":{"app":"web"}},"spec":{"securityContext":{"runAsNonRoot":true,"runAsUser":65534,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"web","image":"example.invalid/web:v1","securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}}}})
}
fn service(name: &str) -> Value {
    json!({"apiVersion":"v1","kind":"Service","metadata":{"name":name},"spec":{"selector":{"app":"web"},"ports":[{"port":80}]}})
}
fn node_port_service(name: &str) -> Value {
    json!({"apiVersion":"v1","kind":"Service","metadata":{"name":name},"spec":{"type":"NodePort","ports":[{"name":"http","port":80}]}})
}

/// Three shared APIs allocate six distinct ClusterIPs and NodePorts concurrently.
///
/// # Panics
///
/// Panics when the shared fixture or concurrent Service requests fail.
#[tokio::test]
async fn three_shared_apis_allocate_distinct_service_ips_and_node_ports() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = common::shared_registry(dir.path()).await;
    assert!(fixture.is_some(), "shared registry fixture must open");
    let Some((pki, store)) = fixture else {
        return;
    };
    let first = Server::start_with_store(Arc::clone(&pki), Arc::clone(&store), None).await;
    first.namespace("team-a").await;
    let second = Server::start_with_store(Arc::clone(&pki), Arc::clone(&store), None).await;
    let third = Server::start_with_store(Arc::clone(&pki), Arc::clone(&store), None).await;
    let path = "/api/v1/namespaces/team-a/services";
    let (a, b, c, d, e, f) = tokio::join!(
        first.json(first.admin(), "POST", path, node_port_service("a")),
        second.json(second.admin(), "POST", path, node_port_service("b")),
        third.json(third.admin(), "POST", path, node_port_service("c")),
        first.json(first.admin(), "POST", path, node_port_service("d")),
        second.json(second.admin(), "POST", path, node_port_service("e")),
        third.json(third.admin(), "POST", path, node_port_service("f")),
    );
    let results = [a, b, c, d, e, f];
    let mut ips = BTreeSet::new();
    let mut ports = BTreeSet::new();
    for (code, value) in results {
        assert_eq!(code, 201, "{value}");
        let ip = value
            .pointer("/spec/clusterIP")
            .and_then(Value::as_str)
            .unwrap();
        let port = value
            .pointer("/spec/ports/0/nodePort")
            .and_then(Value::as_u64)
            .unwrap();
        assert!((30000..=32767).contains(&port), "{port}");
        assert!(ips.insert(ip.to_owned()), "duplicate ClusterIP {ip}");
        assert!(ports.insert(port), "duplicate NodePort {port}");
    }
    assert_eq!(ips.len(), 6);
    assert_eq!(ports.len(), 6);
}

async fn service_reservation_count(store: &Arc<dyn h3s_storage::Storage>) -> Option<usize> {
    let key = h3s_storage::StoreKey::new("/registry/h3s-service-allocations/ledger").ok()?;
    let saved = h3s_storage::Storage::get(store.as_ref(), &key)
        .await
        .ok()??;
    let ledger: Value = serde_json::from_slice(&saved.value).ok()?;
    ledger
        .pointer("/reservations")
        .and_then(Value::as_object)
        .map(serde_json::Map::len)
}

/// A duplicate Service create rolls back its reservation and keeps one ledger entry.
///
/// # Panics
///
/// Panics when the shared fixture, duplicate requests or ledger read fail.
#[tokio::test]
async fn duplicate_service_create_across_apis_releases_loser_reservation() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = common::shared_registry(dir.path()).await;
    assert!(fixture.is_some(), "shared registry fixture must open");
    let Some((pki, store)) = fixture else {
        return;
    };
    let first = Server::start_with_store(Arc::clone(&pki), Arc::clone(&store), None).await;
    first.namespace("team-a").await;
    let second = Server::start_with_store(Arc::clone(&pki), Arc::clone(&store), None).await;
    let path = "/api/v1/namespaces/team-a/services";
    let (a, b) = tokio::join!(
        first.json(first.admin(), "POST", path, node_port_service("duplicate")),
        second.json(second.admin(), "POST", path, node_port_service("duplicate")),
    );
    let mut codes = vec![a.0, b.0];
    codes.sort();
    assert_eq!(codes, vec![201, 409], "{a:?} {b:?}");
    let reservations = service_reservation_count(&store).await;
    assert_eq!(reservations, Some(1), "loser leaked a Service reservation");
}

/// ExternalName Services skip ClusterIP allocation and reject a requested IP.
///
/// # Panics
///
/// Panics when the Service fixture or API requests fail.
#[tokio::test]
async fn external_name_services_plan_without_ip_and_reject_an_ip() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/services";
    let valid = json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"external"},"spec":{"type":"ExternalName","externalName":"example.invalid"}});
    let (code, created) = s.json(s.admin(), "POST", base, valid).await;
    assert_eq!(code, 201, "{created}");
    assert!(
        created
            .pointer("/spec/clusterIP")
            .is_none_or(Value::is_null),
        "{created}"
    );
    let invalid = json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"external-ip"},"spec":{"type":"ExternalName","externalName":"example.invalid","clusterIP":"10.43.0.9"}});
    let (code, rejected) = s.json(s.admin(), "POST", base, invalid).await;
    assert_eq!(code, 422, "{rejected}");
}

#[tokio::test]
async fn stock_kubectl_protobuf_deployment_is_decoded_then_refused_by_the_runtime_profile() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("api-smoke").await;
    let response = s
        .raw_bytes(
            s.admin(),
            "POST",
            "/apis/apps/v1/namespaces/api-smoke/deployments",
            include_bytes!("fixtures/kubectl-deployment.pb").to_vec(),
            &[("Content-Type", "application/vnd.kubernetes.protobuf")],
        )
        .await;
    let code = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let object: Value = serde_json::from_slice(&bytes).unwrap();
    // A stock template names no runtime identity, so the node could not run
    // it. Reaching the profile proves the Protobuf envelope decoded and the
    // strategy ran; nothing is persisted.
    assert_eq!(code, 422, "{object}");
    assert!(
        object["message"]
            .as_str()
            .unwrap()
            .contains("runtime profile"),
        "{object}"
    );
    let (_, list) = s
        .json(
            s.admin(),
            "GET",
            "/apis/apps/v1/namespaces/api-smoke/deployments",
            json!({}),
        )
        .await;
    assert_eq!(list["items"], json!([]));
}

#[tokio::test]
async fn empty_scalars_default_like_protobuf_before_the_profile_is_checked() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("api-smoke").await;
    // Protobuf decoding yields "" for unset strings; the strategy must treat
    // those as absent before the profile sees the template.
    let mut value = deployment("Deployment", "web");
    value["spec"]["replicas"] = json!(2);
    value["spec"]["strategy"] = json!({"type":""});
    let template = &mut value["spec"]["template"]["spec"];
    template["restartPolicy"] = json!("");
    template["dnsPolicy"] = json!("");
    template["schedulerName"] = json!("");
    template["containers"][0]["imagePullPolicy"] = json!("");
    let (code, object) = s
        .json(
            s.admin(),
            "POST",
            "/apis/apps/v1/namespaces/api-smoke/deployments",
            value,
        )
        .await;
    assert_eq!(code, 201, "{object}");
    assert_eq!(object["spec"]["replicas"], 2);
    assert_eq!(object["spec"]["strategy"]["type"], "RollingUpdate");
    let spec = &object["spec"]["template"]["spec"];
    assert_eq!(spec["restartPolicy"], "Always");
    assert_eq!(spec["dnsPolicy"], "ClusterFirst");
    assert_eq!(spec["schedulerName"], "default-scheduler");
    assert_eq!(spec["containers"][0]["imagePullPolicy"], "IfNotPresent");
    assert_eq!(spec["automountServiceAccountToken"], false);
    assert_eq!(spec["enableServiceLinks"], false);
}

#[tokio::test]
async fn workload_resources_discovery_scope_and_generated_names() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    for (path, value) in [
        ("/api/v1/namespaces/team-a/pods", pod("web")),
        (
            "/api/v1/nodes",
            json!({"apiVersion":"v1","kind":"Node","metadata":{"name":"worker"},"spec":{"podCIDR":"10.42.1.0/24"}}),
        ),
        (
            "/api/v1/namespaces/team-a/serviceaccounts",
            json!({"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"operator"}}),
        ),
        (
            "/apis/apps/v1/namespaces/team-a/deployments",
            deployment("Deployment", "web"),
        ),
        (
            "/apis/apps/v1/namespaces/team-a/replicasets",
            deployment("ReplicaSet", "web"),
        ),
        (
            "/apis/discovery.k8s.io/v1/namespaces/team-a/endpointslices",
            json!({"apiVersion":"discovery.k8s.io/v1","kind":"EndpointSlice","metadata":{"name":"web"},"addressType":"IPv4","endpoints":[{"addresses":["10.42.1.5"]}],"ports":[{"port":80}]}),
        ),
        (
            "/apis/coordination.k8s.io/v1/namespaces/team-a/leases",
            json!({"apiVersion":"coordination.k8s.io/v1","kind":"Lease","metadata":{"name":"worker"},"spec":{"holderIdentity":"worker","leaseDurationSeconds":40}}),
        ),
        (
            "/apis/rbac.authorization.k8s.io/v1/clusterroles",
            json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"system:controller:test"},"rules":[]}),
        ),
    ] {
        let (code, created) = s.json(s.admin(), "POST", path, value).await;
        assert_eq!(code, 201, "{path}: {created}");
        let named = format!("{path}/{}", created["metadata"]["name"].as_str().unwrap());
        assert_eq!(s.json(s.admin(), "GET", &named, json!({})).await.1, created);
        if named.contains(':') {
            assert_eq!(
                s.json(s.admin(), "GET", &named.replace(':', "%3A"), json!({}))
                    .await
                    .1,
                created
            );
        }
    }
    let (_, groups) = s.json(s.admin(), "GET", "/apis", json!({})).await;
    for group in [
        "apps",
        "discovery.k8s.io",
        "coordination.k8s.io",
        "rbac.authorization.k8s.io",
    ] {
        assert!(groups["groups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["name"] == group));
        assert_eq!(
            s.json(s.admin(), "GET", &format!("/apis/{group}/v1"), json!({}))
                .await
                .0,
            200
        );
    }
    let (_, discovery) = s.json(s.admin(), "GET", "/api/v1", json!({})).await;
    assert!(discovery["resources"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v["name"] == "pods/status" && v["verbs"] == json!(["get", "update", "patch"])));
    // A resource literally named status must not be mistaken for a subresource.
    s.configmap("status", "value").await;
    assert_eq!(
        s.json(
            s.admin(),
            "GET",
            "/api/v1/namespaces/team-a/configmaps/status",
            json!({})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        s.json(
            s.admin(),
            "GET",
            "/api/v1/namespaces/team-a/configmaps/status/status",
            json!({})
        )
        .await
        .0,
        404
    );
    let mut generated = pod("unused");
    generated["metadata"] = json!({"generateName":"web-"});
    let (code, created) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/team-a/pods",
            generated,
        )
        .await;
    assert_eq!(code, 201, "{created}");
    assert!(created["metadata"]["name"]
        .as_str()
        .unwrap()
        .starts_with("web-"));
    assert_eq!(
        s.json(s.admin(), "GET", "/api/v1/pods/web?watch=true", json!({}))
            .await
            .0,
        400
    );
    for encoded in ["web%2fstatus", "web%5cstatus", "%2e%2e", "bad%00name"] {
        assert_eq!(
            s.json(
                s.admin(),
                "GET",
                &format!("/api/v1/namespaces/team-a/pods/{encoded}"),
                json!({})
            )
            .await
            .0,
            400
        );
    }
}

#[tokio::test]
async fn spec_status_and_generation_have_separate_write_boundaries() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let path = "/apis/apps/v1/namespaces/team-a/deployments";
    let mut submitted = deployment("Deployment", "web");
    submitted["metadata"]["generation"] = json!(999);
    submitted["status"] = json!({"availableReplicas":999});
    let (code, original) = s.json(s.admin(), "POST", path, submitted).await;
    assert_eq!(code, 201, "{original}");
    assert_eq!(original["metadata"]["generation"], 1);
    assert!(original["status"]["availableReplicas"].is_null());
    assert_eq!(original["spec"]["replicas"], 1);
    assert_eq!(
        original["spec"]["template"]["spec"]["dnsPolicy"],
        "ClusterFirst"
    );
    let named = format!("{path}/web");
    let (code, changed)=s.patch(s.admin(),&named,"application/merge-patch+json",json!({"spec":{"replicas":2},"status":{"availableReplicas":2},"metadata":{"generation":500}})).await;
    assert_eq!(code, 200, "{changed}");
    assert_eq!(changed["metadata"]["generation"], 2);
    assert!(changed["status"]["availableReplicas"].is_null());
    let (code, reported)=s.patch(s.admin(),&format!("{named}/status"),"application/merge-patch+json",json!({"status":{"availableReplicas":2,"observedGeneration":2},"spec":{"replicas":100},"metadata":{"labels":{"forged":"yes"},"generation":1000}})).await;
    assert_eq!(code, 200, "{reported}");
    assert_eq!(reported["status"]["availableReplicas"], 2);
    assert_eq!(reported["spec"], changed["spec"]);
    assert_eq!(
        reported.pointer("/metadata/labels"),
        Some(&json!({"forged":"yes"}))
    );
    assert_eq!(reported["metadata"]["generation"], 2);
    assert_eq!(
        s.json(s.admin(), "PUT", &format!("{named}/status"), changed)
            .await
            .0,
        409
    );
    assert_eq!(
        s.json(s.admin(), "DELETE", &format!("{named}/status"), json!({}))
            .await
            .0,
        405
    );
    assert_eq!(
        s.json(
            s.admin(),
            "GET",
            &format!("{named}/status?watch=true"),
            json!({})
        )
        .await
        .0,
        405
    );
    let mut existing = reported.clone();
    existing["metadata"]["labels"] = json!({"added":"label"});
    let (_, relabeled) = s.json(s.admin(), "PUT", &named, existing).await;
    assert_eq!(relabeled["metadata"]["generation"], 2);
    assert_eq!(relabeled["status"], reported["status"]);
}

#[tokio::test]
async fn status_only_rbac_cannot_change_spec_or_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let path = "/api/v1/namespaces/team-a/pods";
    let (code, p) = s.json(s.admin(), "POST", path, pod("web")).await;
    assert_eq!(code, 201, "{p}");
    assert_eq!(p["status"]["phase"], "Pending");
    let base = "/apis/rbac.authorization.k8s.io/v1/namespaces/team-a";
    let role = json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"reporter"},"rules":[{"apiGroups":[""],"resources":["pods/status"],"verbs":["get","patch","update"]}]});
    let binding = json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"reporter"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"reporter"},"subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"User","name":"reporter"}]});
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
    let cert = s.pki.issue_client("reporter", None).unwrap();
    let client = || s.pki.client_config(Some(&cert)).unwrap();
    let named = format!("{path}/web");
    assert_eq!(s.json(client(), "GET", &named, json!({})).await.0, 403);
    assert_eq!(
        s.patch(
            client(),
            &named,
            "application/merge-patch+json",
            json!({"spec":{"nodeName":"other"}})
        )
        .await
        .0,
        403
    );
    let (code,v)=s.patch(client(),&format!("{named}/status"),"application/merge-patch+json",json!({"status":{"phase":"Running"},"spec":{"nodeName":"forged"},"metadata":{"ownerReferences":[{"apiVersion":"v1","kind":"Pod","name":"other","uid":"other"}]}})).await;
    assert_eq!(code, 200, "{v}");
    assert_eq!(v["spec"], p["spec"]);
    assert!(v["metadata"]["ownerReferences"].is_null());
    assert_eq!(v["status"]["phase"], "Running");
}

#[tokio::test]
async fn invalid_workload_specs_and_immutable_updates_do_not_persist() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let path = "/apis/apps/v1/namespaces/team-a/deployments";
    for bad in [
        json!({"replicas":-1}),
        json!({"selector":{"matchLabels":{"app":"other"}}}),
        json!({"selector":{"matchLabels":null}}),
        json!({"template":{"spec":{"containers":[]}}}),
    ] {
        let mut v = deployment("Deployment", "invalid");
        json_patch::merge(&mut v["spec"], &bad);
        assert_eq!(s.json(s.admin(), "POST", path, v).await.0, 422);
    }
    let (_, original) = s
        .json(s.admin(), "POST", path, deployment("Deployment", "web"))
        .await;
    assert_eq!(s.patch(s.admin(),&format!("{path}/web"),"application/merge-patch+json",json!({"spec":{"selector":{"matchLabels":{"app":"new"}},"template":{"metadata":{"labels":{"app":"new"}}}}})).await.0,422);
    assert_eq!(
        s.json(s.admin(), "GET", &format!("{path}/web"), json!({}))
            .await
            .1,
        original
    );
    let pods = "/api/v1/namespaces/team-a/pods";
    let (_, original) = s.json(s.admin(), "POST", pods, pod("web")).await;
    assert_eq!(
        s.patch(
            s.admin(),
            &format!("{pods}/web"),
            "application/merge-patch+json",
            json!({"spec":{"nodeName":"worker"}})
        )
        .await
        .0,
        422
    );
    let (code,changed)=s.patch(s.admin(),&format!("{pods}/web"),"application/json-patch+json",json!([{"op":"replace","path":"/spec/containers/0/image","value":"example.invalid/web:v2"}])).await;
    assert_eq!(code, 200, "{changed}");
    assert_eq!(changed["metadata"]["generation"], 2);
    assert_eq!(changed["metadata"]["uid"], original["metadata"]["uid"]);
}

#[tokio::test]
async fn cluster_ip_allocation_is_unique_durable_and_released_by_delete() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let path = "/api/v1/namespaces/team-a/services";
    let (a, b) = tokio::join!(
        s.json(s.admin(), "POST", path, service("a")),
        s.json(s.admin(), "POST", path, service("b"))
    );
    assert_eq!(a.0, 201, "{}", a.1);
    assert_eq!(b.0, 201, "{}", b.1);
    let ip = a.1["spec"]["clusterIP"].clone();
    assert_ne!(ip, b.1["spec"]["clusterIP"]);
    assert_eq!(a.1["spec"]["clusterIPs"], json!([ip]));
    let mut duplicate = service("duplicate");
    duplicate["spec"]["clusterIP"] = ip.clone();
    assert_eq!(s.json(s.admin(), "POST", path, duplicate).await.0, 422);
    assert_eq!(
        s.patch(
            s.admin(),
            &format!("{path}/a"),
            "application/merge-patch+json",
            json!({"spec":{"clusterIP":"10.43.99.99"}})
        )
        .await
        .0,
        422
    );
    drop(s);
    tokio::task::yield_now().await;
    let s = Server::start(dir.path()).await;
    assert_eq!(
        s.json(s.admin(), "GET", &format!("{path}/a"), json!({}))
            .await
            .1,
        a.1
    );
    let (code, c) = s.json(s.admin(), "POST", path, service("c")).await;
    assert_eq!(code, 201, "{c}");
    assert_ne!(c["spec"]["clusterIP"], ip);
    assert_eq!(
        s.json(s.admin(), "DELETE", &format!("{path}/a"), json!({}))
            .await
            .0,
        200
    );
    let mut requested = service("reused");
    requested["spec"]["clusterIP"] = ip.clone();
    let (code, reused) = s.json(s.admin(), "POST", path, requested).await;
    assert_eq!(code, 201, "{reused}");
    assert_eq!(reused["spec"]["clusterIP"], ip);
    for address in [
        "10.43.0.0",
        "10.43.0.1",
        "10.43.255.255",
        "192.168.1.2",
        "::1",
    ] {
        let mut v = service("invalid");
        v["spec"]["clusterIP"] = json!(address);
        assert_eq!(s.json(s.admin(), "POST", path, v).await.0, 422);
    }
    let mut headless = service("headless");
    headless["spec"]["clusterIP"] = json!("None");
    assert_eq!(s.json(s.admin(), "POST", path, headless).await.0, 201);
}

#[tokio::test]
async fn immutable_configmap_and_secret_data_are_enforced_for_patch() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    for (plural, kind) in [("configmaps", "ConfigMap"), ("secrets", "Secret")] {
        let path = format!("/api/v1/namespaces/team-a/{plural}");
        let value = json!({"apiVersion":"v1","kind":kind,"metadata":{"name":"fixed"},"immutable":true,"data":{"value":"b25l"}});
        let (code, original) = s.json(s.admin(), "POST", &path, value).await;
        assert_eq!(code, 201, "{original}");
        for patch in [json!({"data":{"value":"dHdv"}}), json!({"immutable":false})] {
            assert_eq!(
                s.patch(
                    s.admin(),
                    &format!("{path}/fixed"),
                    "application/merge-patch+json",
                    patch
                )
                .await
                .0,
                422
            );
        }
        assert_eq!(
            s.json(s.admin(), "GET", &format!("{path}/fixed"), json!({}))
                .await
                .1,
            original
        );
    }
}

#[tokio::test]
async fn scheduler_binding_uses_a_distinct_permission_and_one_cas_winner() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let pods = "/api/v1/namespaces/team-a/pods";
    let (_, p) = s.json(s.admin(), "POST", pods, pod("web")).await;
    for node in ["worker-a", "worker-b"] {
        assert_eq!(
            s.json(
                s.admin(),
                "POST",
                "/api/v1/nodes",
                json!({"apiVersion":"v1","kind":"Node","metadata":{"name":node}})
            )
            .await
            .0,
            201
        );
    }
    let base = "/apis/rbac.authorization.k8s.io/v1/namespaces/team-a";
    let role = json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"scheduler"},"rules":[{"apiGroups":[""],"resources":["pods/binding"],"verbs":["create"]}]});
    let binding = json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"scheduler"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"scheduler"},"subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"User","name":"scheduler"}]});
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
    let cert = s.pki.issue_client("scheduler", None).unwrap();
    let client = || s.pki.client_config(Some(&cert)).unwrap();
    let named = format!("{pods}/web");
    let endpoint = format!("{named}/binding");
    assert_eq!(s.json(client(), "PUT", &named, p.clone()).await.0, 403);
    let request = |node: &str| json!({"apiVersion":"v1","kind":"Binding","metadata":{"name":"web","uid":p["metadata"]["uid"]},"target":{"kind":"Node","name":node}});
    assert_eq!(
        s.json(client(), "POST", &endpoint, request("missing"))
            .await
            .0,
        404
    );
    let (a, b) = tokio::join!(
        s.json(client(), "POST", &endpoint, request("worker-a")),
        s.json(client(), "POST", &endpoint, request("worker-b"))
    );
    assert!(matches!((a.0, b.0), (201, 409) | (409, 201)), "{a:?} {b:?}");
    let (_, bound) = s.json(s.admin(), "GET", &named, json!({})).await;
    assert_eq!(
        bound["spec"]["nodeName"],
        if a.0 == 201 { "worker-a" } else { "worker-b" }
    );
    assert_eq!(bound["metadata"]["uid"], p["metadata"]["uid"]);
    assert_eq!(
        s.json(client(), "POST", &endpoint, request("worker-a"))
            .await
            .0,
        409
    );
}

/// KP-22: the API is its own local-path provisioner, so a claim binds at the
/// write that creates it and a Pod mounting it is admitted.
#[tokio::test]
async fn local_path_claim_binds_provisions_and_mounts() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let (code, class) = s
        .json(
            s.admin(),
            "GET",
            "/apis/storage.k8s.io/v1/storageclasses/local-path",
            json!({}),
        )
        .await;
    assert_eq!(code, 200, "{class}");
    assert_eq!(
        class.pointer("/metadata/annotations/storageclass.kubernetes.io~1is-default-class"),
        Some(&json!("true"))
    );
    let claim = |name: &str| json!({"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{"name":name},"spec":{"accessModes":["ReadWriteOnce"],"storageClassName":"local-path","resources":{"requests":{"storage":"1Gi"}}}});
    let (code, bound) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/team-a/persistentvolumeclaims",
            claim("web-data"),
        )
        .await;
    assert_eq!(code, 201, "{bound}");
    assert_eq!(bound["status"]["phase"], "Bound");
    assert_eq!(bound["status"]["capacity"]["storage"], "1073741824");
    let volume_name = bound["spec"]["volumeName"].as_str().unwrap().to_owned();
    let (code, volume) = s
        .json(
            s.admin(),
            "GET",
            &format!("/api/v1/persistentvolumes/{volume_name}"),
            json!({}),
        )
        .await;
    assert_eq!(code, 200, "{volume}");
    assert_eq!(
        volume["spec"]["local"]["path"],
        "/var/lib/hedronetes/local-path/team-a_web-data"
    );
    assert_eq!(volume["spec"]["claimRef"]["uid"], bound["metadata"]["uid"]);
    assert_eq!(volume["spec"]["capacity"]["storage"], "1073741824");
    // A Pod that mounts the claim is admitted, and the update cannot re-point
    // a bound claim at another volume.
    let (code, pod) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/team-a/pods",
            json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"writer"},"spec":{
                "securityContext":{"runAsNonRoot":true,"runAsUser":65534,"seccompProfile":{"type":"RuntimeDefault"}},
                "volumes":[{"name":"data","persistentVolumeClaim":{"claimName":"web-data"}}],
                "containers":[{"name":"writer","image":"example.invalid/writer:v1","volumeMounts":[{"name":"data","mountPath":"/var/data"}],"securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}}),
        )
        .await;
    assert_eq!(code, 201, "{pod}");
    let mut repointed = bound.clone();
    repointed["spec"]["volumeName"] = json!("other-volume");
    assert_eq!(
        s.json(
            s.admin(),
            "PUT",
            &format!(
                "/api/v1/namespaces/team-a/persistentvolumeclaims/{}",
                bound["metadata"]["name"].as_str().unwrap()
            ),
            repointed
        )
        .await
        .0,
        422
    );
    // A claim whose class names another provisioner stays Pending: this API
    // only provisions what it can actually hand out.
    let (code, other) = s
        .json(
            s.admin(),
            "POST",
            "/apis/storage.k8s.io/v1/storageclasses",
            json!({"apiVersion":"storage.k8s.io/v1","kind":"StorageClass","metadata":{"name":"nfs"},"provisioner":"example.com/nfs"}),
        )
        .await;
    assert_eq!(code, 201, "{other}");
    let mut unclaimed = claim("unclaimed");
    unclaimed["spec"]["storageClassName"] = json!("nfs");
    let (code, pending) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/team-a/persistentvolumeclaims",
            unclaimed,
        )
        .await;
    assert_eq!(code, 201, "{pending}");
    assert_eq!(pending["status"]["phase"], "Pending");
    assert!(pending["spec"]["volumeName"].is_null(), "{pending}");
}

/// Omitted and null storageClassName resolve to the seeded default local-path.
///
/// # Panics
/// Panics when absent or null claims fail to bind through local-path.
#[tokio::test]
async fn default_storage_class_binds_absent_and_null_claims() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("team-default").await;
    for (name, storage_class) in [("omitted", None), ("null", Some(Value::Null))] {
        let mut spec =
            json!({"accessModes":["ReadWriteOnce"],"resources":{"requests":{"storage":"1Gi"}}});
        if let Some(value) = storage_class {
            spec = json!({"accessModes":["ReadWriteOnce"],"storageClassName":value,"resources":{"requests":{"storage":"1Gi"}}});
        }
        let claim = json!({"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{"name":name},"spec":spec});
        let (code, bound) = s
            .json(
                s.admin(),
                "POST",
                "/api/v1/namespaces/team-default/persistentvolumeclaims",
                claim,
            )
            .await;
        assert_eq!(code, 201, "{name}: {bound}");
        assert_eq!(
            bound.pointer("/status/phase").and_then(Value::as_str),
            Some("Bound")
        );
        assert_eq!(
            bound
                .pointer("/spec/storageClassName")
                .and_then(Value::as_str),
            Some("local-path")
        );
        assert!(bound
            .pointer("/spec/volumeName")
            .and_then(Value::as_str)
            .is_some());
    }
}

/// Explicit empty storageClassName opts out of default local-path resolution.
///
/// # Panics
/// Panics when an empty class falls back to the default StorageClass.
#[tokio::test]
async fn empty_storage_class_does_not_bind_default_class() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let s = Server::start(dir.path()).await;
    s.namespace("team-empty").await;
    let claim = json!({"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{"name":"opted-out"},"spec":{"accessModes":["ReadWriteOnce"],"storageClassName":"","resources":{"requests":{"storage":"1Gi"}}}});
    let (code, pending) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/team-empty/persistentvolumeclaims",
            claim,
        )
        .await;
    assert_eq!(code, 201, "{pending}");
    assert_eq!(
        pending.pointer("/status/phase").and_then(Value::as_str),
        Some("Pending")
    );
    assert_eq!(
        pending
            .pointer("/spec/storageClassName")
            .and_then(Value::as_str),
        Some("")
    );
    assert!(pending
        .pointer("/spec/volumeName")
        .is_none_or(Value::is_null));
}

const RC_BASE: &str = "/apis/node.k8s.io/v1/runtimeclasses";

fn at<'a>(value: &'a Value, path: &[&str]) -> &'a Value {
    static NULL: Value = Value::Null;
    path.iter()
        .fold(value, |current, key| current.get(*key).unwrap_or(&NULL))
}

fn runtime_class(name: &str, handler: &str) -> Value {
    json!({
        "apiVersion": "node.k8s.io/v1",
        "kind": "RuntimeClass",
        "metadata": {"name": name},
        "handler": handler
    })
}

fn with_rc_field(mut value: Value, field: &str, replacement: Value) -> Value {
    if let Some(map) = value.as_object_mut() {
        map.insert(field.into(), replacement);
    }
    value
}

fn with_rc_metadata(mut value: Value, key: &str, replacement: Value) -> Value {
    if let Some(meta) = value.get_mut("metadata").and_then(Value::as_object_mut) {
        meta.insert(key.into(), replacement);
    }
    value
}

async fn rc_create(s: &Server, value: Value) -> (u16, Value) {
    s.json(s.admin(), "POST", RC_BASE, value).await
}

/// # Panics
/// Panics when the node API group or version is missing from discovery.
fn assert_node_group_discovery(apis: &Value, group: &Value) {
    assert!(
        at(apis, &["groups"]).as_array().is_some_and(|groups| {
            groups.iter().any(|g| {
                at(g, &["name"]) == "node.k8s.io"
                    && at(g, &["preferredVersion", "groupVersion"]) == "node.k8s.io/v1"
            })
        }),
        "{apis}"
    );
    assert_eq!(at(group, &["kind"]), "APIGroup", "{group}");
    assert_eq!(
        at(group, &["versions"]),
        &json!([{"groupVersion":"node.k8s.io/v1","version":"v1"}]),
        "{group}"
    );
}

/// # Panics
/// Panics when the runtimeclasses resource entry or its verbs are wrong.
fn assert_runtimeclass_resource(resources: &Value) {
    let entries = at(resources, &["resources"])
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let entry = entries
        .iter()
        .find(|r| at(r, &["name"]) == "runtimeclasses");
    assert!(entry.is_some(), "{resources}");
    let entry = entry.unwrap_or(&Value::Null);
    assert_eq!(at(entry, &["namespaced"]), &json!(false), "{entry}");
    assert_eq!(at(entry, &["kind"]), "RuntimeClass", "{entry}");
    for verb in [
        "get", "list", "watch", "create", "update", "patch", "delete",
    ] {
        assert!(
            at(entry, &["verbs"])
                .as_array()
                .is_some_and(|verbs| verbs.contains(&json!(verb))),
            "{verb}: {entry}"
        );
    }
    assert!(
        !entries
            .iter()
            .any(|r| at(r, &["name"]) == "runtimeclasses/status"),
        "status subresource must not be advertised"
    );
}

#[tokio::test]
/// # Panics
/// Panics when discovery endpoints do not advertise node.k8s.io/v1 RuntimeClass.
async fn runtimeclass_discovery_advertises_node_group() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let (code, apis) = s.json(s.admin(), "GET", "/apis", json!({})).await;
    assert_eq!(code, 200, "{apis}");
    let (code, group) = s
        .json(s.admin(), "GET", "/apis/node.k8s.io", json!({}))
        .await;
    assert_eq!(code, 200, "{group}");
    let (code, resources) = s
        .json(s.admin(), "GET", "/apis/node.k8s.io/v1", json!({}))
        .await;
    assert_eq!(code, 200, "{resources}");
    assert_node_group_discovery(&apis, &group);
    assert_runtimeclass_resource(&resources);
}

#[tokio::test]
/// # Panics
/// Panics when RuntimeClass create, get or list behaves incorrectly.
async fn runtimeclass_crud_roundtrip_and_list() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let value = json!({
        "apiVersion": "node.k8s.io/v1",
        "kind": "RuntimeClass",
        "metadata": {"name": "kata-clh", "labels": {"runtime": "kata"}},
        "handler": "kata-clh",
        "scheduling": {
            "nodeSelector": {"runtime": "kata"},
            "tolerations": [{"key": "dedicated", "operator": "Equal", "value": "lab", "effect": "NoSchedule"}]
        }
    });
    let (code, created) = rc_create(&s, value.clone()).await;
    assert_eq!(code, 201, "{created}");
    assert_eq!(at(&created, &["kind"]), "RuntimeClass");
    assert_eq!(at(&created, &["handler"]), "kata-clh");
    assert_eq!(at(&created, &["scheduling"]), at(&value, &["scheduling"]));
    let (code, got) = s
        .json(s.admin(), "GET", &format!("{RC_BASE}/kata-clh"), json!({}))
        .await;
    assert_eq!(code, 200, "{got}");
    assert_eq!(got, created);
    let (code, list) = s
        .json(
            s.admin(),
            "GET",
            &format!("{RC_BASE}?labelSelector=runtime%3Dkata"),
            json!({}),
        )
        .await;
    assert_eq!(code, 200, "{list}");
    assert_eq!(at(&list, &["kind"]), "RuntimeClassList");
    assert_eq!(
        at(&list, &["items"])
            .as_array()
            .and_then(|a| a.first())
            .map(|item| at(item, &["metadata", "name"])),
        Some(&json!("kata-clh"))
    );
}

#[tokio::test]
/// # Panics
/// Panics when deleting a RuntimeClass leaves the object readable.
async fn runtimeclass_delete_removes_object() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let (code, created) = rc_create(&s, runtime_class("deleted", "kata-clh")).await;
    assert_eq!(code, 201, "{created}");
    let path = format!("{RC_BASE}/deleted");
    let (code, deleted) = s.json(s.admin(), "DELETE", &path, json!({})).await;
    assert_eq!(code, 200, "{deleted}");
    let (code, missing) = s.json(s.admin(), "GET", &path, json!({})).await;
    assert_eq!(code, 404, "{missing}");
}

#[tokio::test]
/// # Panics
/// Panics when a RuntimeClass watch misses its initial ADDED event or BOOKMARK.
async fn runtimeclass_watch_emits_initial_event_and_bookmark() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let (code, created) = rc_create(&s, runtime_class("watched", "kata-clh")).await;
    assert_eq!(code, 201, "{created}");
    let (_, list) = s.json(s.admin(), "GET", RC_BASE, json!({})).await;
    let rv = at(&list, &["metadata", "resourceVersion"])
        .as_str()
        .unwrap_or("");
    let response = s
        .raw(
            s.admin(),
            "GET",
            &format!("{RC_BASE}?watch=true&sendInitialEvents=true&resourceVersionMatch=NotOlderThan&resourceVersion={rv}&allowWatchBookmarks=true&timeoutSeconds=1"),
            json!({}),
            &[],
        )
        .await;
    assert_eq!(response.status(), 200, "watch status");
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let events: Vec<Value> = String::from_utf8_lossy(&bytes)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap_or(Value::Null))
        .collect();
    assert_eq!(events.len(), 2, "initial event and bookmark");
    let first = events.first().unwrap_or(&Value::Null);
    assert_eq!(at(first, &["type"]), "ADDED");
    assert_eq!(at(first, &["object"]), &created);
    let second = events.get(1).unwrap_or(&Value::Null);
    assert_eq!(at(second, &["type"]), "BOOKMARK");
}

#[tokio::test]
/// # Panics
/// Panics when a RuntimeClass handler update is accepted or metadata update fails.
async fn runtimeclass_handler_is_immutable_on_update() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let (code, created) = rc_create(&s, runtime_class("immutable", "kata-clh")).await;
    assert_eq!(code, 201, "{created}");
    let updated = with_rc_metadata(created.clone(), "labels", json!({"tier": "microvm"}));
    let (code, saved) = s
        .json(s.admin(), "PUT", &format!("{RC_BASE}/immutable"), updated)
        .await;
    assert_eq!(code, 200, "{saved}");
    assert_eq!(at(&saved, &["handler"]), "kata-clh");
    assert_eq!(at(&saved, &["metadata", "labels", "tier"]), "microvm");
    let changed = with_rc_field(saved.clone(), "handler", json!("changed"));
    let (code, refused) = s
        .json(s.admin(), "PUT", &format!("{RC_BASE}/immutable"), changed)
        .await;
    assert_eq!(code, 422, "{refused}");
    assert_eq!(at(&refused, &["reason"]), "Invalid");
    assert!(at(&refused, &["message"])
        .as_str()
        .is_some_and(|m| m.contains("handler")));
    let (_, got) = s
        .json(s.admin(), "GET", &format!("{RC_BASE}/immutable"), json!({}))
        .await;
    assert_eq!(at(&got, &["handler"]), "kata-clh");
}

/// # Panics
/// Panics when a rejected RuntimeClass does not return 422 Invalid.
async fn assert_rc_rejected(s: &Server, name: &str, value: Value) {
    let (code, failure) = rc_create(s, value).await;
    assert_eq!(code, 422, "{name}: {failure}");
    assert_eq!(at(&failure, &["reason"]), "Invalid", "{name}: {failure}");
}

#[tokio::test]
/// # Panics
/// Panics when a missing or invalid RuntimeClass handler is persisted.
async fn runtimeclass_rejects_missing_and_invalid_handlers() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let no_handler = json!({
        "apiVersion": "node.k8s.io/v1",
        "kind": "RuntimeClass",
        "metadata": {"name": "missing-handler"}
    });
    assert_rc_rejected(&s, "missing", no_handler).await;
    for (i, handler) in [
        "",
        "Upper",
        "under_score",
        "dot.name",
        "-leading",
        "trailing-",
    ]
    .into_iter()
    .enumerate()
    {
        let value = runtime_class(&format!("bad-handler-{i}"), handler);
        assert_rc_rejected(&s, handler, value).await;
    }
    let long = "a".repeat(64);
    let value = runtime_class("bad-handler-long", &long);
    assert_rc_rejected(&s, "long", value).await;
}

#[tokio::test]
/// # Panics
/// Panics when non-empty RuntimeClass overhead is accepted.
async fn runtimeclass_rejects_overhead() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    for (i, overhead) in [
        json!({}),
        json!({"podFixed": {}}),
        json!({"podFixed": {"cpu": "100m"}}),
        json!({"podFixed": {"memory": "64Mi"}}),
    ]
    .into_iter()
    .enumerate()
    {
        let value = with_rc_field(
            runtime_class(&format!("bad-overhead-{i}"), "kata-clh"),
            "overhead",
            overhead,
        );
        assert_rc_rejected(&s, "overhead", value).await;
    }
}

fn invalid_scheduling_cases() -> Vec<Value> {
    vec![
        json!({"nodeSelector": {"not a valid key!!!": "nope"}}),
        json!({"nodeSelector": {"valid": "bad value"}}),
        json!({"nodeSelector": {"valid": 1}}),
        json!({"nodeSelector": []}),
        json!({"tolerations": {}}),
        json!({"tolerations": [{"key": "not a valid key!!!", "operator": "Exists"}]}),
        json!({"tolerations": [{"key": "", "operator": "Equal"}]}),
        json!({"tolerations": [{}]}),
        json!({"tolerations": [{"key": "valid", "operator": "Exists", "value": "x"}]}),
        json!({"tolerations": [{"key": "valid", "operator": "Bogus"}]}),
        json!({"tolerations": [{"key": "valid", "operator": "Exists", "effect": "Always"}]}),
        json!({"tolerations": [{"key": "valid", "operator": "Equal", "tolerationSeconds": 5, "effect": "NoSchedule"}]}),
        json!({"tolerations": [
            {"key": "valid", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 5},
            {"key": "valid", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 10}
        ]}),
    ]
}

#[tokio::test]
/// # Panics
/// Panics when invalid RuntimeClass scheduling is accepted.
async fn runtimeclass_rejects_invalid_scheduling() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    for (i, scheduling) in invalid_scheduling_cases().into_iter().enumerate() {
        let value = with_rc_field(
            runtime_class(&format!("bad-scheduling-{i}"), "kata-clh"),
            "scheduling",
            scheduling,
        );
        assert_rc_rejected(&s, "scheduling", value).await;
    }
}

#[tokio::test]
/// # Panics
/// Panics when valid RuntimeClass scheduling is rejected.
async fn runtimeclass_accepts_valid_scheduling() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    for (i, scheduling) in [
        json!({}),
        json!({"nodeSelector": {}}),
        json!({"nodeSelector": {"runtime": "kata", "example.com/Name_1": ""}}),
        json!({"tolerations": []}),
        json!({"tolerations": [{"operator": "Exists"}]}),
        json!({"tolerations": [{"key": "valid", "value": "yes", "effect": "NoSchedule"}]}),
        json!({"tolerations": [
            {"key": "valid", "operator": "Equal", "value": "", "effect": "NoExecute", "tolerationSeconds": 5},
            {"key": "other", "operator": "Exists", "effect": "PreferNoSchedule"}
        ]}),
    ]
    .into_iter()
    .enumerate()
    {
        let value = with_rc_field(
            runtime_class(&format!("good-scheduling-{i}"), "kata-clh"),
            "scheduling",
            scheduling,
        );
        let (code, created) = rc_create(&s, value).await;
        assert_eq!(code, 201, "{created}");
        assert_eq!(at(&created, &["handler"]), "kata-clh");
    }
}

#[tokio::test]
/// # Panics
/// Panics when server-side apply fails to create or reapply a RuntimeClass.
async fn runtimeclass_ssa_create_and_reapply() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let path = format!("{RC_BASE}/applied?fieldManager=rc-test");
    let apply = "application/apply-patch+json";
    let value = json!({
        "apiVersion": "node.k8s.io/v1",
        "kind": "RuntimeClass",
        "metadata": {"name": "applied", "labels": {"app": "web"}},
        "handler": "kata-clh",
        "scheduling": {"nodeSelector": {"runtime": "kata"}}
    });
    let (code, owned) = s.patch(s.admin(), &path, apply, value).await;
    assert_eq!(code, 201, "{owned}");
    assert_eq!(
        at(&owned, &["metadata", "managedFields"])
            .as_array()
            .and_then(|a| a.first())
            .map(|e| at(e, &["manager"])),
        Some(&json!("rc-test"))
    );
    assert_eq!(at(&owned, &["handler"]), "kata-clh");
    let reapply = json!({
        "apiVersion": "node.k8s.io/v1",
        "kind": "RuntimeClass",
        "metadata": {"name": "applied"},
        "handler": "kata-clh",
        "scheduling": {"nodeSelector": {"runtime": "kata"}}
    });
    let (code, saved) = s.patch(s.admin(), &path, apply, reapply).await;
    assert_eq!(code, 200, "{saved}");
    assert_eq!(at(&saved, &["handler"]), "kata-clh");
}

#[tokio::test]
/// # Panics
/// Panics when metadata merge or strategic patch fails on a RuntimeClass.
async fn runtimeclass_patch_modes_update_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let (code, created) = rc_create(&s, runtime_class("patched", "kata-clh")).await;
    assert_eq!(code, 201, "{created}");
    let path = format!("{RC_BASE}/patched");
    let (code, merged) = s
        .patch(
            s.admin(),
            &path,
            "application/merge-patch+json",
            json!({"metadata":{"labels":{"tier":"microvm"}}}),
        )
        .await;
    assert_eq!(code, 200, "{merged}");
    assert_eq!(at(&merged, &["metadata", "labels", "tier"]), "microvm");
    let (code, strategic) = s
        .patch(
            s.admin(),
            &path,
            "application/strategic-merge-patch+json",
            json!({"metadata":{"labels":{"owner":"platform"}}}),
        )
        .await;
    assert_eq!(code, 200, "{strategic}");
    assert_eq!(at(&strategic, &["metadata", "labels", "owner"]), "platform");
    assert_eq!(at(&strategic, &["handler"]), "kata-clh");
}

#[tokio::test]
/// # Panics
/// Panics when a patch mode bypasses handler immutability or validation.
async fn runtimeclass_patch_modes_keep_handler_immutable() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let (code, created) = rc_create(&s, runtime_class("guarded", "kata-clh")).await;
    assert_eq!(code, 201, "{created}");
    let path = format!("{RC_BASE}/guarded");
    for content_type in [
        "application/merge-patch+json",
        "application/strategic-merge-patch+json",
    ] {
        let (code, failure) = s
            .patch(s.admin(), &path, content_type, json!({"handler":"changed"}))
            .await;
        assert_eq!(code, 422, "{content_type}: {failure}");
        assert_eq!(at(&failure, &["reason"]), "Invalid", "{failure}");
    }
    let applied = json!({
        "apiVersion": "node.k8s.io/v1",
        "kind": "RuntimeClass",
        "metadata": {"name": "guarded"},
        "handler": "bad_handler"
    });
    let (code, failure) = s
        .patch(
            s.admin(),
            &format!("{path}?fieldManager=rc-test"),
            "application/apply-patch+json",
            applied,
        )
        .await;
    assert_eq!(code, 422, "{failure}");
    let (_, got) = s.json(s.admin(), "GET", &path, json!({})).await;
    assert_eq!(at(&got, &["handler"]), "kata-clh");
}

fn protobuf_runtimeclass() -> Option<Vec<u8>> {
    let pool =
        DescriptorPool::decode(include_bytes!("../proto/kubernetes-v1.34.bin").as_ref()).ok()?;
    let mut metadata = DynamicMessage::new(
        pool.get_message_by_name("k8s.io.apimachinery.pkg.apis.meta.v1.ObjectMeta")?,
    );
    metadata.set_field_by_name("name", Pb::String("protobuf-class".into()));
    let mut object =
        DynamicMessage::new(pool.get_message_by_name("k8s.io.api.node.v1.RuntimeClass")?);
    object.set_field_by_name("handler", Pb::String("kata-clh".into()));
    object.set_field_by_name("metadata", Pb::Message(metadata));
    let mut type_meta =
        DynamicMessage::new(pool.get_message_by_name("k8s.io.apimachinery.pkg.runtime.TypeMeta")?);
    type_meta.set_field_by_name("apiVersion", Pb::String("node.k8s.io/v1".into()));
    type_meta.set_field_by_name("kind", Pb::String("RuntimeClass".into()));
    let mut envelope =
        DynamicMessage::new(pool.get_message_by_name("k8s.io.apimachinery.pkg.runtime.Unknown")?);
    envelope.set_field_by_name("typeMeta", Pb::Message(type_meta));
    envelope.set_field_by_name("raw", Pb::Bytes(object.encode_to_vec().into()));
    let mut wire = b"k8s\0".to_vec();
    wire.extend(envelope.encode_to_vec());
    Some(wire)
}

#[tokio::test]
/// # Panics
/// Panics when a RuntimeClass protobuf request does not decode through node/v1.
async fn runtimeclass_protobuf_request_decodes_through_node_group() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let wire = protobuf_runtimeclass().unwrap();
    let response = s
        .raw_bytes(
            s.admin(),
            "POST",
            RC_BASE,
            wire,
            &[("Content-Type", "application/vnd.kubernetes.protobuf")],
        )
        .await;
    let code = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let created: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(code, 201, "{created}");
    assert_eq!(at(&created, &["apiVersion"]), "node.k8s.io/v1");
    assert_eq!(at(&created, &["kind"]), "RuntimeClass");
    assert_eq!(at(&created, &["handler"]), "kata-clh");
    assert_eq!(at(&created, &["metadata", "name"]), "protobuf-class");
}

fn pod_for_class(name: &str, class: &str, extra: Value) -> Value {
    let mut spec = json!({
        "runtimeClassName": class,
        "securityContext": {"runAsNonRoot": true, "runAsUser": 65534, "seccompProfile": {"type": "RuntimeDefault"}},
        "containers": [{
            "name": "web",
            "image": "example.invalid/web:v1",
            "securityContext": {"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}}
        }]
    });
    if let (Some(spec), Value::Object(extra)) = (spec.as_object_mut(), extra) {
        for (key, value) in extra {
            spec.insert(key, value);
        }
    }
    json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":name},"spec":spec})
}

/// # Panics
/// Panics when a RuntimeClass fixture cannot be created.
async fn class_with_scheduling(s: &Server, name: &str, scheduling: Value) -> Value {
    let mut class = runtime_class(name, "kata-clh");
    if let Some(map) = class.as_object_mut() {
        map.insert("scheduling".into(), scheduling);
    }
    let (code, created) = rc_create(s, class).await;
    assert_eq!(code, 201, "{created}");
    created
}

fn dedicated_toleration() -> Value {
    json!({"key": "dedicated", "operator": "Equal", "value": "lab", "effect": "NoSchedule"})
}

#[tokio::test]
/// # Panics
/// Panics when Pod RuntimeClass admission does not merge nodeSelector and deduped tolerations.
async fn pod_runtimeclass_merges_scheduling() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    class_with_scheduling(
        &s,
        "kata-clh",
        json!({
            "nodeSelector": {"runtime": "kata", "pool": "lab"},
            "tolerations": [dedicated_toleration()]
        }),
    )
    .await;
    let pod = pod_for_class(
        "merged",
        "kata-clh",
        json!({
            "nodeSelector": {"pool": "lab", "zone": "a"},
            "tolerations": [dedicated_toleration(), {"key": "existing", "operator": "Exists"}]
        }),
    );
    let (code, created) = s
        .json(s.admin(), "POST", "/api/v1/namespaces/team-a/pods", pod)
        .await;
    assert_eq!(code, 201, "{created}");
    assert_eq!(
        at(&created, &["spec", "nodeSelector"]),
        &json!({"runtime": "kata", "pool": "lab", "zone": "a"})
    );
    let tolerations = at(&created, &["spec", "tolerations"]);
    assert_eq!(tolerations.as_array().map(Vec::len), Some(2));
    assert!(tolerations
        .as_array()
        .is_some_and(|list| list.contains(&dedicated_toleration())));
}

#[tokio::test]
/// # Panics
/// Panics when missing or invalid RuntimeClass values are not refused.
async fn pod_runtimeclass_rejects_missing_and_invalid() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    class_with_scheduling(&s, "kata-clh", json!({})).await;
    let path = "/api/v1/namespaces/team-a/pods";
    let (code, missing) = s
        .json(
            s.admin(),
            "POST",
            path,
            pod_for_class("missing", "missing", json!({})),
        )
        .await;
    assert_eq!(code, 403, "{missing}");
    assert!(at(&missing, &["message"])
        .as_str()
        .is_some_and(|message| message.contains("RuntimeClass \"missing\" not found")));
    for invalid in ["", "Upper", "bad_name"] {
        let (code, failure) = s
            .json(
                s.admin(),
                "POST",
                path,
                pod_for_class("invalid", invalid, json!({})),
            )
            .await;
        assert_eq!(code, 422, "{invalid}: {failure}");
    }
}

#[tokio::test]
/// # Panics
/// Panics when a conflicting pod nodeSelector is admitted or reports the wrong error.
async fn pod_runtimeclass_rejects_selector_conflict() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    class_with_scheduling(
        &s,
        "kata-clh",
        json!({"nodeSelector": {"runtime": "kata", "pool": "lab"}}),
    )
    .await;
    let path = "/api/v1/namespaces/team-a/pods";
    let (code, conflict) = s
        .json(
            s.admin(),
            "POST",
            path,
            pod_for_class(
                "conflict",
                "kata-clh",
                json!({"nodeSelector": {"pool": "other"}}),
            ),
        )
        .await;
    assert_eq!(code, 403, "{conflict}");
    assert_eq!(
        at(&conflict, &["message"]),
        "conflict: runtimeClass.scheduling.nodeSelector[pool] = lab; pod.spec.nodeSelector[pool] = other"
    );
}

#[tokio::test]
/// # Panics
/// Panics when Pod SSA create/reapply with RuntimeClass is not idempotent.
async fn pod_runtimeclass_ssa_create_and_reapply_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    class_with_scheduling(
        &s,
        "kata-clh",
        json!({"nodeSelector": {"runtime": "kata"}, "tolerations": [dedicated_toleration()]}),
    )
    .await;
    let path = "/api/v1/namespaces/team-a/pods/ssa?fieldManager=pod-test";
    let apply = "application/apply-patch+json";
    let pod = pod_for_class("ssa", "kata-clh", json!({}));
    let (code, created) = s.patch(s.admin(), path, apply, pod.clone()).await;
    assert_eq!(code, 201, "{created}");
    assert_eq!(at(&created, &["spec", "nodeSelector", "runtime"]), "kata");
    assert_eq!(
        at(&created, &["spec", "tolerations"])
            .as_array()
            .map(Vec::len),
        Some(1)
    );
    let (code, applied) = s.patch(s.admin(), path, apply, pod).await;
    assert_eq!(code, 200, "{applied}");
    assert_eq!(at(&applied, &["spec", "runtimeClassName"]), "kata-clh");
    assert_eq!(at(&applied, &["spec", "nodeSelector", "runtime"]), "kata");
    assert_eq!(
        at(&applied, &["spec", "tolerations"])
            .as_array()
            .map(Vec::len),
        Some(1)
    );
}

#[tokio::test]
/// # Panics
/// Panics when an image-only Pod update is blocked after its RuntimeClass is deleted.
async fn pod_image_update_after_runtimeclass_deleted_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    class_with_scheduling(&s, "kata-clh", json!({"nodeSelector": {"runtime": "kata"}})).await;
    let pod_path = "/api/v1/namespaces/team-a/pods";
    let (code, created) = s
        .json(
            s.admin(),
            "POST",
            pod_path,
            pod_for_class("web", "kata-clh", json!({})),
        )
        .await;
    assert_eq!(code, 201, "{created}");
    let (code, _) = s
        .json(
            s.admin(),
            "DELETE",
            &format!("{RC_BASE}/kata-clh"),
            json!({}),
        )
        .await;
    assert_eq!(code, 200);
    let path = format!("{pod_path}/web");
    let (code, updated) = s
        .patch(
            s.admin(),
            &path,
            "application/json-patch+json",
            json!([{"op":"replace","path":"/spec/containers/0/image","value":"example.invalid/web:v2"}]),
        )
        .await;
    assert_eq!(code, 200, "{updated}");
    assert_eq!(
        at(&updated, &["spec", "containers"])
            .as_array()
            .and_then(|list| list.first())
            .map(|c| at(c, &["image"])),
        Some(&json!("example.invalid/web:v2"))
    );
}

fn workload_template(kind: &str, name: &str, template_spec: &Value) -> Value {
    json!({
        "apiVersion": "apps/v1",
        "kind": if kind == "deployments" { "Deployment" } else { "ReplicaSet" },
        "metadata": {"name": name},
        "spec": {
            "selector": {"matchLabels": {"app": "web"}},
            "template": {"metadata": {"labels": {"app": "web"}}, "spec": template_spec}
        }
    })
}

fn template_spec(runtime_class: &str, node_selector: &Value) -> Value {
    json!({
        "runtimeClassName": runtime_class,
        "nodeSelector": node_selector,
        "securityContext": {"runAsNonRoot": true, "runAsUser": 65534, "seccompProfile": {"type": "RuntimeDefault"}},
        "containers": [{
            "name": "web",
            "image": "example.invalid/web:v1",
            "securityContext": {"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}}
        }]
    })
}

fn with_template_name(mut value: Value, name: &str) -> Value {
    if let Some(meta) = value.get_mut("metadata").and_then(Value::as_object_mut) {
        meta.insert("name".into(), json!(name));
    }
    value
}

#[tokio::test]
/// # Panics
/// Panics when a valid workload RuntimeClass template is rejected or mutated.
async fn workload_templates_persist_runtimeclass_unmutated() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    class_with_scheduling(
        &s,
        "kata-clh",
        json!({"nodeSelector": {"runtime": "kata", "pool": "lab"}, "tolerations": [dedicated_toleration()]}),
    )
    .await;
    for kind in ["deployments", "replicasets"] {
        let value = workload_template(
            kind,
            "web",
            &template_spec("kata-clh", &json!({"zone": "a"})),
        );
        let path = format!("/apis/apps/v1/namespaces/team-a/{kind}");
        let (code, created) = s.json(s.admin(), "POST", &path, value).await;
        assert_eq!(code, 201, "{kind}: {created}");
        let spec = at(&created, &["spec", "template", "spec"]);
        assert_eq!(at(spec, &["nodeSelector"]), &json!({"zone": "a"}));
        assert!(at(spec, &["tolerations"]).is_null());
        assert_eq!(at(spec, &["runtimeClassName"]), "kata-clh");
    }
}

#[tokio::test]
/// # Panics
/// Panics when workload RuntimeClass templates allow missing classes or selector conflicts.
async fn workload_templates_reject_missing_and_conflicting_runtimeclass() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    class_with_scheduling(
        &s,
        "kata-clh",
        json!({"nodeSelector": {"runtime": "kata", "pool": "lab"}}),
    )
    .await;
    for kind in ["deployments", "replicasets"] {
        let path = format!("/apis/apps/v1/namespaces/team-a/{kind}");
        for (label, class, selector, expected) in [
            ("missing", "missing", json!({}), 403),
            ("conflict", "kata-clh", json!({"pool": "other"}), 403),
        ] {
            let value = workload_template(kind, label, &template_spec(class, &selector));
            let (code, failure) = s
                .json(s.admin(), "POST", &path, with_template_name(value, label))
                .await;
            assert_eq!(code, expected, "{kind} {label}: {failure}");
        }
    }
}
