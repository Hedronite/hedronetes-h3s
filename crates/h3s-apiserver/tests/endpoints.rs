mod common;
use common::Server;
use h3s_controllers::{
    endpoint_gc_once, endpoints_once, mirror_endpoints_once, ENDPOINT_CONTROLLER_ID,
};
use kube::Client;
use serde_json::{json, Value};
const SLICES: &str = "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices";
const SERVICES: &str = "/api/v1/namespaces/default/services";
const PODS: &str = "/api/v1/namespaces/default/pods";
async fn client(s: &Server) -> Client {
    let identity = s.pki.issue_client(ENDPOINT_CONTROLLER_ID, None).unwrap();
    h3s_controllers::client_from_kubeconfig(&s.pki.kubeconfig(&s.endpoint(), &identity).unwrap())
        .await
        .unwrap()
}
async fn request(s: &Server, method: &str, path: &str, value: Value) -> Value {
    let (code, value) = s.json(s.admin(), method, path, value).await;
    assert!(matches!(code, 200 | 201), "{method} {path}: {code} {value}");
    value
}
async fn service(s: &Server) -> Value {
    request(s,"POST",SERVICES,json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"web"},"spec":{"selector":{"app":"web"},"ports":[{"name":"http","port":80,"targetPort":"http"}]}})).await
}
/// A Ready Pod with caller-chosen labels and a named container port.
async fn labelled_pod(s: &Server, name: &str, labels: Value, port: (&str, u16), ip: &str) -> Value {
    let (port_name, port_number) = port;
    let mut p = request(
        s,
        "POST",
        PODS,
        json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":name,"labels":labels},"spec":{"nodeName":"worker","automountServiceAccountToken":false,"enableServiceLinks":false,"dnsPolicy":"Default","securityContext":{"runAsNonRoot":true,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"web","image":"example.invalid/web:v1","ports":[{"name":port_name,"containerPort":port_number}],"securityContext":{"runAsUser":65534,"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}}),
    )
    .await;
    p["status"] = json!({"phase":"Running","podIP":ip,"podIPs":[{"ip":ip}],"conditions":[{"type":"Ready","status":"True"}]});
    request(s, "PUT", &format!("{PODS}/{name}/status"), p).await
}
async fn pod(s: &Server, name: &str, ip: &str, port: u16, ready: bool) -> Value {
    let mut p=request(s,"POST",PODS,json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":name,"labels":{"app":"web"}},"spec":{"nodeName":"worker","automountServiceAccountToken":false,"enableServiceLinks":false,"dnsPolicy":"Default","securityContext":{"runAsNonRoot":true,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"web","image":"example.invalid/web:v1","ports":[{"name":"http","containerPort":port}],"securityContext":{"runAsUser":65534,"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}})).await;
    p["status"] = json!({"phase":"Running","podIP":ip,"podIPs":[{"ip":ip}],"conditions":[{"type":"Ready","status":if ready {"True"} else {"False"}}]});
    request(s, "PUT", &format!("{PODS}/{name}/status"), p).await
}
async fn slices(s: &Server) -> Vec<Value> {
    request(s, "GET", SLICES, json!({}))
        .await
        .pointer("/items")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|slice| {
            slice.pointer("/metadata/name").and_then(Value::as_str) != Some("kubernetes")
        })
        .cloned()
        .collect()
}
async fn managed(s: &Server) -> Vec<Value> {
    slices(s)
        .await
        .into_iter()
        .filter(|s| {
            s["metadata"]["labels"]["endpointslice.kubernetes.io/managed-by"]
                == "endpointslice-controller.k8s.io"
        })
        .collect()
}
async fn tick(client: &Client) {
    endpoints_once(client.clone(), "default", "web")
        .await
        .unwrap();
    endpoint_gc_once(client.clone()).await.unwrap();
}
async fn remove(s: &Server, base: &str, object: &Value) {
    request(
        s,
        "DELETE",
        &format!("{base}/{}", object["metadata"]["name"].as_str().unwrap()),
        json!({"preconditions":{"uid":object["metadata"]["uid"]},"propagationPolicy":"Background"}),
    )
    .await;
}
#[tokio::test]
async fn endpoint_controller_tracks_real_api_selection_readiness_ports_restart_and_service_uid() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let mut svc = service(&s).await;
    let p1 = pod(&s, "one", "10.42.2.11", 8080, true).await;
    let mut p2 = pod(&s, "two", "10.42.2.12", 9090, false).await;
    // Another manager may share the Service label; it must remain untouched.
    let manual=request(&s,"POST",SLICES,json!({"apiVersion":"discovery.k8s.io/v1","kind":"EndpointSlice","metadata":{"name":"external-manager","labels":{"kubernetes.io/service-name":"web","endpointslice.kubernetes.io/managed-by":"example.invalid/other"}},"addressType":"IPv4","ports":[{"name":"http","port":7070}],"endpoints":[{"addresses":["10.42.2.99"]}]})).await;
    let c = client(&s).await;
    tick(&c).await;
    let first = managed(&s).await;
    assert_eq!(first.len(), 2);
    assert!(first
        .iter()
        .all(|e| e["metadata"]["ownerReferences"][0]["uid"] == svc["metadata"]["uid"]));
    let one = first
        .iter()
        .find(|e| e["ports"][0]["port"] == 8080)
        .unwrap();
    let two = first
        .iter()
        .find(|e| e["ports"][0]["port"] == 9090)
        .unwrap();
    assert_eq!(
        one["endpoints"][0]["targetRef"]["uid"],
        p1["metadata"]["uid"]
    );
    assert_eq!(one["endpoints"][0]["addresses"], json!(["10.42.2.11"]));
    assert_eq!(one["endpoints"][0]["conditions"]["ready"], true);
    assert_eq!(two["endpoints"][0]["conditions"]["ready"], false);
    tick(&c).await;
    assert_eq!(
        managed(&s).await,
        first,
        "unchanged pass must not churn resource versions"
    );
    p2["status"]["conditions"][0]["status"] = json!("True");
    p2 = request(&s, "PUT", &format!("{PODS}/two/status"), p2).await;
    tick(&c).await;
    let second = managed(&s).await;
    assert!(second
        .iter()
        .all(|e| e["endpoints"][0]["conditions"]["ready"] == true));
    assert_eq!(
        second
            .iter()
            .find(|e| e["ports"][0]["port"] == 8080)
            .unwrap()["metadata"]["resourceVersion"],
        one["metadata"]["resourceVersion"]
    );
    p2["metadata"]["labels"]["app"] = json!("other");
    request(&s, "PUT", &format!("{PODS}/two"), p2).await;
    tick(&c).await;
    let selected = managed(&s).await;
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0]["ports"][0]["port"], 8080);
    svc["spec"]["ports"][0]["targetPort"] = json!(8181);
    svc = request(&s, "PUT", &format!("{SERVICES}/web"), svc).await;
    tick(&c).await;
    let changed = managed(&s).await;
    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0]["ports"][0]["port"], 8181);
    let old_uid = changed[0]["metadata"]["uid"].clone();
    let s = s.restart(dir.path()).await;
    let c = client(&s).await;
    tick(&c).await;
    assert_eq!(managed(&s).await, changed);
    remove(&s, PODS, &p1).await;
    tick(&c).await;
    assert_eq!(managed(&s).await[0]["endpoints"], json!([]));
    remove(&s, SERVICES, &svc).await;
    let replacement = service(&s).await;
    assert_ne!(replacement["metadata"]["uid"], svc["metadata"]["uid"]);
    tick(&c).await;
    let replaced = managed(&s).await;
    assert_eq!(replaced.len(), 1);
    assert_ne!(replaced[0]["metadata"]["uid"], old_uid);
    assert_eq!(
        replaced[0]["metadata"]["ownerReferences"][0]["uid"],
        replacement["metadata"]["uid"]
    );
    remove(&s, SERVICES, &replacement).await;
    assert_eq!(endpoint_gc_once(c).await.unwrap(), 1);
    assert!(managed(&s).await.is_empty());
    assert_eq!(slices(&s).await, vec![manual]);
}
#[tokio::test]
async fn endpoint_controller_identity_cannot_mutate_inputs_or_read_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let svc = service(&s).await;
    let p = pod(&s, "one", "10.42.2.11", 8080, true).await;
    let identity = s.pki.issue_client(ENDPOINT_CONTROLLER_ID, None).unwrap();
    let http = s.pki.client_config(Some(&identity)).unwrap();
    for (method, path, body) in [
        ("GET", "/api/v1/namespaces/default/secrets", json!({})),
        (
            "PUT",
            "/api/v1/namespaces/default/services/web",
            svc.clone(),
        ),
        (
            "DELETE",
            "/api/v1/namespaces/default/services/web",
            json!({}),
        ),
        ("PUT", "/api/v1/namespaces/default/pods/one/status", p),
        (
            "POST",
            "/api/v1/nodes",
            json!({"apiVersion":"v1","kind":"Node","metadata":{"name":"forbidden"}}),
        ),
        (
            "POST",
            "/apis/rbac.authorization.k8s.io/v1/clusterroles",
            json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"forbidden"}}),
        ),
    ] {
        let (code, _) = s.json(http.clone(), method, path, body).await;
        assert_eq!(code, 403, "{method} {path}");
    }
    let c = client(&s).await;
    tick(&c).await;
    assert_eq!(managed(&s).await.len(), 1);
    // Removing the selector collects only our previously owned automatic slice.
    let mut svc = svc;
    svc["spec"]["selector"] = json!({});
    request(&s, "PUT", &format!("{SERVICES}/web"), svc).await;
    tick(&c).await;
    assert!(managed(&s).await.is_empty());
}
/// KP-21 live reproduction: the NodePort Service QA applied against the Ready
/// CoreDNS Pod produced no EndpointSlice at all.
/// The live path: the running controller watches Services, rather than being
/// called once by hand.
#[tokio::test]
async fn running_controller_publishes_a_slice_for_a_new_node_port_service() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let client = client(&s).await;
    let running = tokio::spawn(h3s_controllers::run_endpoint_controller(client));
    request(
        &s,
        "POST",
        SERVICES,
        json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"kp21-live"},"spec":{
            "type":"NodePort",
            "selector":{"hedronetes.io/component":"coredns-m1"},
            "ports":[{"name":"ready","port":8181,"targetPort":"ready","nodePort":30081}]}}),
    )
    .await;
    labelled_pod(
        &s,
        "coredns-m1",
        json!({"hedronetes.io/component":"coredns-m1"}),
        ("ready", 8181),
        "10.42.0.9",
    )
    .await;
    let published = tokio::time::timeout(std::time::Duration::from_secs(15), async {
        loop {
            let found = managed(&s).await;
            if !found.is_empty() {
                return found;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await;
    running.abort();
    assert!(
        published.is_ok(),
        "the running endpoint controller never published a slice for the NodePort Service"
    );
}

#[tokio::test]
async fn node_port_service_publishes_the_slice_it_dnat_needs() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let client = client(&s).await;
    let service = request(
        &s,
        "POST",
        SERVICES,
        json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"kp21-coredns-nodeport"},"spec":{
            "type":"NodePort",
            "selector":{"hedronetes.io/component":"coredns-m1"},
            "ports":[{"name":"ready","port":8181,"targetPort":"ready","nodePort":30081}]}}),
    )
    .await;
    assert_eq!(service["spec"]["ports"][0]["nodePort"], 30081);
    labelled_pod(
        &s,
        "coredns-m1",
        json!({"hedronetes.io/component":"coredns-m1"}),
        ("ready", 8181),
        "10.42.0.9",
    )
    .await;
    endpoints_once(client.clone(), "default", "kp21-coredns-nodeport")
        .await
        .unwrap();
    let published = managed(&s).await;
    assert_eq!(
        published
            .iter()
            .map(|sl| sl["metadata"]["labels"]["kubernetes.io/service-name"]
                .as_str()
                .unwrap()
                .to_owned())
            .collect::<Vec<_>>(),
        vec!["kp21-coredns-nodeport".to_owned()],
        "{published:?}"
    );
    // The slice must carry the resolved target port the node port DNATs to,
    // not the published node port.
    let slice = &published[0];
    assert_eq!(slice["ports"][0]["name"], "ready");
    assert_eq!(slice["ports"][0]["port"], json!(8181));
    let endpoints = slice["endpoints"].as_array().unwrap();
    assert_eq!(endpoints.len(), 1, "{slice}");
    assert_eq!(endpoints[0]["addresses"], json!(["10.42.0.9"]));
    assert_eq!(endpoints[0]["conditions"]["ready"], json!(true));
}

/// # Panics
/// Panics when Endpoints strategic merge patch is rejected or drops fields.
#[tokio::test]
async fn endpoints_strategic_merge_patch_updates_subsets_and_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    let base = "/api/v1/namespaces/team-a/endpoints";
    let body = json!({"apiVersion":"v1","kind":"Endpoints","metadata":{"name":"web"},"subsets":[{"addresses":[{"ip":"10.0.0.1"}],"ports":[{"name":"http","port":80,"protocol":"TCP"}]}]});
    let _created = request(&s, "POST", base, body).await;
    let path = format!("{base}/web");
    let patch = json!({"metadata":{"labels":{"patched":"yes"}},"subsets":[{"addresses":[{"ip":"10.0.0.2"}],"ports":[{"name":"https","port":443,"protocol":"TCP"}]}]});
    let (code, patched) = s
        .patch(
            s.admin(),
            &path,
            "application/strategic-merge-patch+json",
            patch,
        )
        .await;
    assert_eq!(code, 200, "{patched}");
    assert_eq!(
        patched.pointer("/metadata/labels/patched"),
        Some(&json!("yes")),
        "patched label"
    );
    assert_eq!(
        patched.pointer("/subsets/0/addresses/0/ip"),
        Some(&json!("10.0.0.2")),
        "patched address"
    );
    assert_eq!(
        patched.pointer("/subsets/0/ports/0/port"),
        Some(&json!(443)),
        "patched port"
    );
    let (_, read) = s.json(s.admin(), "GET", &path, json!({})).await;
    assert_eq!(
        read.pointer("/subsets/0/addresses/0/ip"),
        Some(&json!("10.0.0.2")),
        "stored address"
    );
}

const ENDPOINTS: &str = "/api/v1/namespaces/default/endpoints";

async fn endpoints(s: &Server, name: &str) -> (u16, Value) {
    s.json(s.admin(), "GET", &format!("{ENDPOINTS}/{name}"), json!({}))
        .await
}

/// # Panics
/// Panics when endpoint reconciliation or garbage collection fails.
async fn tick_named(client: &Client, name: &str) {
    let r1 = endpoints_once(client.clone(), "default", name).await;
    assert!(r1.is_ok(), "endpoint reconciliation failed: {r1:?}");
    let r2 = endpoint_gc_once(client.clone()).await;
    assert!(r2.is_ok(), "endpoint GC failed: {r2:?}");
}

fn subset_for(endpoints: &Value, port: i64) -> Option<&Value> {
    endpoints
        .pointer("/subsets")
        .and_then(Value::as_array)
        .and_then(|subsets| {
            subsets
                .iter()
                .find(|subset| subset.pointer("/ports/0/port") == Some(&json!(port)))
        })
}

/// # Errors
/// Returns IO errors when the temporary test directory cannot be created.
async fn server() -> std::io::Result<(tempfile::TempDir, Server)> {
    let dir = tempfile::tempdir()?;
    let s = Server::start(dir.path()).await;
    Ok((dir, s))
}

async fn patch(s: &Server, path: &str, kind: &str, body: Value) -> (u16, Value) {
    s.patch(s.admin(), path, kind, body).await
}

async fn merge(s: &Server, path: &str, body: Value) -> (u16, Value) {
    patch(s, path, "application/merge-patch+json", body).await
}

fn subset_pointer<'a>(endpoints: &'a Value, port: i64, path: &str) -> Option<&'a Value> {
    subset_for(endpoints, port).and_then(|subset| subset.pointer(path))
}

/// # Errors
/// Returns IO errors when the temporary test state cannot be created.
/// # Panics
/// Panics when selector Services do not sync matching Endpoints subsets.
#[tokio::test]
async fn endpoint_controller_syncs_legacy_endpoints_for_selector_services() -> std::io::Result<()> {
    let (_dir, s) = server().await?;
    endpoint_controller_syncs_legacy_endpoints_for_selector_services_body(&s).await;
    Ok(())
}

/// # Panics
/// Panics when assertions in this test fail.
async fn endpoint_controller_syncs_legacy_endpoints_for_selector_services_body(s: &Server) {
    let _svc = service(s).await;
    let one = pod(s, "one", "10.42.2.11", 8080, true).await;
    let _two = pod(s, "two", "10.42.2.12", 9090, false).await;
    let c = client(s).await;
    tick(&c).await;
    let (code, ep) = endpoints(s, "web").await;
    assert_eq!(code, 200, "{ep}");
    assert_eq!(
        ep.pointer("/metadata/labels/endpointslice.kubernetes.io~1managed-by"),
        Some(&json!("endpointslice-controller.k8s.io")),
        "{ep}"
    );
    assert_eq!(
        subset_pointer(&ep, 8080, "/addresses/0/ip"),
        Some(&json!("10.42.2.11")),
        "{ep}"
    );
    assert_eq!(
        subset_pointer(&ep, 8080, "/addresses/0/targetRef/uid"),
        one.pointer("/metadata/uid"),
        "{ep}"
    );
    assert_eq!(
        subset_pointer(&ep, 8080, "/ports/0/protocol"),
        Some(&json!("TCP")),
        "{ep}"
    );
    assert_eq!(
        subset_pointer(&ep, 9090, "/notReadyAddresses/0/ip"),
        Some(&json!("10.42.2.12")),
        "{ep}"
    );
    assert_eq!(
        subset_pointer(&ep, 9090, "/addresses"),
        Some(&json!([])),
        "{ep}"
    );
}

/// # Errors
/// Returns IO errors when the temporary test state cannot be created.
/// # Panics
/// Panics when stale addresses survive readiness or label changes.
#[tokio::test]
async fn endpoint_controller_clears_stale_endpoints_on_readiness_and_label_changes(
) -> std::io::Result<()> {
    let (_dir, s) = server().await?;
    endpoint_controller_clears_stale_endpoints_on_readiness_and_label_changes_body(&s).await;
    Ok(())
}

/// # Panics
/// Panics when assertions in this test fail.
async fn endpoint_controller_clears_stale_endpoints_on_readiness_and_label_changes_body(
    s: &Server,
) {
    let _svc = service(s).await;
    let pod_one = pod(s, "one", "10.42.2.11", 8080, true).await;
    let c = client(s).await;
    tick(&c).await;
    let (_, initial) = endpoints(s, "web").await;
    assert_eq!(
        subset_pointer(&initial, 8080, "/addresses/0/ip"),
        Some(&json!("10.42.2.11")),
        "{initial}"
    );
    let mut not_ready = pod_one.clone();
    if let Some(condition) = not_ready.pointer_mut("/status/conditions/0/status") {
        *condition = json!("False");
    }
    let _reported = request(s, "PUT", &format!("{PODS}/one/status"), not_ready).await;
    tick(&c).await;
    let (_, stale) = endpoints(s, "web").await;
    assert_eq!(
        subset_pointer(&stale, 8080, "/addresses/0/ip"),
        None,
        "{stale}"
    );
    assert_eq!(
        subset_pointer(&stale, 8080, "/notReadyAddresses/0/ip"),
        Some(&json!("10.42.2.11")),
        "{stale}"
    );
    let path = format!("{PODS}/one");
    let (code, relabeled) = merge(s, &path, json!({"metadata":{"labels":{"app":"other"}}})).await;
    assert_eq!(code, 200, "{relabeled}");
    tick(&c).await;
    let (_, cleared) = endpoints(s, "web").await;
    assert_eq!(cleared.pointer("/subsets"), Some(&json!([])), "{cleared}");
}

/// # Errors
/// Returns IO errors when the temporary test state cannot be created.
/// # Panics
/// Panics when terminating Pods remain ready in Endpoints or EndpointSlices.
#[tokio::test]
async fn endpoint_controller_moves_terminating_pods_to_not_ready_addresses() -> std::io::Result<()>
{
    let (_dir, s) = server().await?;
    endpoint_controller_moves_terminating_pods_to_not_ready_addresses_body(&s).await;
    Ok(())
}

/// # Panics
/// Panics when assertions in this test fail.
async fn endpoint_controller_moves_terminating_pods_to_not_ready_addresses_body(s: &Server) {
    let _svc = service(s).await;
    let _pod = pod(s, "one", "10.42.2.11", 8080, true).await;
    let path = format!("{PODS}/one");
    let (code, held) = merge(s, &path, json!({"metadata":{"finalizers":["test/hold"]}})).await;
    assert_eq!(code, 200, "{held}");
    let (code, deleting) = s.json(s.admin(), "DELETE", &path, json!({})).await;
    assert_eq!(code, 200, "{deleting}");
    assert!(
        deleting.pointer("/metadata/deletionTimestamp").is_some(),
        "{deleting}"
    );
    let c = client(s).await;
    tick(&c).await;
    let (_, ep) = endpoints(s, "web").await;
    assert_eq!(
        subset_pointer(&ep, 8080, "/addresses"),
        Some(&json!([])),
        "{ep}"
    );
    assert_eq!(
        subset_pointer(&ep, 8080, "/notReadyAddresses/0/ip"),
        Some(&json!("10.42.2.11")),
        "{ep}"
    );
    let slices = managed(s).await;
    assert_eq!(
        slices
            .first()
            .and_then(|slice| slice.pointer("/endpoints/0/conditions/terminating")),
        Some(&json!(true)),
        "{slices:?}"
    );
}

/// # Errors
/// Returns IO errors when the temporary test state cannot be created.
/// # Panics
/// Panics when selector removal or ExternalName transition leaks managed objects.
#[tokio::test]
async fn endpoint_controller_removes_managed_objects_on_selector_removal_and_external_name(
) -> std::io::Result<()> {
    let (_dir, s) = server().await?;
    endpoint_controller_removes_managed_objects_on_selector_removal_and_external_name_body(&s)
        .await;
    Ok(())
}

/// # Panics
/// Panics when assertions in this test fail.
async fn endpoint_controller_removes_managed_objects_on_selector_removal_and_external_name_body(
    s: &Server,
) {
    let _svc = service(s).await;
    let _pod = pod(s, "one", "10.42.2.11", 8080, true).await;
    let c = client(s).await;
    tick(&c).await;
    assert_eq!(managed(s).await.len(), 1, "managed slice created");
    let (code, ep) = endpoints(s, "web").await;
    assert_eq!(code, 200, "{ep}");
    let path = format!("{SERVICES}/web");
    let (code, updated) = merge(s, &path, json!({"spec":{"selector":null}})).await;
    assert_eq!(code, 200, "{updated}");
    tick(&c).await;
    let (code, gone) = endpoints(s, "web").await;
    assert_eq!(code, 404, "{gone}");
    assert!(
        managed(s).await.is_empty(),
        "selector removal deletes slices"
    );
    let ext = json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"ext"},"spec":{"selector":{"app":"web"},"ports":[{"name":"http","port":80,"targetPort":"http"}]}});
    let _created = request(s, "POST", SERVICES, ext).await;
    tick_named(&c, "ext").await;
    let (code, ext_ep) = endpoints(s, "ext").await;
    assert_eq!(code, 200, "{ext_ep}");
    let ext_path = format!("{SERVICES}/ext");
    let (code, external) = merge(
        s,
        &ext_path,
        json!({"spec":{"type":"ExternalName","externalName":"example.invalid"}}),
    )
    .await;
    assert_eq!(code, 200, "{external}");
    tick_named(&c, "ext").await;
    let (code, gone) = endpoints(s, "ext").await;
    assert_eq!(code, 404, "{gone}");
    assert!(managed(s).await.is_empty(), "ExternalName deletes slices");
}

/// # Errors
/// Returns IO errors when the temporary test state cannot be created.
/// # Panics
/// Panics when selectorless or ExternalName Services lose manual Endpoints.
#[tokio::test]
async fn endpoint_controller_preserves_manual_endpoints_for_selectorless_and_external_name(
) -> std::io::Result<()> {
    let (_dir, s) = server().await?;
    endpoint_controller_preserves_manual_endpoints_for_selectorless_and_external_name_body(&s)
        .await;
    Ok(())
}

/// # Panics
/// Panics when assertions in this test fail.
async fn endpoint_controller_preserves_manual_endpoints_for_selectorless_and_external_name_body(
    s: &Server,
) {
    let c = client(s).await;
    for (name, spec) in [
        (
            "manual",
            json!({"ports":[{"name":"http","port":80,"targetPort":80}]}),
        ),
        (
            "external",
            json!({"type":"ExternalName","externalName":"example.invalid"}),
        ),
    ] {
        let svc = json!({"apiVersion":"v1","kind":"Service","metadata":{"name":name},"spec":spec});
        let _created = request(s, "POST", SERVICES, svc).await;
        let manual = json!({"apiVersion":"v1","kind":"Endpoints","metadata":{"name":name},"subsets":[{"addresses":[{"ip":"10.9.9.9"}],"ports":[{"name":"http","port":80,"protocol":"TCP"}]}]});
        let _stored_manual = request(s, "POST", ENDPOINTS, manual).await;
        let reconciled = endpoints_once(c.clone(), "default", name).await;
        assert!(
            reconciled.is_ok(),
            "endpoint reconciliation failed: {reconciled:?}"
        );
        let (code, stored) = endpoints(s, name).await;
        assert_eq!(code, 200, "manual Endpoints preserved: {stored}");
        assert_eq!(
            stored.pointer("/subsets/0/addresses/0/ip"),
            Some(&json!("10.9.9.9")),
            "manual address for {name}: {stored}"
        );
        assert!(managed(s).await.is_empty(), "no managed slices for {name}");
    }
}

/// # Errors
/// Returns IO errors when the temporary test state cannot be created.
/// # Panics
/// Panics when garbage collection leaves managed Endpoints or slices behind.
#[tokio::test]
async fn endpoint_gc_removes_managed_endpoints_and_slices_after_service_deletion(
) -> std::io::Result<()> {
    let (_dir, s) = server().await?;
    endpoint_gc_removes_managed_endpoints_and_slices_after_service_deletion_body(&s).await;
    Ok(())
}

/// # Panics
/// Panics when assertions in this test fail.
async fn endpoint_gc_removes_managed_endpoints_and_slices_after_service_deletion_body(s: &Server) {
    let svc = service(s).await;
    let _pod = pod(s, "one", "10.42.2.11", 8080, true).await;
    let c = client(s).await;
    tick(&c).await;
    let (code, ep) = endpoints(s, "web").await;
    assert_eq!(code, 200, "{ep}");
    remove(s, SERVICES, &svc).await;
    let removed = endpoint_gc_once(c).await;
    assert_eq!(
        removed.as_ref().ok(),
        Some(&2),
        "slice and Endpoints collected: {removed:?}"
    );
    let (code, gone) = endpoints(s, "web").await;
    assert_eq!(code, 404, "{gone}");
    assert!(managed(s).await.is_empty(), "slices collected");
}

/// # Errors
/// Returns IO errors when the temporary test state cannot be created.
/// # Panics
/// Panics when Service status metadata or status preservation drifts.
#[tokio::test]
async fn service_status_patch_preserves_metadata_and_update_keeps_status() -> std::io::Result<()> {
    let (_dir, s) = server().await?;
    service_status_patch_preserves_metadata_and_update_keeps_status_body(&s).await;
    Ok(())
}

/// # Panics
/// Panics when assertions in this test fail.
async fn service_status_patch_preserves_metadata_and_update_keeps_status_body(s: &Server) {
    let body = json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"status-svc"},"spec":{"type":"LoadBalancer","loadBalancerClass":"example.com/internal-vip","ports":[{"name":"http","port":80,"targetPort":80}]}});
    let _created = request(s, "POST", SERVICES, body).await;
    let status_path = format!("{SERVICES}/status-svc/status");
    let patch_body = json!({"metadata":{"annotations":{"patchedstatus":"true"}},"status":{"loadBalancer":{"ingress":[{"ip":"203.0.113.1"}]}}});
    let (code, patched) = patch(s, &status_path, "application/merge-patch+json", patch_body).await;
    assert_eq!(code, 200, "{patched}");
    assert_eq!(
        patched.pointer("/metadata/annotations/patchedstatus"),
        Some(&json!("true")),
        "annotation: {patched}"
    );
    assert_eq!(
        patched.pointer("/status/loadBalancer/ingress/0/ip"),
        Some(&json!("203.0.113.1")),
        "status: {patched}"
    );
    let mut updated = patched.clone();
    if let Some(status) = updated.get_mut("status").and_then(Value::as_object_mut) {
        status.insert("conditions".into(), json!([{"type":"StatusUpdate","status":"True","reason":"E2E","message":"Set from e2e test","lastTransitionTime":"2026-01-01T00:00:00Z"}]));
    }
    let (code, reported) = s.json(s.admin(), "PUT", &status_path, updated).await;
    assert_eq!(code, 200, "{reported}");
    assert_eq!(
        reported.pointer("/status/conditions/0/reason"),
        Some(&json!("E2E")),
        "condition: {reported}"
    );
    assert_eq!(
        reported.pointer("/status/loadBalancer/ingress/0/ip"),
        Some(&json!("203.0.113.1")),
        "loadBalancer kept: {reported}"
    );
    assert_eq!(
        reported.pointer("/metadata/annotations/patchedstatus"),
        Some(&json!("true")),
        "annotation kept: {reported}"
    );
}

/// # Errors
/// Returns IO errors when the temporary test state cannot be created.
/// # Panics
/// Panics when a normal Service patch drops status from the status subresource.
#[tokio::test]
async fn service_patch_preserves_status_from_status_subresource() -> std::io::Result<()> {
    let (_dir, s) = server().await?;
    service_patch_preserves_status_from_status_subresource_body(&s).await;
    Ok(())
}

/// # Panics
/// Panics when assertions in this test fail.
async fn service_patch_preserves_status_from_status_subresource_body(s: &Server) {
    let body = json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"status-svc"},"spec":{"type":"LoadBalancer","loadBalancerClass":"example.com/internal-vip","ports":[{"name":"http","port":80,"targetPort":80}]}});
    let _created = request(s, "POST", SERVICES, body).await;
    let path = format!("{SERVICES}/status-svc");
    let status_path = format!("{path}/status");
    let initial = json!({"status":{"loadBalancer":{"ingress":[{"ip":"203.0.113.1"}]},"conditions":[{"type":"StatusUpdate","status":"True","reason":"E2E","message":"Set from e2e test","lastTransitionTime":"2026-01-01T00:00:00Z"}]}});
    let (code, reported) = patch(s, &status_path, "application/merge-patch+json", initial).await;
    assert_eq!(code, 200, "{reported}");
    let (code, patched) = patch(
        s,
        &path,
        "application/strategic-merge-patch+json",
        json!({"metadata":{"labels":{"test-service":"patched"}}}),
    )
    .await;
    assert_eq!(code, 200, "{patched}");
    assert_eq!(
        patched.pointer("/metadata/labels/test-service"),
        Some(&json!("patched")),
        "label: {patched}"
    );
    assert_eq!(
        patched.pointer("/status/loadBalancer/ingress/0/ip"),
        Some(&json!("203.0.113.1")),
        "status preserved: {patched}"
    );
    assert_eq!(
        patched.pointer("/status/conditions/0/reason"),
        Some(&json!("E2E")),
        "condition preserved: {patched}"
    );
}

async fn mirror_slices(s: &Server, name: &str) -> Vec<Value> {
    slices(s)
        .await
        .into_iter()
        .filter(|slice| {
            slice.pointer("/metadata/labels/kubernetes.io~1service-name") == Some(&json!(name))
        })
        .collect()
}

fn manual_endpoints(name: &str, ip: &str, port: u16) -> Value {
    json!({
        "apiVersion":"v1","kind":"Endpoints","metadata":{"name":name},
        "subsets":[{
            "addresses":[{"ip":ip,"hostname":"host-a","nodeName":"worker"}],
            "notReadyAddresses":[{"ip":"10.9.9.2"}],
            "ports":[{"name":"http","port":port}]
        }]
    })
}

/// # Panics
/// Panics when mirrored slice labels, ownership, or ports drift.
fn assert_mirror_metadata(slice: &Value, ep: &Value, port: u16) {
    assert_eq!(
        slice.pointer("/metadata/labels/endpointslice.kubernetes.io~1managed-by"),
        Some(&json!("endpointslice-mirroring-controller.k8s.io")),
        "managed-by label"
    );
    assert_eq!(
        slice.pointer("/metadata/ownerReferences/0/uid"),
        ep.pointer("/metadata/uid"),
        "owner UID"
    );
    assert_eq!(
        slice.pointer("/metadata/ownerReferences/0/kind"),
        Some(&json!("Endpoints")),
        "owner kind"
    );
    assert_eq!(
        slice.pointer("/addressType"),
        Some(&json!("IPv4")),
        "address type"
    );
    assert_eq!(
        slice.pointer("/ports/0/port"),
        Some(&json!(port)),
        "mirrored port"
    );
    assert_eq!(
        slice.pointer("/ports/0/protocol"),
        Some(&json!("TCP")),
        "default protocol"
    );
}

/// # Panics
/// Panics when mirrored slice addresses or readiness drift.
fn assert_mirror_addresses(slice: &Value, ip: &str) {
    assert_eq!(
        slice.pointer("/endpoints/0/addresses/0"),
        Some(&json!(ip)),
        "mirrored address"
    );
    assert_eq!(
        slice.pointer("/endpoints/0/conditions/ready"),
        Some(&json!(true)),
        "ready condition"
    );
    assert_eq!(
        slice.pointer("/endpoints/1/conditions/ready"),
        Some(&json!(false)),
        "not-ready condition"
    );
}

/// # Panics
/// Panics when mirrored slice labels, ownership, ports, or addresses drift.
fn assert_mirror_slice(slice: &Value, ep: &Value, port: u16, ip: &str) {
    assert_mirror_metadata(slice, ep, port);
    assert_mirror_addresses(slice, ip);
}

/// # Panics
/// Panics when mirrored slices miss labels, ownership, or updates.
#[tokio::test]
async fn endpoint_slice_mirroring_creates_and_updates_manual_slices() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let c = client(&s).await;
    let ep = request(
        &s,
        "POST",
        ENDPOINTS,
        manual_endpoints("manual-mirror", "10.9.9.1", 80),
    )
    .await;
    mirror_endpoints_once(c.clone(), "default", "manual-mirror")
        .await
        .unwrap();
    let found = mirror_slices(&s, "manual-mirror").await;
    assert_eq!(found.len(), 1, "{found:?}");
    let slice = found.first().expect("mirrored slice").clone();
    assert_mirror_slice(&slice, &ep, 80, "10.9.9.1");
    mirror_endpoints_once(c.clone(), "default", "manual-mirror")
        .await
        .unwrap();
    assert_eq!(mirror_slices(&s, "manual-mirror").await, found);
    let edited = manual_endpoints("manual-mirror", "10.9.9.9", 8080);
    let _stored = request(&s, "PUT", &format!("{ENDPOINTS}/manual-mirror"), edited).await;
    mirror_endpoints_once(c.clone(), "default", "manual-mirror")
        .await
        .unwrap();
    let updated = mirror_slices(&s, "manual-mirror").await;
    assert_eq!(updated.len(), 1);
    let updated = updated.first().expect("updated slice");
    assert_ne!(
        updated.pointer("/metadata/resourceVersion"),
        slice.pointer("/metadata/resourceVersion")
    );
    assert_mirror_slice(updated, &ep, 8080, "10.9.9.9");
    assert_eq!(
        updated.pointer("/metadata/uid"),
        slice.pointer("/metadata/uid")
    );
}

/// # Panics
/// Panics when mirrored slices survive a selector Service or deleted Endpoints.
#[tokio::test]
async fn endpoint_slice_mirroring_deletes_for_selector_service_and_missing_endpoints() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let c = client(&s).await;
    let ep = request(
        &s,
        "POST",
        ENDPOINTS,
        manual_endpoints("mirror-delete", "10.9.9.3", 80),
    )
    .await;
    mirror_endpoints_once(c.clone(), "default", "mirror-delete")
        .await
        .unwrap();
    assert_eq!(mirror_slices(&s, "mirror-delete").await.len(), 1);
    let svc = request(
        &s,
        "POST",
        SERVICES,
        json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"mirror-delete"},"spec":{"selector":{"app":"web"},"ports":[{"port":80}]}}),
    )
    .await;
    mirror_endpoints_once(c.clone(), "default", "mirror-delete")
        .await
        .unwrap();
    assert!(mirror_slices(&s, "mirror-delete").await.is_empty());
    remove(&s, SERVICES, &svc).await;
    mirror_endpoints_once(c.clone(), "default", "mirror-delete")
        .await
        .unwrap();
    assert_eq!(mirror_slices(&s, "mirror-delete").await.len(), 1);
    remove(&s, ENDPOINTS, &ep).await;
    mirror_endpoints_once(c.clone(), "default", "mirror-delete")
        .await
        .unwrap();
    assert!(mirror_slices(&s, "mirror-delete").await.is_empty());
}

/// # Panics
/// Panics when endpoint GC leaves an orphaned mirrored slice behind.
#[tokio::test]
async fn endpoint_gc_removes_orphaned_mirrored_slices() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let c = client(&s).await;
    let ep = request(
        &s,
        "POST",
        ENDPOINTS,
        manual_endpoints("mirror-gc", "10.9.9.4", 80),
    )
    .await;
    mirror_endpoints_once(c.clone(), "default", "mirror-gc")
        .await
        .unwrap();
    assert_eq!(mirror_slices(&s, "mirror-gc").await.len(), 1);
    remove(&s, ENDPOINTS, &ep).await;
    let removed = endpoint_gc_once(c).await.unwrap();
    assert_eq!(removed, 1);
    assert!(mirror_slices(&s, "mirror-gc").await.is_empty());
}

/// # Panics
/// Panics when the running controller fails to mirror manual Endpoints.
#[tokio::test]
async fn running_controller_mirrors_manual_endpoints() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let c = client(&s).await;
    let running = tokio::spawn(h3s_controllers::run_endpoint_controller(c));
    let _ep = request(
        &s,
        "POST",
        ENDPOINTS,
        manual_endpoints("mirror-live", "10.9.9.5", 8080),
    )
    .await;
    let found = tokio::time::timeout(std::time::Duration::from_secs(15), async {
        loop {
            let found = mirror_slices(&s, "mirror-live").await;
            if !found.is_empty() {
                return found;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await;
    running.abort();
    let found = found.expect("controller never mirrored manual Endpoints");
    assert_eq!(found.len(), 1);
    let slice = found.first().expect("mirrored slice");
    assert_eq!(slice.pointer("/ports/0/port"), Some(&json!(8080)));
}
