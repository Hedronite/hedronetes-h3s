mod common;
use common::{Server, JOIN_TOKEN};
use h3s_certs::Identity;
use h3s_kubelet::{Agent, Config};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::{fs, path::Path, sync::Arc, time::Duration};
use tokio::time::{sleep, timeout};

fn request(name: &str, password: &str, csr: &str) -> Value {
    json!({"node_name":name,"password":password,"csr_pem":csr})
}
async fn join(s: &Server, token: &str, body: Value) -> (u16, Value) {
    let response = s
        .raw(
            s.pki.client_config(None).unwrap(),
            "POST",
            "/v1-h3s/join",
            body,
            &[("authorization", &format!("Bearer {token}"))],
        )
        .await;
    let code = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (code, serde_json::from_slice(&bytes).unwrap())
}
fn config(s: &Server, root: &Path, token: bool) -> Config {
    fs::write(root.join("ca.pem"), s.pki.ca_pem()).unwrap();
    Config {
        servers: vec![s.endpoint()],
        kubelet_port: 0,
        runtime_endpoint: None,
        default_runtime_handler: "youki".into(),
        service_proxy_nft: None,
        cluster_dns: None,
        join_mode: h3s_kubelet::JoinMode::H3s,
        kubeconfig: None,
        node_labels: Default::default(),
        token_audience: None,
        ca_file: root.join("ca.pem"),
        node_name: "worker".into(),
        node_ip: "192.0.2.2".parse().unwrap(),
        data_dir: root.join("node-state"),
        token: token.then(|| JOIN_TOKEN.into()),
    }
}

/// Start three API servers sharing one registry and PKI for concurrency tests.
async fn shared_three() -> Option<(tempfile::TempDir, [Server; 3])> {
    let dir = tempfile::tempdir().ok()?;
    let (pki, store) = common::shared_registry(dir.path()).await?;
    let first = Server::start_with_store(Arc::clone(&pki), Arc::clone(&store), None).await;
    let second = Server::start_with_store(Arc::clone(&pki), Arc::clone(&store), None).await;
    let third = Server::start_with_store(Arc::clone(&pki), Arc::clone(&store), None).await;
    Some((dir, [first, second, third]))
}

/// Three shared APIs enroll one node with exactly one creation and two idempotent replies.
///
/// # Panics
///
/// Panics when the shared fixture or enrollment requests fail.
#[tokio::test]
async fn three_shared_apis_join_one_node_deterministically() {
    let fixture = shared_three().await;
    assert!(fixture.is_some(), "shared servers fixture must start");
    let Some((_dir, [first, second, third])) = fixture else {
        return;
    };
    let generated = h3s_certs::node_key_and_csr();
    assert!(generated.is_ok(), "node CSR fixture must generate");
    let (key, csr) = generated.unwrap_or_default();
    let secret = h3s_auth::bootstrap::random_secret();
    assert!(secret.is_ok(), "random node password fixture must generate");
    let password = secret.unwrap_or_default();
    let (a, b, c) = tokio::join!(
        join(&first, JOIN_TOKEN, request("worker", &password, &csr)),
        join(&second, JOIN_TOKEN, request("worker", &password, &csr)),
        join(&third, JOIN_TOKEN, request("worker", &password, &csr)),
    );
    let mut codes = vec![a.0, b.0, c.0];
    codes.sort();
    assert_eq!(codes, vec![200, 200, 201], "{a:?} {b:?} {c:?}");
    let certificate =
        a.1.pointer("/certificate_pem")
            .and_then(Value::as_str)
            .unwrap_or("");
    let identity = Identity::from_pem(certificate.into(), key);
    assert!(
        identity.is_ok(),
        "issued node certificate must parse with the CSR key"
    );
    if let Ok(identity) = identity {
        assert!(
            h3s_certs::node_client_config(first.pki.ca_pem(), &identity, "worker").is_ok(),
            "shared cluster CA must verify the issued node identity"
        );
    }
}

/// Three shared APIs enroll one node with different passwords and reject the losers.
///
/// # Panics
///
/// Panics when the shared fixture or enrollment requests fail.
#[tokio::test]
async fn three_shared_apis_reject_losing_enrollment_passwords() {
    let fixture = shared_three().await;
    assert!(fixture.is_some(), "shared servers fixture must start");
    let Some((_dir, [first, second, third])) = fixture else {
        return;
    };
    let (_, csr) = h3s_certs::node_key_and_csr().unwrap_or_default();
    let secrets = [0; 3].map(|_| h3s_auth::bootstrap::random_secret());
    assert!(secrets.iter().all(Result::is_ok), "passwords must generate");
    let [p1, p2, p3] = secrets.map(|secret| secret.unwrap_or_default());
    let (a, b, c) = tokio::join!(
        join(&first, JOIN_TOKEN, request("other", &p1, &csr)),
        join(&second, JOIN_TOKEN, request("other", &p2, &csr)),
        join(&third, JOIN_TOKEN, request("other", &p3, &csr)),
    );
    let mut codes = vec![a.0, b.0, c.0];
    codes.sort();
    assert_eq!(codes, vec![201, 401, 401], "{a:?} {b:?} {c:?}");
    let winner = if a.0 == 201 {
        p1.clone()
    } else if b.0 == 201 {
        p2.clone()
    } else {
        p3.clone()
    };
    let loser = if a.0 != 201 {
        p1
    } else if b.0 != 201 {
        p2
    } else {
        p3
    };
    let winner_code = join(&first, JOIN_TOKEN, request("other", &winner, &csr))
        .await
        .0;
    assert_eq!(winner_code, 200);
    let loser_code = join(&second, JOIN_TOKEN, request("other", &loser, &csr))
        .await
        .0;
    assert_eq!(loser_code, 401);
}

#[tokio::test]
async fn cluster_ca_is_served_without_credentials_before_enrollment() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let anonymous = || s.pki.client_config(None).unwrap();
    // No client certificate and no Authorization header: this body is what an
    // agent needs before it can verify anything else.
    let response = s
        .raw(anonymous(), "GET", "/v1-h3s/server/cacerts", json!({}), &[])
        .await;
    assert_eq!(response.status().as_u16(), 200);
    assert_eq!(
        response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/x-pem-file")
    );
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.as_ref(), s.pki.ca_pem().as_bytes());
    // A credential is neither required nor rejected on this route.
    let response = s
        .raw(
            anonymous(),
            "GET",
            "/v1-h3s/server/cacerts",
            json!({}),
            &[("authorization", "Bearer not-the-join-token")],
        )
        .await;
    assert_eq!(response.status().as_u16(), 200);
    for (method, path) in [
        ("POST", "/v1-h3s/server/cacerts"),
        ("GET", "/v1-h3s/server/cacerts?x=1"),
    ] {
        let response = s.raw(anonymous(), method, path, json!({}), &[]).await;
        assert!(
            matches!(response.status().as_u16(), 400 | 405),
            "{method} {path}"
        );
    }
    // Enrollment itself is unchanged: a wrong token is still 401.
    let response = s
        .raw(
            anonymous(),
            "POST",
            "/v1-h3s/join",
            json!({}),
            &[("authorization", "Bearer wrong")],
        )
        .await;
    assert_eq!(response.status().as_u16(), 401);
}

#[tokio::test]
async fn bootstrap_verifies_token_csr_and_overrides_requested_privileges() {
    let root = tempfile::tempdir().unwrap();
    let s = Server::start(root.path()).await;
    let password = h3s_auth::bootstrap::random_secret().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["admin.example".into()]).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "h3s-admin");
    params
        .distinguished_name
        .push(rcgen::DnType::OrganizationName, "system:masters");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let csr = params.serialize_request(&key).unwrap().pem().unwrap();
    let body = request("worker", &password, &csr);
    let (code, error) = join(&s, "invalid-token", body.clone()).await;
    assert_eq!(code, 401);
    assert!(!error.to_string().contains(&password));
    assert_eq!(
        join(
            &s,
            JOIN_TOKEN,
            request("worker", &"b".repeat(64), "not-a-csr")
        )
        .await
        .0,
        400
    );
    assert_eq!(
        join(&s, JOIN_TOKEN, json!({"padding":"x".repeat(17 * 1024)}))
            .await
            .0,
        413
    );
    let mut unknown = body.clone();
    unknown["groups"] = json!(["system:masters"]);
    assert_eq!(join(&s, JOIN_TOKEN, unknown).await.0, 400);
    let (code, response) = join(&s, JOIN_TOKEN, body).await;
    assert_eq!(code, 201, "{response}");
    assert_eq!(response.as_object().unwrap().len(), 1);
    assert!(!response.to_string().contains("PRIVATE KEY"));
    let identity = Identity::from_pem(
        response["certificate_pem"].as_str().unwrap().into(),
        key.serialize_pem(),
    )
    .unwrap();
    let tls = h3s_certs::node_client_config(s.pki.ca_pem(), &identity, "worker").unwrap();
    let user =
        h3s_auth::User::from_verified_certificate(identity.certificate_der().unwrap().as_ref())
            .unwrap();
    assert_eq!(user.node_name(), Some("worker"));
    assert!(!user.is_superuser());
    assert_eq!(
        s.json(tls, "GET", "/api/v1/namespaces/default/secrets", json!({}))
            .await
            .0,
        403
    );
    assert_eq!(
        s.json(
            s.admin(),
            "GET",
            "/api/v1/h3s-node-identities/worker",
            json!({})
        )
        .await
        .0,
        404
    );
    let duplicate = s
        .raw(
            s.pki.client_config(None).unwrap(),
            "POST",
            "/v1-h3s/join",
            request("worker", &password, &csr),
            &[
                ("authorization", &format!("Bearer {JOIN_TOKEN}")),
                ("authorization", "Bearer wrong"),
            ],
        )
        .await;
    assert_eq!(duplicate.status(), 401);
    let impersonated = s
        .raw(
            s.pki.client_config(None).unwrap(),
            "POST",
            "/v1-h3s/join",
            request("worker", &password, &csr),
            &[
                ("authorization", &format!("Bearer {JOIN_TOKEN}")),
                ("impersonate-user", "h3s-admin"),
            ],
        )
        .await;
    assert_eq!(impersonated.status(), 403);
}

#[tokio::test]
async fn enrollment_name_password_survives_restart_and_concurrent_claims() {
    let root = tempfile::tempdir().unwrap();
    let s = Server::start(root.path()).await;
    let (_, csr) = h3s_certs::node_key_and_csr().unwrap();
    let a = h3s_auth::bootstrap::random_secret().unwrap();
    let b = h3s_auth::bootstrap::random_secret().unwrap();
    let (one, two) = tokio::join!(
        join(&s, JOIN_TOKEN, request("worker", &a, &csr)),
        join(&s, JOIN_TOKEN, request("worker", &b, &csr))
    );
    let mut codes = vec![one.0, two.0];
    codes.sort();
    assert_eq!(codes, vec![201, 401]);
    let (winner, loser) = if one.0 == 201 { (&a, &b) } else { (&b, &a) };
    let s = s.restart(root.path()).await;
    assert_eq!(
        join(&s, JOIN_TOKEN, request("worker", loser, &csr)).await.0,
        401
    );
    assert_eq!(
        join(&s, JOIN_TOKEN, request("worker", winner, &csr))
            .await
            .0,
        200
    );
    let n = json!({"apiVersion":"v1","kind":"Node","metadata":{"name":"existing"}});
    assert_eq!(s.json(s.admin(), "POST", "/api/v1/nodes", n).await.0, 201);
    assert_eq!(
        join(&s, JOIN_TOKEN, request("existing", &a, &csr)).await.0,
        409
    );
    for name in ["", "../worker", "WORKER", "worker/other", "worker:admin"] {
        assert_eq!(
            join(&s, JOIN_TOKEN, request(name, &a, &csr)).await.0,
            400,
            "{name}"
        );
    }
}

#[tokio::test]
async fn real_agent_enrolls_reconciles_resumes_and_recovers_server_restart() {
    let root = tempfile::tempdir().unwrap();
    let s = Server::start(root.path()).await;
    let agent_root = tempfile::tempdir().unwrap();
    let agent = Agent::connect(config(&s, agent_root.path(), true))
        .await
        .unwrap();
    agent.reconcile().await.unwrap();
    let (_, node) = s
        .json(s.admin(), "GET", "/api/v1/nodes/worker", json!({}))
        .await;
    let (_, lease) = s
        .json(
            s.admin(),
            "GET",
            "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/worker",
            json!({}),
        )
        .await;
    assert_eq!(node["status"]["conditions"][0]["status"], "False");
    assert_eq!(node["status"]["conditions"][0]["reason"], "RuntimeNotReady");
    assert_eq!(node["status"]["addresses"][0]["address"], "192.0.2.2");
    assert_eq!(lease["spec"]["holderIdentity"], "worker");
    let network = json!({"type":"NetworkUnavailable","status":"False","reason":"FlannelIsUp"});
    let (code, patched) = s
        .patch(
            s.admin(),
            "/api/v1/nodes/worker/status",
            "application/strategic-merge-patch+json",
            json!({
            "metadata":{"annotations":{"flannel.alpha.coreos.com/backend-type":"vxlan"},
                "labels":{"node-restriction.kubernetes.io/trusted":"true"}},
            "status":{"conditions":[network]}}),
        )
        .await;
    assert_eq!(code, 200, "{patched}");
    agent.reconcile().await.unwrap();
    let (_, heartbeat) = s
        .json(s.admin(), "GET", "/api/v1/nodes/worker", json!({}))
        .await;
    assert!(heartbeat["status"]["conditions"]
        .as_array()
        .unwrap()
        .contains(&network));
    assert_eq!(
        heartbeat["metadata"]["annotations"],
        patched["metadata"]["annotations"]
    );
    assert_eq!(
        heartbeat["metadata"]["labels"],
        patched["metadata"]["labels"]
    );
    assert!(
        Agent::connect(config(&s, agent_root.path(), true))
            .await
            .is_err(),
        "second process lock must fail"
    );
    let file = agent_root.path().join("node-state/agent/identity.json");
    let bytes = fs::read(&file).unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    drop(agent);
    let agent = Agent::connect(config(&s, agent_root.path(), false))
        .await
        .unwrap();
    agent.reconcile().await.unwrap();
    assert_eq!(bytes, fs::read(&file).unwrap());
    let s = s.restart(root.path()).await;
    agent.reconcile().await.unwrap();
    let (_, after) = s
        .json(s.admin(), "GET", "/api/v1/nodes/worker", json!({}))
        .await;
    let (_, renewed) = s
        .json(
            s.admin(),
            "GET",
            "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/worker",
            json!({}),
        )
        .await;
    assert_eq!(after["metadata"]["uid"], node["metadata"]["uid"]);
    assert_eq!(renewed["metadata"]["uid"], lease["metadata"]["uid"]);
    assert_ne!(
        renewed["metadata"]["resourceVersion"],
        lease["metadata"]["resourceVersion"]
    );
    assert_eq!(bytes, fs::read(&file).unwrap());
    assert_eq!(
        s.json(s.admin(), "DELETE", "/api/v1/nodes/worker", json!({}))
            .await
            .0,
        200
    );
    agent.reconcile().await.unwrap();
    let (_, replacement) = s
        .json(s.admin(), "GET", "/api/v1/nodes/worker", json!({}))
        .await;
    let (_, repaired) = s
        .json(
            s.admin(),
            "GET",
            "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/worker",
            json!({}),
        )
        .await;
    assert_ne!(replacement["metadata"]["uid"], node["metadata"]["uid"]);
    assert_eq!(repaired["metadata"]["uid"], lease["metadata"]["uid"]);
    assert_eq!(
        repaired["metadata"]["ownerReferences"][0]["uid"],
        replacement["metadata"]["uid"]
    );
}

#[tokio::test]
async fn agent_rejects_invalid_token_ca_identity_rebinding_and_insecure_origins() {
    let root = tempfile::tempdir().unwrap();
    let s = Server::start(root.path()).await;
    let agent_root = tempfile::tempdir().unwrap();
    let mut c = config(&s, agent_root.path(), true);
    c.token = Some("wrong-token-with-at-least-thirty-two-characters".into());
    assert!(matches!(
        Agent::connect(c).await,
        Err(h3s_kubelet::Error::Status(401))
    ));
    let file = agent_root.path().join("node-state/agent/identity.json");
    let pending: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    assert!(pending["certificate_pem"].is_null());
    let agent = Agent::connect(config(&s, agent_root.path(), true))
        .await
        .unwrap();
    drop(agent);
    let bytes = fs::read(&file).unwrap();
    let mut changed = config(&s, agent_root.path(), false);
    changed.node_name = "renamed".into();
    assert!(Agent::connect(changed).await.is_err());
    assert_eq!(bytes, fs::read(&file).unwrap());
    let other = tempfile::tempdir().unwrap();
    let foreign = Server::start(other.path()).await;
    let mut changed = config(&s, agent_root.path(), false);
    fs::write(&changed.ca_file, foreign.pki.ca_pem()).unwrap();
    assert!(Agent::connect(changed).await.is_err());
    assert_eq!(bytes, fs::read(&file).unwrap());
    for server in [
        "http://localhost:6443",
        "https://user:password@localhost",
        "https://localhost/api",
        "https://localhost?token=x",
    ] {
        let mut changed = config(&s, agent_root.path(), false);
        changed.servers = vec![server.into()];
        assert!(Agent::connect(changed).await.is_err(), "{server}");
    }
    let fresh = tempfile::tempdir().unwrap();
    changed = config(&s, fresh.path(), true);
    fs::write(&changed.ca_file, foreign.pki.ca_pem()).unwrap();
    assert!(matches!(
        Agent::connect(changed).await,
        Err(h3s_kubelet::Error::Transport(_))
    ));
}

const WORKER_LEASE: &str = "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/worker";

/// # Panics
/// Panics when an existing identity does not survive a server list change with the same CA.
#[tokio::test]
async fn agent_identity_survives_server_list_changes_with_same_ca() {
    let root = tempfile::tempdir();
    assert!(root.is_ok(), "server root: {:?}", root.as_ref().err());
    let Ok(root) = root else {
        return;
    };
    let s = Server::start(root.path()).await;
    let agent_root = tempfile::tempdir();
    assert!(
        agent_root.is_ok(),
        "agent root: {:?}",
        agent_root.as_ref().err()
    );
    let Ok(agent_root) = agent_root else {
        return;
    };
    let initial = Agent::connect(config(&s, agent_root.path(), true)).await;
    assert!(initial.is_ok(), "initial enrollment: {:?}", initial.err());
    drop(initial);
    let mut moved = config(&s, agent_root.path(), false);
    moved.servers = vec![s.endpoint(), "https://other.example:6443/".to_owned()];
    let migrated = Agent::connect(moved).await;
    assert!(migrated.is_ok(), "server list change: {:?}", migrated.err());
}

fn lease_revision(value: &Value) -> Option<&str> {
    value
        .pointer("/metadata/resourceVersion")
        .and_then(Value::as_str)
}

async fn proxy_health(server: &Server) -> (u16, String) {
    let response = server
        .raw(
            server.admin(),
            "GET",
            "/api/v1/nodes/worker/proxy/healthz",
            json!({}),
            &[],
        )
        .await;
    let code = response.status().as_u16();
    let bytes = match response.into_body().collect().await {
        Ok(body) => body.to_bytes(),
        Err(_) => return (code, String::new()),
    };
    (code, String::from_utf8_lossy(&bytes).into_owned())
}

async fn wait_health(server: &Server) -> bool {
    timeout(Duration::from_secs(10), async {
        loop {
            if proxy_health(server).await == (200, "ok\n".to_owned()) {
                return;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .is_ok()
}

async fn wait_disconnected(hub: &Arc<h3s_supervisor::Hub>) -> bool {
    timeout(Duration::from_secs(5), async {
        while hub.connected("worker") {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .is_ok()
}

async fn connect_three(servers: [&Server; 3], root: &Path) -> Option<Arc<Agent>> {
    let first = servers.first()?;
    let mut cfg = config(first, root, true);
    cfg.servers = servers.iter().map(|server| server.endpoint()).collect();
    let agent = Agent::connect(cfg).await.ok()?;
    Some(Arc::new(agent))
}

async fn lease_revision_at(server: &Server) -> Option<String> {
    lease_revision(
        &server
            .json(server.admin(), "GET", WORKER_LEASE, json!({}))
            .await
            .1,
    )
    .map(str::to_owned)
}

/// # Panics
/// Panics when dropping the primary server does not release its hub or advance the lease.
async fn failover_heartbeat_phase(first: Server, second: &Server, agent: &Agent) {
    let before = lease_revision_at(second).await;
    let first_hub = Arc::clone(&first.supervisor);
    drop(first);
    assert!(
        wait_disconnected(&first_hub).await,
        "dropped server hub reservation clears"
    );
    let heartbeat = agent.reconcile().await;
    assert!(heartbeat.is_ok(), "heartbeat failover: {heartbeat:?}");
    let after = lease_revision_at(second).await;
    assert!(
        before.is_some() && after.is_some() && before != after,
        "lease heartbeat advanced through surviving server: {before:?} -> {after:?}"
    );
}

/// # Panics
/// Panics when three-server tunnel fanout, heartbeat failover or release fails.
#[tokio::test]
async fn agent_fans_tunnels_to_three_shared_apis_and_fails_over_heartbeat() {
    let fixture = shared_three().await;
    assert!(fixture.is_some(), "three-server fixture must start");
    let Some((_dir, [first, second, third])) = fixture else {
        return;
    };
    let root = tempfile::tempdir();
    assert!(root.is_ok(), "agent root: {:?}", root.as_ref().err());
    let Ok(root) = root else {
        return;
    };
    let agent = connect_three([&first, &second, &third], root.path()).await;
    assert!(agent.is_some(), "multi-endpoint agent must connect");
    let Some(agent) = agent else {
        return;
    };
    let runner = tokio::spawn({
        let agent = Arc::clone(&agent);
        async move {
            drop(agent.run().await);
        }
    });
    let healthy =
        wait_health(&first).await && wait_health(&second).await && wait_health(&third).await;
    assert!(healthy, "proxy healthz must work on all three servers");
    failover_heartbeat_phase(first, &second, &agent).await;
    assert!(
        wait_health(&second).await && wait_health(&third).await,
        "surviving proxy healthz"
    );
    runner.abort();
    let joined = runner.await;
    assert!(joined.is_err(), "agent run task must stop on abort");
    drop(agent);
    assert!(
        wait_disconnected(&second.supervisor).await && wait_disconnected(&third.supervisor).await,
        "agent stop must release surviving tunnels"
    );
}
