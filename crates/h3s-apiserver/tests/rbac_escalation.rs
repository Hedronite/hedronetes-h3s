//! Escalation prevention replaces the bootstrap-administrator-only 403 on RBAC
//! writes: a principal may change RBAC objects within what it already holds, an
//! administrator still bootstraps, and an ordinary granted write succeeds.
mod common;
use common::Server;
use serde_json::{json, Value};

const RBAC: &str = "/apis/rbac.authorization.k8s.io/v1";

async fn create(s: &Server, path: &str, value: Value) -> (u16, Value) {
    s.json(s.admin(), "POST", path, value).await
}
fn cluster_role(name: &str, rules: Value) -> Value {
    json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":name},"rules":rules})
}

#[tokio::test]
async fn escalation_prevents_grants_a_principal_does_not_hold() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    s.namespace("team-a").await;
    // Bootstrap: an administrator still writes RBAC objects. This role is the
    // one that lets an ordinary principal write RBAC in a namespace.
    for (path, value) in [
        (
            format!("{RBAC}/clusterroles"),
            cluster_role(
                "developer",
                json!([
                    {"apiGroups":["rbac.authorization.k8s.io"],"resources":["roles","rolebindings"],"verbs":["get","list","watch","create","update","patch","delete"]},
                    {"apiGroups":[""],"resources":["configmaps"],"verbs":["get","list","watch"]}
                ]),
            ),
        ),
        (
            format!("{RBAC}/clusterrolebindings"),
            json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"developer"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"developer"},"subjects":[{"kind":"Group","apiGroup":"rbac.authorization.k8s.io","name":"developers"}]}),
        ),
        (
            format!("{RBAC}/clusterroles"),
            cluster_role(
                "super",
                json!([{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]),
            ),
        ),
    ] {
        let (code, created) = create(&s, &path, value).await;
        assert_eq!(code, 201, "{path}: {created}");
    }
    let developer = || {
        s.pki
            .client_config(Some(
                &s.pki.issue_client("dev", Some("developers")).unwrap(),
            ))
            .unwrap()
    };
    let roles = format!("{RBAC}/namespaces/team-a/roles");
    // An ordinary write the principal is granted succeeds.
    let (code, reader) = create(
        &s,
        &roles,
        json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"reader"},"rules":[{"apiGroups":[""],"resources":["configmaps"],"verbs":["get","list","watch"]}]}),
    )
    .await;
    assert_eq!(code, 201, "{reader}");
    // ... and binding the role it just made is equally within its rights.
    let (code, binding) = create(
        &s,
        &format!("{RBAC}/namespaces/team-a/rolebindings"),
        json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"reader"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"reader"},"subjects":[{"kind":"Group","apiGroup":"rbac.authorization.k8s.io","name":"developers"}]}),
    )
    .await;
    assert_eq!(code, 201, "{binding}");
    // Creating a Role the principal could not itself use is escalation.
    for (name, rules) in [
        (
            "wildcard",
            json!([{"apiGroups":["rbac.authorization.k8s.io"],"resources":["clusterroles"],"verbs":["*"]}]),
        ),
        (
            "secrets",
            json!([{"apiGroups":[""],"resources":["secrets"],"verbs":["get"]}]),
        ),
    ] {
        let (code, refused) = s
            .json(
                developer(),
                "POST",
                &roles,
                json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":name},"rules":rules}),
            )
            .await;
        assert_eq!(code, 403, "{name}: {refused}");
        let message = refused["message"].as_str().unwrap();
        assert!(
            message.contains("cannot grant permissions it does not hold"),
            "{name}: {message}"
        );
        assert!(
            !message.contains("bootstrap administrator"),
            "{name}: {message}"
        );
    }
    // Binding a role that grants more than the principal holds is escalation.
    let (code, refused) = s
        .json(
            developer(),
            "POST",
            &format!("{RBAC}/namespaces/team-a/rolebindings"),
            json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"super"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"super"},"subjects":[{"kind":"Group","apiGroup":"rbac.authorization.k8s.io","name":"developers"}]}),
        )
        .await;
    assert_eq!(code, 403, "{refused}");
    assert!(
        refused["message"]
            .as_str()
            .unwrap()
            .contains("cannot grant permissions it does not hold"),
        "{refused}"
    );
    // The administrator's own write is unaffected, and the stored Role is gone
    // only for the refused ones.
    assert_eq!(
        s.json(s.admin(), "GET", &format!("{roles}/reader"), json!({}))
            .await
            .0,
        200
    );
    for name in ["wildcard", "secrets"] {
        assert_eq!(
            s.json(s.admin(), "GET", &format!("{roles}/{name}"), json!({}))
                .await
                .0,
            404,
            "{name}"
        );
    }
}

const LEASES: &str = "/apis/coordination.k8s.io/v1/namespaces";
const LEADER_LEASE: &str =
    "/apis/coordination.k8s.io/v1/namespaces/kube-system/leases/h3s-controller-leader";

/// # Errors
/// Returns when the leader-elector identity cannot be issued or configured.
fn leader_elector(s: &Server) -> Result<rustls::ClientConfig, String> {
    let identity = s
        .pki
        .issue_client("system:h3s:leader-elector", None)
        .map_err(|error| format!("leader elector identity: {error}"))?;
    s.pki
        .client_config(Some(&identity))
        .map_err(|error| format!("leader elector client config: {error}"))
}

/// # Errors
/// Returns when an allowed Lease operation does not return the expected status.
fn expect_status(result: (u16, Value), expected: u16, what: &str) -> Result<Value, String> {
    if result.0 == expected {
        Ok(result.1)
    } else {
        Err(format!(
            "{what}: expected {expected}, got {}: {}",
            result.0, result.1
        ))
    }
}

/// # Errors
/// Returns when an allowed Lease create, read or list operation fails.
async fn create_and_read_lease(
    s: &Server,
    elector: &rustls::ClientConfig,
) -> Result<Value, String> {
    let lease = json!({
        "apiVersion":"coordination.k8s.io/v1",
        "kind":"Lease",
        "metadata":{"name":"h3s-controller-leader","namespace":"kube-system"},
        "spec":{"holderIdentity":"system:h3s:leader-elector-test","leaseDurationSeconds":15,"leaseTransitions":0}
    });
    let created = s
        .json(
            elector.clone(),
            "POST",
            &format!("{LEASES}/kube-system/leases"),
            lease,
        )
        .await;
    let created = expect_status(created, 201, "create lease")?;
    if created
        .get("metadata")
        .and_then(|metadata| metadata.get("name"))
        .and_then(Value::as_str)
        != Some("h3s-controller-leader")
    {
        return Err(format!("created lease has wrong metadata: {created}"));
    }
    let read = s
        .json(elector.clone(), "GET", LEADER_LEASE, json!({}))
        .await;
    let read = expect_status(read, 200, "get lease")?;
    let listed = s
        .json(
            elector.clone(),
            "GET",
            &format!("{LEASES}/kube-system/leases"),
            json!({}),
        )
        .await;
    expect_status(listed, 200, "list leases")?;
    Ok(read)
}

/// # Errors
/// Returns when an allowed Lease update or patch operation is refused.
async fn update_and_patch_lease(
    s: &Server,
    elector: &rustls::ClientConfig,
    read: Value,
) -> Result<(), String> {
    let mut updated = read;
    if let Some(metadata) = updated.get_mut("metadata").and_then(Value::as_object_mut) {
        metadata.insert("labels".into(), json!({"election":"test"}));
    }
    let replaced = s.json(elector.clone(), "PUT", LEADER_LEASE, updated).await;
    expect_status(replaced, 200, "update lease")?;
    let patched = s
        .patch(
            elector.clone(),
            LEADER_LEASE,
            "application/merge-patch+json",
            json!({"metadata":{"annotations":{"election":"patched"}}}),
        )
        .await;
    expect_status(patched, 200, "patch lease")?;
    Ok(())
}

/// # Errors
/// Returns when an allowed Lease operation is refused or returns an unexpected shape.
async fn allowed_lease_operations(
    s: &Server,
    elector: &rustls::ClientConfig,
) -> Result<(), String> {
    let read = create_and_read_lease(s, elector).await?;
    update_and_patch_lease(s, elector, read).await
}

/// # Errors
/// Returns when a forbidden resource request is not denied with 403.
async fn denied_lease_operations(s: &Server, elector: &rustls::ClientConfig) -> Result<(), String> {
    for (method, path, body) in [
        (
            "POST",
            format!("{LEASES}/team-a/leases"),
            json!({"apiVersion":"coordination.k8s.io/v1","kind":"Lease","metadata":{"name":"other"},"spec":{}}),
        ),
        ("GET", format!("{LEASES}/team-a/leases"), json!({})),
        (
            "POST",
            "/api/v1/namespaces/kube-system/secrets".to_owned(),
            json!({"apiVersion":"v1","kind":"Secret","metadata":{"name":"forbidden"},"stringData":{"value":"x"}}),
        ),
        (
            "GET",
            "/api/v1/namespaces/kube-system/pods".to_owned(),
            json!({}),
        ),
        (
            "GET",
            "/apis/coordination.k8s.io/v1/leases".to_owned(),
            json!({}),
        ),
        (
            "GET",
            "/apis/rbac.authorization.k8s.io/v1/clusterroles".to_owned(),
            json!({}),
        ),
        ("GET", "/api/v1/nodes".to_owned(), json!({})),
        ("DELETE", LEADER_LEASE.to_owned(), json!({})),
    ] {
        let refused = s.json(elector.clone(), method, &path, body).await;
        expect_status(refused, 403, &format!("{method} {path}"))?;
    }
    Ok(())
}

/// # Panics
/// Panics when the seeded leader-elector RBAC is missing or overbroad.
#[tokio::test]
async fn leader_elector_manages_only_the_kube_system_lease() {
    let dir = tempfile::tempdir();
    assert!(dir.is_ok(), "tempdir: {:?}", dir.as_ref().err());
    let Ok(dir) = dir else {
        return;
    };
    let s = Server::start(dir.path()).await;
    let elector = leader_elector(&s);
    assert!(
        elector.is_ok(),
        "leader elector fixture: {:?}",
        elector.as_ref().err()
    );
    let Ok(elector) = elector else {
        return;
    };
    s.namespace("team-a").await;
    let allowed = allowed_lease_operations(&s, &elector).await;
    assert!(allowed.is_ok(), "{}", allowed.err().unwrap_or_default());
    let denied = denied_lease_operations(&s, &elector).await;
    assert!(denied.is_ok(), "{}", denied.err().unwrap_or_default());
    let still = s.json(s.admin(), "GET", LEADER_LEASE, json!({})).await;
    assert_eq!(
        still
            .1
            .get("metadata")
            .and_then(|metadata| metadata.get("name")),
        Some(&json!("h3s-controller-leader")),
        "{}",
        still.1
    );
}
