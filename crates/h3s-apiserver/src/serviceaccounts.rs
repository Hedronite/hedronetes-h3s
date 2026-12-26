#![expect(
    clippy::expect_used,
    reason = "API object lookups are validated by the request path before this module unwraps them"
)]
//! Pod ServiceAccount admission: the account must exist and permit what the
//! Pod references. No token is projected: until TokenRequest and bearer
//! authentication exist the API would only refuse it, and the runtime profile
//! keeps `automountServiceAccountToken` false to match.
use crate::{key, object, resources::RESOURCES, Failure, Result};
use h3s_storage::Storage;
use serde_json::{json, Value};
use std::{collections::BTreeSet, sync::Arc};

fn denied(message: &str) -> Failure {
    Failure::new(403, "Forbidden", message)
}
fn items(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

/// # Errors
/// Returns `403` for mirror Pods or `422` for an invalid `serviceAccountName`.
///
/// # Panics
/// Panics only if the built-in ServiceAccount resource entry is absent.
fn validated_account_name(pod: &Value) -> Result<&str> {
    if pod
        .get("metadata")
        .and_then(|m| m.get("annotations"))
        .and_then(|a| a.get("kubernetes.io/config.mirror"))
        .is_some()
    {
        return Err(denied("mirror Pod admission is not implemented"));
    }
    let name = pod
        .get("spec")
        .and_then(|s| s.get("serviceAccountName"))
        .and_then(Value::as_str)
        .unwrap_or("default");
    let resource = RESOURCES
        .iter()
        .find(|r| r.kind == "ServiceAccount")
        .expect("ServiceAccount resource");
    if !resource.valid_name(name) {
        return Err(Failure::new(422, "Invalid", "invalid serviceAccountName"));
    }
    Ok(name)
}

/// # Errors
/// Returns `403` when the ServiceAccount does not exist or is terminating.
/// # Errors
/// Returns decode errors or `403` when the ServiceAccount is terminating.
fn ensure_account_active(saved: h3s_storage::StoredObject) -> Result<Value> {
    let account = object(saved)?;
    if account
        .get("metadata")
        .and_then(|m| m.get("deletionTimestamp"))
        .is_some_and(|v| !v.is_null())
    {
        return Err(denied("Pod service account is terminating"));
    }
    Ok(account)
}

/// # Errors
/// Returns `403` when the ServiceAccount is missing or terminating, or storage errors.
async fn load_active_account(
    store: &Arc<dyn Storage>,
    namespace: &str,
    name: &str,
) -> Result<Value> {
    let account = store
        .get(&key(format!(
            "/registry/serviceaccounts/{namespace}/{name}"
        ))?)
        .await?
        .ok_or_else(|| denied("Pod service account does not exist in its namespace"))?;
    ensure_account_active(account)
}

fn apply_account_defaults(spec: &mut Value, account: &Value) {
    if items(&spec["imagePullSecrets"]).next().is_none() && !account["imagePullSecrets"].is_null() {
        spec["imagePullSecrets"] = account["imagePullSecrets"].clone();
    }
    if spec["automountServiceAccountToken"] == true {
        project_token(spec);
    }
}

fn enforces_mountable_secrets(account: &Value) -> bool {
    account
        .get("metadata")
        .and_then(|m| m.get("annotations"))
        .and_then(|a| a.get("kubernetes.io/enforce-mountable-secrets"))
        .and_then(Value::as_str)
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("t"))
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// # Panics
/// Panics when a precondition or fixture check fails.
pub async fn admit(store: &Arc<dyn Storage>, namespace: &str, pod: &mut Value) -> Result<()> {
    let name = validated_account_name(pod)?.to_owned();
    let account = load_active_account(store, namespace, &name).await?;
    let spec = &mut pod["spec"];
    apply_account_defaults(spec, &account);
    if enforces_mountable_secrets(&account) {
        validate_secret_references(spec, &account)?;
    }
    Ok(())
}
/// # Panics
/// Panics when a precondition or fixture check fails.
/// The upstream projection a Pod with `automountServiceAccountToken` carries:
/// the bound token, the cluster CA and the namespace, mounted read-only at the
/// documented path in every container. The kubelet materialises exactly this
/// shape, and admission names it in the stored Pod so what runs is visible.
fn project_token(spec: &mut Value) {
    const MOUNT_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
    let existing = spec["volumes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|v| !v["projected"].is_null())
        .filter_map(|v| v["name"].as_str().map(str::to_owned))
        .next();
    let name = existing.unwrap_or_else(|| {
        format!(
            "kube-api-access-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..5]
        )
    });
    let Some(spec) = spec.as_object_mut() else {
        return;
    };
    if spec
        .get("volumes")
        .and_then(Value::as_array)
        .is_none_or(|v| !v.iter().any(|v| v["name"].as_str() == Some(name.as_str())))
    {
        spec.entry("volumes")
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .expect("volumes array")
            .push(json!({"name":name,"projected":{"defaultMode":420,"sources":[
                {"serviceAccountToken":{"expirationSeconds":3607,"path":"token"}},
                {"configMap":{"name":"kube-root-ca.crt","items":[{"key":"ca.crt","path":"ca.crt"}]}},
                {"downwardAPI":{"items":[{"path":"namespace","fieldRef":{"apiVersion":"v1","fieldPath":"metadata.namespace"}}]}}
            ]}}));
    }
    for field in ["containers", "initContainers"] {
        for container in spec
            .get_mut(field)
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            let mounts = container
                .as_object_mut()
                .expect("container object")
                .entry("volumeMounts")
                .or_insert_with(|| json!([]));
            let mounts = mounts.as_array_mut().expect("volumeMounts array");
            if !mounts.iter().any(|m| m["mountPath"] == MOUNT_PATH) {
                mounts.push(json!({"name":name,"readOnly":true,"mountPath":MOUNT_PATH}));
            }
        }
    }
}
fn secret_names(value: &Value) -> BTreeSet<&str> {
    items(value)
        .filter_map(|v| v.get("name").and_then(Value::as_str))
        .collect()
}

fn collect_volume_secret_refs<'a>(spec: &'a Value, refs: &mut Vec<&'a str>) {
    for volume in items(&spec["volumes"]) {
        if let Some(name) = volume
            .get("secret")
            .and_then(|s| s.get("secretName"))
            .and_then(Value::as_str)
        {
            refs.push(name);
        }
        for source in items(&volume["projected"]["sources"]) {
            if let Some(name) = source
                .get("secret")
                .and_then(|s| s.get("name"))
                .and_then(Value::as_str)
            {
                refs.push(name);
            }
        }
    }
}

fn collect_container_env_refs<'a>(container: &'a Value, refs: &mut Vec<&'a str>) {
    for env in items(&container["env"]) {
        if let Some(name) = env
            .get("valueFrom")
            .and_then(|v| v.get("secretKeyRef"))
            .and_then(|s| s.get("name"))
            .and_then(Value::as_str)
        {
            refs.push(name);
        }
    }
    for env in items(&container["envFrom"]) {
        if let Some(name) = env
            .get("secretRef")
            .and_then(|s| s.get("name"))
            .and_then(Value::as_str)
        {
            refs.push(name);
        }
    }
}

fn collect_container_secret_refs<'a>(spec: &'a Value, refs: &mut Vec<&'a str>) {
    for field in ["containers", "initContainers", "ephemeralContainers"] {
        for container in items(&spec[field]) {
            collect_container_env_refs(container, refs);
        }
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_secret_references(spec: &Value, account: &Value) -> Result<()> {
    let allowed = secret_names(&account["secrets"]);
    let pulls = secret_names(&account["imagePullSecrets"]);
    let mut refs = Vec::new();
    collect_volume_secret_refs(spec, &mut refs);
    collect_container_secret_refs(spec, &mut refs);
    if refs.iter().any(|name| !allowed.contains(name)) {
        return Err(denied(
            "Pod references a secret not allowed by its service account",
        ));
    }
    if items(&spec["imagePullSecrets"]).any(|v| {
        v.get("name")
            .and_then(Value::as_str)
            .is_none_or(|n| !pulls.contains(n))
    }) {
        return Err(denied(
            "Pod references an image pull secret not allowed by its service account",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stored;

    /// # Panics
    /// Panics if active or terminating ServiceAccount checks differ.
    #[test]
    fn ensure_account_active_accepts_live_and_rejects_terminating() {
        let sa_key = key("/registry/serviceaccounts/default/app".into());
        assert!(sa_key.is_ok(), "key");
        let Ok(sa_key) = sa_key else { return };
        let live = stored(sa_key.clone(), &json!({"metadata": {"name": "app"}}));
        assert!(live.is_ok(), "live stored");
        let Ok(live) = live else { return };
        assert!(ensure_account_active(live).is_ok(), "live account allowed");
        let term = stored(
            sa_key,
            &json!({"metadata": {"name": "app", "deletionTimestamp": "2026-01-01T00:00:00Z"}}),
        );
        assert!(term.is_ok(), "term stored");
        let Ok(term) = term else { return };
        assert_eq!(
            ensure_account_active(term).err().map(|f| f.code),
            Some(403),
            "terminating account rejected"
        );
    }

    /// # Panics
    /// Panics if mountable-secrets annotation parsing differs from truthy values.
    #[test]
    fn enforces_mountable_secrets_matches_truthy_values_only() {
        let acct = |val: &str| json!({"metadata": {"annotations": {"kubernetes.io/enforce-mountable-secrets": val}}});
        for truthy in ["1", "true", "TRUE", "t", "T"] {
            assert!(
                enforces_mountable_secrets(&acct(truthy)),
                "{truthy} must enforce"
            );
        }
        for falsy in ["0", "false", "no", ""] {
            assert!(
                !enforces_mountable_secrets(&acct(falsy)),
                "{falsy} must not enforce"
            );
        }
        assert!(
            !enforces_mountable_secrets(&json!({"metadata": {}})),
            "absent must not enforce"
        );
    }
}
