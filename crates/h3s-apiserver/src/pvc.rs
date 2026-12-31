//! Local-path claim binding. The single-server API is also the provisioner: a
//! claim naming a StorageClass whose provisioner is `h3s.io/local-path` gets a
//! node-local PersistentVolume, exactly as the Service write owns its ClusterIP.
//! The volume carries no node affinity, so the claim can run on any node and the
//! kubelet creates the directory on whichever node mounts it.
use crate::{key, object, stored, Failure, Result};
use h3s_storage::{Error, ListSelect, Storage};
use serde_json::{json, Value};
use std::sync::Arc;

/// The one provisioner this API implements.
pub const PROVISIONER: &str = "h3s.io/local-path";
/// The directory the provisioner hands out; the kubelet creates the leaf.
pub const BASE: &str = "/var/lib/hedronetes/local-path";

struct ClaimIdentity {
    namespace: String,
    name: String,
    uid: String,
}

fn invalid(message: impl Into<String>) -> Failure {
    Failure::new(422, "Invalid", message)
}
/// The directory a claim owns, on whichever node mounts it.
pub fn path(namespace: &str, claim: &str) -> String {
    format!("{BASE}/{namespace}_{claim}")
}
fn bytes(value: &Value) -> Option<i64> {
    value
        .as_str()
        .and_then(h3s_api::quantity::Quantity::parse)
        .and_then(|q| q.as_bytes())
}
/// # Errors
/// Returns an error when the operation or validation fails.
async fn get(store: &Arc<dyn Storage>, path: String) -> Result<Option<Value>> {
    store.get(&key(path)?).await?.map(object).transpose()
}
fn bound(value: &mut Value, volume: &Value, name: &str) {
    let requested = value["spec"]["resources"]["requests"]["storage"].clone();
    value["spec"]["volumeName"] = json!(name);
    value["status"] = json!({
        "phase": "Bound",
        "accessModes": volume["spec"]["accessModes"],
        "capacity": {"storage": volume["spec"]["capacity"]["storage"].as_str().map(str::to_owned).unwrap_or_else(|| requested.as_str().unwrap_or("").to_owned())},
    });
}
/// # Errors
/// Returns 422 when the claim is missing a required metadata field.
fn required_meta(value: &Value, field: &str, message: &str) -> Result<String> {
    value
        .get("metadata")
        .and_then(|m| m.get(field))
        .and_then(Value::as_str)
        .filter(|n| !n.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| invalid(message))
}
/// # Errors
/// Returns 422 when the claim is missing namespace or name.
fn claim_identity(value: &Value) -> Result<ClaimIdentity> {
    Ok(ClaimIdentity {
        namespace: required_meta(value, "namespace", "a claim requires a namespace")?,
        name: required_meta(value, "name", "a claim requires a name")?,
        uid: value
            .get("metadata")
            .and_then(|m| m.get("uid"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
    })
}
fn claim_ref_matches(volume: &Value, claim: &ClaimIdentity) -> bool {
    let Some(claim_ref) = volume
        .get("spec")
        .and_then(|s| s.get("claimRef"))
        .filter(|v| !v.is_null())
    else {
        return true;
    };
    claim_ref.get("uid").and_then(Value::as_str) == Some(claim.uid.as_str())
        && claim_ref.get("namespace").and_then(Value::as_str) == Some(claim.namespace.as_str())
}
/// # Errors
/// Returns 422 if the requested PersistentVolume is absent or bound to another claim.
async fn bind_existing_pv(
    store: &Arc<dyn Storage>,
    value: &mut Value,
    claim: &ClaimIdentity,
    requested: &str,
) -> Result<()> {
    let volume = get(store, format!("/registry/persistentvolumes/{requested}"))
        .await?
        .ok_or_else(|| invalid("the requested PersistentVolume does not exist"))?;
    if !claim_ref_matches(&volume, claim) {
        return Err(invalid("the PersistentVolume is claimed by another object"));
    }
    bound(value, &volume, requested);
    Ok(())
}
fn non_empty_spec_str(value: &Value, field: &str) -> Option<String> {
    value
        .get("spec")
        .and_then(|s| s.get(field))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

const DEFAULT_CLASS_ANNOTATION: &str = "storageclass.kubernetes.io/is-default-class";
const BETA_DEFAULT_CLASS_ANNOTATION: &str = "storageclass.beta.kubernetes.io/is-default-class";

fn explicit_storage_class(value: &Value) -> Option<String> {
    value
        .get("spec")
        .and_then(|spec| spec.get("storageClassName"))
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn is_default_storage_class(value: &Value) -> bool {
    let annotations = value.pointer("/metadata/annotations");
    [DEFAULT_CLASS_ANNOTATION, BETA_DEFAULT_CLASS_ANNOTATION]
        .iter()
        .any(|key| {
            annotations
                .and_then(|labels| labels.get(*key))
                .and_then(Value::as_str)
                == Some("true")
        })
}

/// # Errors
/// Returns storage or decode errors while listing StorageClasses.
async fn storage_class_values(store: &Arc<dyn Storage>) -> Result<Vec<Value>> {
    let mut values = Vec::new();
    let mut selection = ListSelect::new("/registry/storageclasses/");
    loop {
        let page = store.list(selection.clone()).await?;
        selection.at_revision = Some(page.revision);
        for saved in page.items {
            values.push(object(saved)?);
        }
        let Some(cursor) = page.next_after else {
            return Ok(values);
        };
        selection.start_after = Some(cursor);
    }
}

/// Resolve the single default StorageClass; multiple defaults are ambiguous.
fn default_storage_class_name(classes: &[Value]) -> Option<String> {
    let mut defaults = classes
        .iter()
        .filter(|class| is_default_storage_class(class));
    let first = defaults.next()?;
    if defaults.next().is_some() {
        return None;
    }
    first
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// Bind an omitted or null storageClassName to the unique default class.
///
/// # Errors
/// Returns validation or storage errors from assigning or provisioning.
async fn bind_default_class(
    store: &Arc<dyn Storage>,
    value: &mut Value,
    claim: &ClaimIdentity,
) -> Result<()> {
    let classes = storage_class_values(store).await?;
    let Some(class_name) = default_storage_class_name(&classes) else {
        return Ok(());
    };
    let Some(spec) = value.get_mut("spec").and_then(Value::as_object_mut) else {
        return Ok(());
    };
    spec.insert("storageClassName".into(), json!(class_name));
    provision_claim(store, value, claim, &class_name).await
}
fn build_local_pv(value: &Value, claim: &ClaimIdentity, class: &Value, storage: i64) -> Value {
    let volume_name = format!("pvc-{}", claim.uid);
    let local = path(&claim.namespace, &claim.name);
    json!({
        "apiVersion": "v1",
        "kind": "PersistentVolume",
        "metadata": {
            "name": volume_name,
            "uid": uuid::Uuid::new_v4().to_string(),
            "creationTimestamp": crate::now(),
            "labels": {"app.kubernetes.io/managed-by": "h3s-local-path"},
        },
        "spec": {
            "capacity": {"storage": format!("{storage}")},
            "accessModes": value["spec"]["accessModes"],
            "persistentVolumeReclaimPolicy": "Delete",
            "storageClassName": class["metadata"]["name"],
            "volumeMode": value["spec"]["volumeMode"],
            "local": {"path": local},
            "claimRef": {
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "name": claim.name,
                "namespace": claim.namespace,
                "uid": claim.uid,
            },
        },
    })
}
/// # Errors
/// Returns storage errors other than `AlreadyExists`.
async fn create_pv_if_absent(
    store: &Arc<dyn Storage>,
    volume_name: &str,
    volume: &Value,
) -> Result<()> {
    match store
        .create(stored(
            key(format!("/registry/persistentvolumes/{volume_name}"))?,
            volume,
        )?)
        .await
    {
        Ok(_) | Err(Error::AlreadyExists(_)) => Ok(()),
        Err(error) => Err(error.into()),
    }
}
/// # Errors
/// Returns 422 for missing StorageClass or invalid storage quantity, or storage errors.
async fn provision_claim(
    store: &Arc<dyn Storage>,
    value: &mut Value,
    claim: &ClaimIdentity,
    class_name: &str,
) -> Result<()> {
    let class = get(store, format!("/registry/storageclasses/{class_name}"))
        .await?
        .ok_or_else(|| invalid("the named StorageClass does not exist"))?;
    if class.get("provisioner").and_then(Value::as_str) != Some(PROVISIONER) {
        return Ok(());
    }
    let storage = value
        .get("spec")
        .and_then(|s| s.get("resources"))
        .and_then(|r| r.get("requests"))
        .and_then(|r| r.get("storage"))
        .and_then(bytes)
        .ok_or_else(|| invalid("resources.requests.storage must be a resource quantity"))?;
    let volume = build_local_pv(value, claim, &class, storage);
    let volume_name = format!("pvc-{}", claim.uid);
    create_pv_if_absent(store, &volume_name, &volume).await?;
    bound(value, &volume, &volume_name);
    Ok(())
}

/// # Errors
/// Returns validation or storage errors while binding by storageClassName.
async fn bind_by_class(
    store: &Arc<dyn Storage>,
    value: &mut Value,
    claim: &ClaimIdentity,
) -> Result<()> {
    match explicit_storage_class(value) {
        Some(class_name) if class_name.is_empty() => Ok(()),
        Some(class_name) => provision_claim(store, value, claim, &class_name).await,
        None => bind_default_class(store, value, claim).await,
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// Bind the claim this write is creating, or provision one for it. A claim
/// whose class has another provisioner stays Pending, as in Kubernetes.
pub(crate) async fn bind(store: &Arc<dyn Storage>, value: &mut Value) -> Result<()> {
    let claim = claim_identity(value)?;
    if let Some(requested) = non_empty_spec_str(value, "volumeName") {
        return bind_existing_pv(store, value, &claim, &requested).await;
    }
    bind_by_class(store, value, &claim).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics when pre-bound claim validation or binding differs.
    #[tokio::test]
    async fn bind_handles_prebound_pv_and_validation_errors() {
        let sql = h3s_storage::SqliteStore::open(":memory:").await;
        assert!(sql.is_ok(), "open sqlite");
        let Ok(sql) = sql else { return };
        let store: Arc<dyn Storage> = Arc::new(sql);
        let mut no_ns = json!({"metadata": {"name": "c"}});
        assert_eq!(
            bind(&store, &mut no_ns).await.err().map(|f| f.code),
            Some(422),
            "missing ns"
        );

        let mut missing_pv = json!({
            "metadata": {"namespace": "default", "name": "c", "uid": "u1"},
            "spec": {"volumeName": "pv-missing"}
        });
        assert_eq!(
            bind(&store, &mut missing_pv).await.err().map(|f| f.code),
            Some(422),
            "missing pv"
        );

        let pv = json!({
            "apiVersion": "v1", "kind": "PersistentVolume",
            "metadata": {"name": "pv1"},
            "spec": {"capacity": {"storage": "1Gi"}, "accessModes": ["ReadWriteOnce"],
                     "claimRef": {"uid": "u1", "namespace": "default"}}
        });
        let pv_key = key("/registry/persistentvolumes/pv1".into());
        assert!(pv_key.is_ok(), "pv key");
        let Ok(pv_key) = pv_key else { return };
        let rec = stored(pv_key, &pv);
        assert!(rec.is_ok(), "pv stored");
        let Ok(rec) = rec else { return };
        assert!(store.create(rec).await.is_ok(), "pv created");

        let mut foreign = json!({
            "metadata": {"namespace": "other", "name": "c", "uid": "u2"},
            "spec": {"volumeName": "pv1"}
        });
        assert_eq!(
            bind(&store, &mut foreign).await.err().map(|f| f.code),
            Some(422),
            "foreign pv"
        );

        let mut matching = json!({
            "metadata": {"namespace": "default", "name": "c", "uid": "u1"},
            "spec": {"volumeName": "pv1"}
        });
        assert!(
            bind(&store, &mut matching).await.is_ok(),
            "matching pv binds"
        );
        assert_eq!(
            matching.get("status").and_then(|s| s.get("phase")),
            Some(&json!("Bound")),
            "status Bound"
        );
    }

    /// # Panics
    /// Panics when seeding fixture storage classes fails.
    async fn seed_storage_classes(store: &Arc<dyn Storage>, local_sc: &Value) {
        let other = json!({"apiVersion": "storage.k8s.io/v1", "kind": "StorageClass", "metadata": {"name": "ext"}, "provisioner": "other.io/csi"});
        for (p, doc) in [
            ("/registry/storageclasses/local", local_sc),
            ("/registry/storageclasses/ext", &other),
        ] {
            if let Ok(k) = key(p.into()) {
                if let Ok(rec) = stored(k, doc) {
                    assert!(store.create(rec).await.is_ok(), "create sc {p}");
                }
            }
        }
    }

    /// # Panics
    /// Panics when claimRef matching accepts a wrong namespace.
    #[test]
    fn claim_ref_matches_rejects_wrong_namespace() {
        let claim = ClaimIdentity {
            namespace: "default".into(),
            name: "c1".into(),
            uid: "u1".into(),
        };
        let wrong_ns = json!({"spec": {"claimRef": {"uid": "u1", "namespace": "other"}}});
        assert!(
            !claim_ref_matches(&wrong_ns, &claim),
            "wrong namespace rejected"
        );
    }

    /// # Panics
    /// Panics when default class resolution differs.
    #[test]
    fn default_storage_class_name_resolves_only_a_unique_default() {
        let local = json!({"metadata":{"name":"local-path","annotations":{"storageclass.kubernetes.io/is-default-class":"true"}}});
        assert_eq!(
            default_storage_class_name(&[local]),
            Some("local-path".into())
        );
        let beta = json!({"metadata":{"name":"legacy","annotations":{"storageclass.beta.kubernetes.io/is-default-class":"true"}}});
        assert_eq!(default_storage_class_name(&[beta]), Some("legacy".into()));
        let plain = json!({"metadata":{"name":"plain"}});
        let first = json!({"metadata":{"name":"a","annotations":{"storageclass.kubernetes.io/is-default-class":"true"}}});
        let second = json!({"metadata":{"name":"b","annotations":{"storageclass.kubernetes.io/is-default-class":"true"}}});
        assert_eq!(
            default_storage_class_name(std::slice::from_ref(&plain)),
            None
        );
        assert_eq!(default_storage_class_name(&[plain, first, second]), None);
    }

    /// # Panics
    /// Panics when explicit storageClassName presence classification differs.
    #[test]
    fn explicit_storage_class_distinguishes_absent_null_empty_and_name() {
        assert_eq!(explicit_storage_class(&json!({"spec":{}})), None);
        assert_eq!(
            explicit_storage_class(&json!({"spec":{"storageClassName":null}})),
            None
        );
        assert_eq!(
            explicit_storage_class(&json!({"spec":{"storageClassName":""}})),
            Some(String::new())
        );
        assert_eq!(
            explicit_storage_class(&json!({"spec":{"storageClassName":"local-path"}})),
            Some("local-path".into())
        );
    }

    /// # Panics
    /// Panics when omitted or null claims do not resolve the default class.
    #[tokio::test]
    async fn bind_resolves_absent_and_null_to_default_class() {
        let sql = h3s_storage::SqliteStore::open(":memory:")
            .await
            .expect("memory sqlite");
        let store: Arc<dyn Storage> = Arc::new(sql);
        let class = json!({"apiVersion":"storage.k8s.io/v1","kind":"StorageClass","metadata":{"name":"local","annotations":{"storageclass.kubernetes.io/is-default-class":"true"}},"provisioner":PROVISIONER});
        seed_storage_classes(&store, &class).await;
        let mut omitted = json!({"metadata":{"namespace":"default","name":"omitted","uid":"u1"},"spec":{"accessModes":["ReadWriteOnce"],"resources":{"requests":{"storage":"1Gi"}}}});
        assert!(bind(&store, &mut omitted).await.is_ok());
        assert_eq!(
            omitted
                .pointer("/spec/storageClassName")
                .and_then(Value::as_str),
            Some("local")
        );
        assert_eq!(
            omitted.pointer("/status/phase").and_then(Value::as_str),
            Some("Bound")
        );
        let mut null = json!({"metadata":{"namespace":"default","name":"null","uid":"u2"},"spec":{"accessModes":["ReadWriteOnce"],"storageClassName":null,"resources":{"requests":{"storage":"1Gi"}}}});
        assert!(bind(&store, &mut null).await.is_ok());
        assert_eq!(
            null.pointer("/spec/storageClassName")
                .and_then(Value::as_str),
            Some("local")
        );
        let mut named = json!({"metadata":{"namespace":"default","name":"named","uid":"u4"},"spec":{"accessModes":["ReadWriteOnce"],"storageClassName":"local","resources":{"requests":{"storage":"1Gi"}}}});
        assert!(bind(&store, &mut named).await.is_ok());
        assert_eq!(
            named.pointer("/status/phase").and_then(Value::as_str),
            Some("Bound")
        );
    }

    /// # Panics
    /// Panics when an explicit empty class binds to the default class.
    #[tokio::test]
    async fn bind_keeps_explicit_empty_class_pending() {
        let sql = h3s_storage::SqliteStore::open(":memory:")
            .await
            .expect("memory sqlite");
        let store: Arc<dyn Storage> = Arc::new(sql);
        let class = json!({"apiVersion":"storage.k8s.io/v1","kind":"StorageClass","metadata":{"name":"local","annotations":{"storageclass.kubernetes.io/is-default-class":"true"}},"provisioner":PROVISIONER});
        seed_storage_classes(&store, &class).await;
        let mut empty = json!({"metadata":{"namespace":"default","name":"empty","uid":"u3"},"spec":{"accessModes":["ReadWriteOnce"],"storageClassName":"","resources":{"requests":{"storage":"1Gi"}}}});
        assert!(bind(&store, &mut empty).await.is_ok());
        assert_eq!(
            empty
                .pointer("/spec/storageClassName")
                .and_then(Value::as_str),
            Some("")
        );
        assert!(empty.pointer("/status").is_none());
        assert!(get(&store, "/registry/persistentvolumes/pvc-u3".into())
            .await
            .ok()
            .flatten()
            .is_none());
    }

    /// # Panics
    /// Panics when local provisioning or foreign-provisioner handling differs.
    #[tokio::test]
    async fn provision_claim_handles_foreign_and_local_classes() {
        let sql = h3s_storage::SqliteStore::open(":memory:").await;
        assert!(sql.is_ok(), "sqlite");
        let Ok(sql) = sql else { return };
        let store: Arc<dyn Storage> = Arc::new(sql);
        let claim = ClaimIdentity {
            namespace: "default".into(),
            name: "c1".into(),
            uid: "u1".into(),
        };
        let sc = json!({"apiVersion": "storage.k8s.io/v1", "kind": "StorageClass", "metadata": {"name": "local"}, "provisioner": PROVISIONER});
        seed_storage_classes(&store, &sc).await;
        let mut ext = json!({"metadata": {"namespace": "default", "name": "c2", "uid": "u2"}, "spec": {"resources": {"requests": {"storage": "1Gi"}}}});
        assert!(
            provision_claim(&store, &mut ext, &claim, "ext")
                .await
                .is_ok(),
            "ext ok"
        );
        assert!(ext.get("status").is_none(), "foreign stays Pending");
        let mut local = json!({"metadata": {"namespace": "default", "name": "c1", "uid": "u1"}, "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Gi"}}}});
        assert!(
            provision_claim(&store, &mut local, &claim, "local")
                .await
                .is_ok(),
            "local ok"
        );
        assert_eq!(
            local.get("status").and_then(|s| s.get("phase")),
            Some(&json!("Bound")),
            "bound"
        );
        assert!(
            get(&store, "/registry/persistentvolumes/pvc-u1".into())
                .await
                .ok()
                .flatten()
                .is_some(),
            "pv saved"
        );
    }

    /// # Panics
    /// Panics if `build_local_pv` omits expected kind or volume name.
    #[test]
    fn build_local_pv_sets_kind_and_name() {
        let claim = ClaimIdentity {
            namespace: "default".into(),
            name: "c1".into(),
            uid: "u1".into(),
        };
        let pvc = json!({"spec": {"accessModes": ["ReadWriteOnce"]}});
        let sc = json!({"metadata": {"name": "local"}});
        let built = build_local_pv(&pvc, &claim, &sc, 1024);
        assert_eq!(
            built.get("kind"),
            Some(&json!("PersistentVolume")),
            "pv kind"
        );
        assert_eq!(
            built.get("metadata").and_then(|m| m.get("name")),
            Some(&json!("pvc-u1")),
            "pv name"
        );
    }
}
