//! API-owned relationship reads and node admission for M1. No node, controller,
//! or authorizer opens the registry directly. Decisions use persisted Pod state.
use crate::{resources::Target, Api, Failure, Result};
use h3s_auth::{node_annotation_allowed, node_label_allowed, User};
use h3s_storage::{EventKind, ListSelect, ResourceVersion, Storage, StoreKey, WatchEvent};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};

fn deny(message: &str) -> Failure {
    Failure::new(403, "Forbidden", message)
}
fn items(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}
fn equivalent(a: &Value, b: &Value) -> bool {
    let empty = |v: &Value| {
        v.is_null() || v.as_array().is_some_and(Vec::is_empty) || v.as_str() == Some("")
    };
    a == b || (empty(a) && empty(b))
}
fn assigned(pod: &Value, node: &str) -> bool {
    pod["spec"]["nodeName"].as_str() == Some(node)
}

fn push_ref(out: &mut BTreeSet<(String, String)>, kind: &str, value: &Value) {
    if let Some(name) = value.as_str().filter(|name| !name.is_empty()) {
        out.insert((kind.to_owned(), name.to_owned()));
    }
}

fn volume_references(volume: &Value, out: &mut BTreeSet<(String, String)>) {
    push_ref(
        out,
        "secrets",
        crate::json_at(volume, &["secret", "secretName"]),
    );
    push_ref(
        out,
        "configmaps",
        crate::json_at(volume, &["configMap", "name"]),
    );
    for source in items(crate::json_at(volume, &["projected", "sources"])) {
        push_ref(out, "secrets", crate::json_at(source, &["secret", "name"]));
        push_ref(
            out,
            "configmaps",
            crate::json_at(source, &["configMap", "name"]),
        );
    }
    push_ref(
        out,
        "secrets",
        crate::json_at(volume, &["csi", "nodePublishSecretRef", "name"]),
    );
}

fn container_references(container: &Value, out: &mut BTreeSet<(String, String)>) {
    for env in items(&container["env"]) {
        push_ref(
            out,
            "secrets",
            crate::json_at(env, &["valueFrom", "secretKeyRef", "name"]),
        );
        push_ref(
            out,
            "configmaps",
            crate::json_at(env, &["valueFrom", "configMapKeyRef", "name"]),
        );
    }
    for env in items(&container["envFrom"]) {
        push_ref(out, "secrets", crate::json_at(env, &["secretRef", "name"]));
        push_ref(
            out,
            "configmaps",
            crate::json_at(env, &["configMapRef", "name"]),
        );
    }
}

/// Resolve only typed references. Merely mentioning a name in arbitrary JSON
/// (annotations, commands, volume names, or literal env values) grants nothing.
pub(crate) fn pod_references(pod: &Value) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    let spec = &pod["spec"];
    for pull in items(&spec["imagePullSecrets"]) {
        push_ref(&mut out, "secrets", &pull["name"]);
    }
    for volume in items(&spec["volumes"]) {
        volume_references(volume, &mut out);
    }
    for field in ["containers", "initContainers", "ephemeralContainers"] {
        for container in items(&spec[field]) {
            container_references(container, &mut out);
        }
    }
    out
}

fn pod_key_parts(key: &str) -> Option<(&str, &str)> {
    let parts: Vec<&str> = key.split('/').collect();
    match parts.as_slice() {
        ["", "registry", "pods", namespace, name] => Some((*namespace, *name)),
        _ => None,
    }
}

#[derive(Default)]
struct PodEntry {
    uid: String,
    node: Option<String>,
    refs: BTreeSet<(String, String)>,
}

#[derive(Default)]
struct PodIndexState {
    synced: bool,
    pods: BTreeMap<(String, String), PodEntry>,
    references: BTreeMap<(String, String, String), BTreeSet<(String, String)>>,
}

impl PodIndexState {
    fn remove(&mut self, namespace: &str, name: &str) {
        let Some(entry) = self.pods.remove(&(namespace.to_owned(), name.to_owned())) else {
            return;
        };
        let Some(node) = entry.node else {
            return;
        };
        for (kind, resource) in entry.refs {
            let key = (namespace.to_owned(), kind, resource);
            let remove_key = if let Some(owners) = self.references.get_mut(&key) {
                owners.remove(&(node.clone(), entry.uid.clone()));
                owners.is_empty()
            } else {
                false
            };
            if remove_key {
                self.references.remove(&key);
            }
        }
    }

    fn upsert(&mut self, key: &str, value: &Value) {
        let Some((namespace, name)) = pod_key_parts(key) else {
            return;
        };
        self.remove(namespace, name);
        let uid = crate::json_at(value, &["metadata", "uid"])
            .as_str()
            .unwrap_or("")
            .to_owned();
        let node = crate::json_at(value, &["spec", "nodeName"])
            .as_str()
            .filter(|node| !node.is_empty())
            .map(str::to_owned);
        let refs = pod_references(value);
        if let Some(node) = &node {
            for (kind, resource) in &refs {
                self.references
                    .entry((namespace.to_owned(), kind.clone(), resource.clone()))
                    .or_default()
                    .insert((node.clone(), uid.clone()));
            }
        }
        self.pods.insert(
            (namespace.to_owned(), name.to_owned()),
            PodEntry { uid, node, refs },
        );
    }
}

/// Incremental in-memory Pod-reference index. It is built once at startup and
/// then updated synchronously on local Pod writes and by the registry watch.
pub(crate) struct PodRefIndex {
    state: RwLock<PodIndexState>,
}

impl PodRefIndex {
    pub(crate) fn empty() -> Self {
        Self {
            state: RwLock::new(PodIndexState::default()),
        }
    }

    fn from_state(state: PodIndexState) -> Self {
        Self {
            state: RwLock::new(state),
        }
    }

    pub(crate) fn invalidate(&self) {
        if let Ok(mut state) = self.state.write() {
            *state = PodIndexState::default();
        }
    }

    pub(crate) fn apply_local(&self, key: &StoreKey, value: Option<&Value>) -> bool {
        let Ok(mut state) = self.state.write() else {
            return false;
        };
        if let Some((namespace, name)) = pod_key_parts(key.as_str()) {
            match value {
                Some(value) => state.upsert(key.as_str(), value),
                None => state.remove(namespace, name),
            }
        }
        true
    }

    pub(crate) fn apply_event(&self, event: &WatchEvent) -> bool {
        let key = event
            .object
            .as_ref()
            .map(|object| object.key.as_str())
            .or_else(|| event.previous.as_ref().map(|object| object.key.as_str()));
        let Some(key) = key else {
            return false;
        };
        let Ok(mut state) = self.state.write() else {
            return false;
        };
        if event.kind == EventKind::Deleted {
            if let Some((namespace, name)) = pod_key_parts(key) {
                state.remove(namespace, name);
            }
            return true;
        }
        let Some(object) = event.object.as_ref() else {
            return false;
        };
        let Ok(value) = serde_json::from_slice::<Value>(&object.value) else {
            return false;
        };
        state.upsert(key, &value);
        true
    }

    pub(crate) fn replace(&self, replacement: &PodRefIndex) {
        let Ok(mut state) = self.state.write() else {
            return;
        };
        let Ok(mut other) = replacement.state.write() else {
            return;
        };
        *state = std::mem::take(&mut *other);
    }

    pub(crate) fn related(&self, node: &str, target: &Target, namespace: &str, name: &str) -> bool {
        let Ok(state) = self.state.read() else {
            return false;
        };
        if !state.synced {
            return false;
        }
        if target.resource.plural == "pods" {
            return state
                .pods
                .get(&(namespace.to_owned(), name.to_owned()))
                .and_then(|entry| entry.node.as_deref())
                .is_some_and(|assigned| assigned == node);
        }
        state
            .references
            .get(&(
                namespace.to_owned(),
                target.resource.plural.to_owned(),
                name.to_owned(),
            ))
            .is_some_and(|owners| owners.iter().any(|(owner, _)| owner == node))
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
pub(crate) async fn load_pods_at(
    store: &Arc<dyn Storage>,
    at: Option<ResourceVersion>,
) -> Result<PodRefIndex> {
    let mut state = PodIndexState::default();
    let mut snapshot = at;
    let mut select = ListSelect::new("/registry/pods/");
    select.at_revision = snapshot;
    loop {
        let page = store.list(select.clone()).await?;
        snapshot.get_or_insert(page.revision);
        for stored in page.items {
            let value = serde_json::from_slice::<Value>(&stored.value).map_err(|error| {
                Failure::new(500, "InternalError", format!("invalid stored Pod: {error}"))
            })?;
            state.upsert(stored.key.as_str(), &value);
        }
        let Some(next) = page.next_after else {
            break;
        };
        select.at_revision = Some(page.revision);
        select.start_after = Some(next);
    }
    state.synced = true;
    Ok(PodRefIndex::from_state(state))
}

/// # Errors
/// Returns an error when the operation or validation fails.
pub async fn related(api: &Api, node: &str, target: &Target, name: Option<&str>) -> Result<bool> {
    let (Some(namespace), Some(name)) = (target.namespace.as_deref(), name) else {
        return Ok(false);
    };
    if !target.resource.group.is_empty() {
        return Ok(false);
    }
    if target.resource.plural != "pods"
        && !matches!(target.resource.plural, "secrets" | "configmaps")
    {
        return Ok(false);
    }
    Ok(api.caches.pod_refs.related(node, target, namespace, name))
}

/// Relationship-based Secret/ConfigMap streams recheck before each emission.
/// A revoked relationship closes the stream; no subsequent body is delivered.
#[derive(Clone)]
pub struct ReadGuard {
    node: String,
    target: Target,
    name: String,
}
impl ReadGuard {
    pub fn new(node: &str, target: &Target, name: &str) -> Self {
        Self {
            node: node.into(),
            target: target.clone(),
            name: name.into(),
        }
    }
    /// # Errors
    /// Returns an error when the operation or validation fails.
    pub async fn check(&self, api: &Api) -> Result<()> {
        if related(api, &self.node, &self.target, Some(&self.name)).await? {
            Ok(())
        } else {
            Err(deny("node no longer has a Pod relationship to this object"))
        }
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// Always run for node identities, including when RBAC granted the write.
/// Call under the single-server admission lock, after applying status strategy.
pub fn admit(
    user: &User,
    target: &Target,
    verb: &str,
    value: &Value,
    old: Option<&Value>,
) -> Result<()> {
    let Some(node) = user.node_name() else {
        return Ok(());
    };
    match (target.resource.group, target.resource.kind) {
        ("", "Node") => admit_node(node, verb, value, old),
        ("node.k8s.io", "RuntimeClass") => Err(deny("nodes may not modify RuntimeClasses")),
        ("", "Pod") => admit_pod(node, target, verb, value, old),
        ("coordination.k8s.io", "Lease") => admit_lease(node, target, value),
        _ => Err(deny(
            "nodes may modify only their own Node, assigned Pods, and named lease",
        )),
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn node_identity_allowed(node: &str, verb: &str, value: &Value) -> Result<()> {
    if crate::json_at(value, &["metadata", "name"]) != node {
        return Err(deny(
            "a node may modify only its own Node and may not delete it",
        ));
    }
    if verb == "delete" {
        return Err(deny(
            "a node may modify only its own Node and may not delete it",
        ));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn node_owned_fields_allowed(value: &Value, old: &Value) -> Result<()> {
    if !node_spec_fields_allowed(value, old) {
        return Err(deny(
            "Node taints, scheduling fields, network allocation and configSource are administrator-managed",
        ));
    }
    if !node_metadata_fields_allowed(value, old) {
        return Err(deny(
            "nodes may not alter Node ownership or deletion metadata",
        ));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn node_admin_fields_allowed(value: &Value, old: &Value) -> Result<()> {
    if !node_labels_allowed(value, old) {
        return Err(deny(
            "nodes may not modify administrative Kubernetes labels",
        ));
    }
    if !node_annotations_allowed(value, old) {
        return Err(deny(
            "nodes may not modify administrative Kubernetes annotations",
        ));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn admit_node(node: &str, verb: &str, value: &Value, old: Option<&Value>) -> Result<()> {
    node_identity_allowed(node, verb, value)?;
    let empty = Value::Null;
    let old = old.unwrap_or(&empty);
    node_owned_fields_allowed(value, old)?;
    node_admin_fields_allowed(value, old)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn admit_pod(
    node: &str,
    target: &Target,
    verb: &str,
    value: &Value,
    old: Option<&Value>,
) -> Result<()> {
    let Some(old) = old else {
        return Err(deny("node mirror Pod creation is not implemented"));
    };
    if !assigned(old, node) {
        return Err(deny("node may modify only Pods assigned to itself"));
    }
    if verb == "delete" {
        return Ok(());
    }
    if target.subresource != Some("status") {
        return Err(deny("node Pod updates must use the status subresource"));
    }
    if crate::json_at(value, &["status", "resourceClaimStatuses"])
        != crate::json_at(old, &["status", "resourceClaimStatuses"])
    {
        return Err(deny("node may not alter Pod resource claim allocation"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn admit_lease(node: &str, target: &Target, value: &Value) -> Result<()> {
    let lease_name = value.pointer("/metadata/name").and_then(Value::as_str);
    if target.namespace.as_deref() != Some("kube-node-lease") || lease_name != Some(node) {
        return Err(deny(
            "node may modify only its named lease in kube-node-lease",
        ));
    }
    Ok(())
}

fn fields_equivalent(value: &Value, old: &Value, section: &str, fields: &[&str]) -> bool {
    let null = Value::Null;
    fields.iter().all(|field| {
        let current = value.get(section).and_then(|v| v.get(*field));
        let previous = old.get(section).and_then(|v| v.get(*field));
        equivalent(current.unwrap_or(&null), previous.unwrap_or(&null))
    })
}

fn node_spec_fields_allowed(value: &Value, old: &Value) -> bool {
    fields_equivalent(
        value,
        old,
        "spec",
        &[
            "podCIDR",
            "podCIDRs",
            "configSource",
            "taints",
            "unschedulable",
            "externalID",
            "providerID",
        ],
    )
}
fn node_metadata_fields_allowed(value: &Value, old: &Value) -> bool {
    fields_equivalent(
        value,
        old,
        "metadata",
        &[
            "ownerReferences",
            "finalizers",
            "deletionTimestamp",
            "deletionGracePeriodSeconds",
        ],
    )
}
fn metadata_map<'a>(value: &'a Value, field: &str) -> Option<&'a serde_json::Map<String, Value>> {
    value
        .get("metadata")
        .and_then(|metadata| metadata.get(field))
        .and_then(Value::as_object)
}

fn node_map_allowed(value: &Value, old: &Value, field: &str, allowed: fn(&str) -> bool) -> bool {
    let keys: BTreeSet<&str> = [value, old]
        .into_iter()
        .filter_map(|v| metadata_map(v, field))
        .flat_map(|map| map.keys().map(String::as_str))
        .collect();
    keys.into_iter().all(|key| {
        metadata_map(value, field).and_then(|map| map.get(key))
            == metadata_map(old, field).and_then(|map| map.get(key))
            || allowed(key)
    })
}

fn node_labels_allowed(value: &Value, old: &Value) -> bool {
    node_map_allowed(value, old, "labels", node_label_allowed)
}

fn node_annotations_allowed(value: &Value, old: &Value) -> bool {
    node_map_allowed(value, old, "annotations", node_annotation_allowed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resources::RESOURCES;
    use h3s_auth::{node_allows, ResourceRequest, User};
    use serde_json::json;

    fn node_user(name: &str) -> User {
        User {
            name: format!("system:node:{name}"),
            groups: vec!["system:nodes".into(), "system:authenticated".into()],
        }
    }
    /// # Panics
    /// Panics when a precondition or fixture check fails.
    fn target(
        kind: &str,
        namespace: Option<&str>,
        name: &str,
        subresource: Option<&'static str>,
    ) -> Target {
        Target {
            resource: *RESOURCES
                .iter()
                .find(|r| r.kind == kind)
                .expect("known kind"),
            namespace: namespace.map(str::to_owned),
            name: Some(name.into()),
            subresource,
        }
    }
    fn pod(name: &str, assigned: &str) -> Value {
        json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":name,"namespace":"team-a","uid":"3e17c2c0-49e2-4f2b-a917-89da3f986647"},"spec":{"nodeName":assigned}})
    }
    fn node_object(name: &str) -> Value {
        json!({"apiVersion":"v1","kind":"Node","metadata":{"name":name},"spec":{}})
    }
    fn request(
        resource: &'static str,
        name: &'static str,
        verb: &'static str,
    ) -> ResourceRequest<'static> {
        ResourceRequest {
            verb,
            group: "",
            resource,
            subresource: None,
            namespace: Some("team-a"),
            name: Some(name),
        }
    }

    /// # Panics
    /// Panics when a precondition or fixture check fails.
    /// KP-44: the node authorizer and node admission decide the same request.
    /// Where the authorizer grants a Pod delete, admission still holds the
    /// persisted assignment; where the authorizer widens a Node update to any
    /// name, admission is what keeps a node on its own object.
    #[test]
    fn node_grants_and_node_admission_cannot_diverge() {
        let user = node_user("a");
        // A Pod delete is a node grant only through a verified relationship.
        assert!(node_allows(
            &user,
            &request("pods", "owned", "delete"),
            None,
            true
        ));
        assert!(!node_allows(
            &user,
            &request("pods", "owned", "delete"),
            None,
            false
        ));
        let pods = target("Pod", Some("team-a"), "owned", None);
        let owned = pod("owned", "a");
        let foreign = pod("owned", "b");
        assert!(admit(&user, &pods, "delete", &owned, Some(&owned)).is_ok());
        assert!(admit(&user, &pods, "delete", &foreign, Some(&foreign)).is_err());
        // Deleting its own Node object is never granted, and admission refuses
        // it even when RBAC does.
        assert!(!node_allows(
            &user,
            &request("nodes", "a", "delete"),
            None,
            true
        ));
        let nodes = target("Node", None, "a", None);
        let own = node_object("a");
        assert!(admit(&user, &nodes, "delete", &own, Some(&own)).is_err());
        // A Node update is granted without naming the object, so admission is
        // the constraint that has to hold: a node may not rename or retarget
        // any Node object, including by creating a second one.
        assert!(node_allows(
            &user,
            &request("nodes", "b", "update"),
            None,
            false
        ));
        let other = target("Node", None, "b", None);
        let renamed = node_object("b");
        assert!(admit(&user, &other, "update", &renamed, Some(&own)).is_err());
        assert!(admit(&user, &other, "create", &renamed, None).is_err());
        // The node's own object stays writable for the fields a node owns.
        assert!(admit(&user, &nodes, "update", &own, Some(&own)).is_ok());
        let runtime = target("RuntimeClass", None, "kata", None);
        let denied = admit(&user, &runtime, "create", &json!({}), None).unwrap_err();
        assert_eq!(denied.code, 403);
        assert!(denied.message.contains("RuntimeClasses"));
    }
    fn with_section_field(base: &Value, section: &str, field: &str, value: Value) -> Value {
        let mut changed = base.clone();
        if let Some(Value::Object(map)) = changed.get_mut(section) {
            map.insert(field.into(), value);
        }
        changed
    }
    fn with_label(base: &Value, label: &str, value: &str) -> Value {
        let mut changed = base.clone();
        if let Some(Value::Object(map)) = changed
            .get_mut("metadata")
            .and_then(|v| v.get_mut("labels"))
        {
            map.insert(label.into(), json!(value));
        }
        changed
    }
    #[test]
    /// # Panics
    /// Panics when a node field or label guard decision is wrong.
    fn node_admit_helpers_cover_fields_and_labels() {
        let base = json!({
            "metadata": {"name": "a", "labels": {"custom": "one"}, "finalizers": []},
            "spec": {"podCIDR": "10.42.0.0/24"}
        });
        assert!(node_spec_fields_allowed(&base, &base));
        assert!(node_metadata_fields_allowed(&base, &base));
        assert!(node_labels_allowed(&base, &base));
        for field in ["podCIDR", "podCIDRs", "configSource"] {
            let changed = with_section_field(&base, "spec", field, json!("changed"));
            assert!(!node_spec_fields_allowed(&changed, &base), "{field}");
        }
        for field in [
            "ownerReferences",
            "finalizers",
            "deletionTimestamp",
            "deletionGracePeriodSeconds",
        ] {
            let changed = with_section_field(&base, "metadata", field, json!("changed"));
            assert!(!node_metadata_fields_allowed(&changed, &base), "{field}");
        }
        let allowed = with_label(&base, "custom", "two");
        assert!(node_labels_allowed(&allowed, &base));
        let denied = with_label(&base, "node-restriction.kubernetes.io/trusted", "true");
        assert!(!node_labels_allowed(&denied, &base));
        let empty = json!({"metadata": {}, "spec": {}});
        assert!(node_labels_allowed(&empty, &empty));
    }
    fn with_annotation(base: &Value, key: &str, value: &str) -> Value {
        let mut changed = base.clone();
        if let Some(metadata) = changed.get_mut("metadata").and_then(Value::as_object_mut) {
            let annotations = metadata.entry("annotations").or_insert_with(|| json!({}));
            if let Some(map) = annotations.as_object_mut() {
                map.insert(key.into(), json!(value));
            }
        }
        changed
    }
    #[test]
    /// # Panics
    /// Panics when administrative Node spec fields or annotations can be added.
    fn node_admit_helpers_cover_admin_fields_and_annotations() {
        let base = json!({
            "metadata": {"name": "a", "labels": {}, "annotations": {"preserved": "old"}},
            "spec": {"podCIDR": "10.42.0.0/24", "taints": []}
        });
        for field in [
            "podCIDR",
            "podCIDRs",
            "configSource",
            "taints",
            "unschedulable",
            "externalID",
            "providerID",
        ] {
            let changed = with_section_field(&base, "spec", field, json!("changed"));
            assert!(!node_spec_fields_allowed(&changed, &base), "{field}");
        }
        for key in [
            "node-restriction.kubernetes.io/trusted",
            "corp.node-restriction.kubernetes.io/trusted",
            "kubernetes.io/private",
            "k8s.io/private",
            "corp.kubernetes.io/private",
        ] {
            let changed = with_annotation(&base, key, "true");
            assert!(!node_annotations_allowed(&changed, &base), "{key}");
        }
        for key in [
            "flannel.alpha.coreos.com/backend-type",
            "volumes.kubernetes.io/controller-managed-attach-detach",
            "node.kubernetes.io/instance-type",
            "custom",
        ] {
            let changed = with_annotation(&base, key, "true");
            assert!(node_annotations_allowed(&changed, &base), "{key}");
        }
        assert!(node_annotations_allowed(&base, &base));
    }
    #[test]
    /// # Panics
    /// Panics when a Node identity can write an unlisted resource or admin Node field.
    fn node_admit_default_denies_unlisted_writes_and_admin_create_fields() {
        let user = node_user("a");
        for kind in ["Service", "ConfigMap", "Deployment"] {
            let target = target(kind, Some("team-a"), "x", None);
            let value = json!({"metadata": {"name": "x"}});
            assert!(
                admit(&user, &target, "create", &value, None).is_err(),
                "{kind}"
            );
        }
        let nodes = target("Node", None, "a", None);
        let base = node_object("a");
        assert!(admit(&user, &nodes, "create", &base, None).is_ok());
        for field in [
            "podCIDR",
            "podCIDRs",
            "configSource",
            "taints",
            "unschedulable",
            "externalID",
            "providerID",
        ] {
            let value = with_section_field(&base, "spec", field, json!("value"));
            assert!(
                admit(&user, &nodes, "create", &value, None).is_err(),
                "{field}"
            );
        }
        let restricted = with_annotation(&base, "node-restriction.kubernetes.io/trusted", "true");
        assert!(admit(&user, &nodes, "create", &restricted, None).is_err());
    }
    #[test]
    /// # Panics
    /// Panics when a node identity can create, update, patch or delete RuntimeClass.
    fn node_admit_denies_runtimeclass_mutations() {
        let user = node_user("a");
        let rc = target("RuntimeClass", None, "kata-clh", None);
        let value = json!({
            "apiVersion": "node.k8s.io/v1",
            "kind": "RuntimeClass",
            "metadata": {"name": "kata-clh"},
            "handler": "kata-clh"
        });
        for verb in ["create", "update", "patch", "delete"] {
            assert!(
                admit(&user, &rc, verb, &value, Some(&value)).is_err(),
                "{verb}"
            );
        }
    }
    /// # Panics
    /// Panics when the incremental Pod-reference index retains stale ownership.
    #[test]
    fn pod_reference_index_tracks_delete_and_reassignment() {
        let index = PodRefIndex::from_state(PodIndexState {
            synced: true,
            ..PodIndexState::default()
        });
        let key = StoreKey::new("/registry/pods/team-a/owned").unwrap();
        let target = target("Secret", Some("team-a"), "pull", None);
        let mut pod = pod("owned", "a");
        crate::json_set(&mut pod, &["metadata", "namespace"], json!("team-a"));
        crate::json_set(
            &mut pod,
            &["spec", "volumes"],
            json!([{"name":"pull","secret":{"secretName":"pull"}}]),
        );
        assert!(index.apply_local(&key, Some(&pod)));
        assert!(index.related("a", &target, "team-a", "pull"));
        crate::json_set(&mut pod, &["spec", "nodeName"], json!("b"));
        assert!(index.apply_local(&key, Some(&pod)));
        assert!(!index.related("a", &target, "team-a", "pull"));
        assert!(index.related("b", &target, "team-a", "pull"));
        assert!(index.apply_local(&key, None));
        assert!(!index.related("b", &target, "team-a", "pull"));
        assert!(index.apply_local(&key, Some(&pod)));
        assert!(index.related("b", &target, "team-a", "pull"));
        index.invalidate();
        assert!(!index.related("b", &target, "team-a", "pull"));
        let unsynced = PodRefIndex::empty();
        assert!(!unsynced.related("a", &target, "team-a", "pull"));
    }
    /// # Panics
    /// Panics when replacing a Pod index fails to swap state or clear the source.
    #[test]
    fn pod_ref_index_replace_swaps_state_and_clears_source() {
        let mut state = PodIndexState {
            synced: true,
            ..PodIndexState::default()
        };
        state.upsert(
            "/registry/pods/team-a/owned",
            &json!({"metadata":{"name":"owned","namespace":"team-a","uid":"u"},"spec":{"nodeName":"a","volumes":[{"name":"s","secret":{"secretName":"pull"}}]}}),
        );
        let source = PodRefIndex::from_state(state);
        let destination = PodRefIndex::empty();
        destination.replace(&source);
        let secret = target("Secret", Some("team-a"), "pull", None);
        let pod_target = target("Pod", Some("team-a"), "owned", None);
        assert!(destination.related("a", &secret, "team-a", "pull"));
        assert!(destination.related("a", &pod_target, "team-a", "owned"));
        assert!(!source.related("a", &pod_target, "team-a", "owned"));
    }
}
