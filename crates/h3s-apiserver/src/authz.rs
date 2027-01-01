#![expect(
    clippy::expect_used,
    reason = "API object lookups are validated by the request path before this module unwraps them"
)]
//! Authorization: the RBAC snapshot, then node-scoped grants for resource
//! requests that RBAC alone does not allow.
use crate::{key, nodes, object, resources::Target, selectors::Selection, Api, Failure, Result};
use axum::{
    body::Body,
    http::{Request, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use h3s_auth::{Rbac, Request as AuthRequest, ResourceRequest, User};
use h3s_storage::{EventKind, ListSelect, ResourceVersion, Storage, StoreKey, WatchEvent};
use k8s_openapi::api::rbac::v1::{ClusterRole, ClusterRoleBinding, Role, RoleBinding};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::{Arc, RwLock};

/// Cached authorization snapshot. Reads are local Arc clones; invalidation
/// fails closed until the next full reload.
pub(crate) struct RbacCache {
    snapshot: RwLock<Option<Arc<Rbac>>>,
}

impl RbacCache {
    pub(crate) fn empty() -> Self {
        Self {
            snapshot: RwLock::new(None),
        }
    }

    /// # Errors
    /// Returns an error when the operation or validation fails.
    pub(crate) fn snapshot(&self) -> Result<Arc<Rbac>> {
        let guard = self.snapshot.read().map_err(|error| {
            Failure::new(
                503,
                "ServiceUnavailable",
                format!("RBAC cache is unavailable: {error}"),
            )
        })?;
        guard.as_ref().cloned().ok_or_else(|| {
            Failure::new(503, "ServiceUnavailable", "RBAC cache is not synchronized")
        })
    }

    pub(crate) fn replace(&self, rbac: Rbac) {
        if let Ok(mut guard) = self.snapshot.write() {
            *guard = Some(Arc::new(rbac));
        }
    }

    pub(crate) fn invalidate(&self) {
        if let Ok(mut guard) = self.snapshot.write() {
            *guard = None;
        }
    }

    pub(crate) fn apply_local(&self, key: &StoreKey, value: Option<&Value>) -> bool {
        self.apply_change(key.as_str(), value)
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
        if event.kind == EventKind::Deleted {
            return self.apply_change(key, None);
        }
        let Some(object) = event.object.as_ref() else {
            return false;
        };
        let Ok(value) = serde_json::from_slice::<Value>(&object.value) else {
            self.invalidate();
            return false;
        };
        self.apply_change(key, Some(&value))
    }

    fn apply_change(&self, key: &str, value: Option<&Value>) -> bool {
        let Some((kind, namespace, name)) = rbac_key_parts(key) else {
            return true;
        };
        let Some(item) = parse_optional_item(kind, value) else {
            self.invalidate();
            return false;
        };
        let Ok(mut guard) = self.snapshot.write() else {
            return false;
        };
        let Some(existing) = guard.as_mut() else {
            return true;
        };
        update_cached_rbac(existing, kind, namespace, name, item);
        true
    }
}

enum RbacItem {
    Role(Role),
    RoleBinding(RoleBinding),
    ClusterRole(ClusterRole),
    ClusterRoleBinding(ClusterRoleBinding),
}

fn parse_optional_item(kind: &str, value: Option<&Value>) -> Option<Option<RbacItem>> {
    match value {
        Some(value) => parse_rbac_item(kind, value).ok().map(Some),
        None => Some(None),
    }
}

/// # Errors
/// Returns a deserialization error when the item does not match its RBAC kind.
fn parse_rbac_item(kind: &str, value: &Value) -> std::result::Result<RbacItem, serde_json::Error> {
    match kind {
        "roles" => Role::deserialize(value).map(RbacItem::Role),
        "rolebindings" => RoleBinding::deserialize(value).map(RbacItem::RoleBinding),
        "clusterroles" => ClusterRole::deserialize(value).map(RbacItem::ClusterRole),
        _ => ClusterRoleBinding::deserialize(value).map(RbacItem::ClusterRoleBinding),
    }
}

fn clone_rbac(snapshot: &Rbac) -> Rbac {
    Rbac {
        roles: snapshot.roles.clone(),
        cluster_roles: snapshot.cluster_roles.clone(),
        role_bindings: snapshot.role_bindings.clone(),
        cluster_role_bindings: snapshot.cluster_role_bindings.clone(),
    }
}

fn update_cached_rbac(
    existing: &mut Arc<Rbac>,
    kind: &str,
    namespace: Option<&str>,
    name: &str,
    item: Option<RbacItem>,
) {
    if let Some(snapshot) = Arc::get_mut(existing) {
        replace_rbac_item(snapshot, kind, namespace, name, item);
        return;
    }
    let mut next = clone_rbac(existing);
    replace_rbac_item(&mut next, kind, namespace, name, item);
    *existing = Arc::new(next);
}

fn replace_rbac_item(
    rbac: &mut Rbac,
    kind: &str,
    namespace: Option<&str>,
    name: &str,
    item: Option<RbacItem>,
) {
    remove_rbac_item(rbac, kind, namespace, name);
    if let Some(item) = item {
        push_rbac_item(rbac, item);
    }
}

fn push_rbac_item(rbac: &mut Rbac, item: RbacItem) {
    match item {
        RbacItem::Role(role) => rbac.roles.push(role),
        RbacItem::RoleBinding(binding) => rbac.role_bindings.push(binding),
        RbacItem::ClusterRole(role) => rbac.cluster_roles.push(role),
        RbacItem::ClusterRoleBinding(binding) => rbac.cluster_role_bindings.push(binding),
    }
}

fn rbac_key_parts(key: &str) -> Option<(&str, Option<&str>, &str)> {
    let parts: Vec<&str> = key.split('/').collect();
    match parts.as_slice() {
        ["", "registry", kind @ ("roles" | "rolebindings"), namespace, name] => {
            Some((kind, Some(*namespace), *name))
        }
        ["", "registry", kind @ ("clusterroles" | "clusterrolebindings"), name] => {
            Some((kind, None, *name))
        }
        _ => None,
    }
}

fn remove_rbac_item(rbac: &mut Rbac, kind: &str, namespace: Option<&str>, name: &str) {
    match kind {
        "roles" => rbac.roles.retain(|role| {
            !(role.metadata.namespace.as_deref() == namespace
                && role.metadata.name.as_deref() == Some(name))
        }),
        "rolebindings" => rbac.role_bindings.retain(|binding| {
            !(binding.metadata.namespace.as_deref() == namespace
                && binding.metadata.name.as_deref() == Some(name))
        }),
        "clusterroles" => rbac
            .cluster_roles
            .retain(|role| role.metadata.name.as_deref() != Some(name)),
        _ => rbac
            .cluster_role_bindings
            .retain(|binding| binding.metadata.name.as_deref() != Some(name)),
    }
}

fn insert_rbac_item(rbac: &mut Rbac, kind: &str, value: &Value) -> bool {
    parse_rbac_item(kind, value)
        .map(|item| push_rbac_item(rbac, item))
        .is_ok()
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn fetch_rbac_kind(
    store: &Arc<dyn Storage>,
    kind: &str,
    snapshot: &mut Option<ResourceVersion>,
) -> Result<Vec<h3s_storage::StoredObject>> {
    let mut items = Vec::new();
    let mut select = ListSelect::new(format!("/registry/{kind}/"));
    select.at_revision = *snapshot;
    loop {
        let page = store.list(select.clone()).await?;
        snapshot.get_or_insert(page.revision);
        items.extend(page.items);
        let Some(next) = page.next_after else {
            return Ok(items);
        };
        select.at_revision = Some(page.revision);
        select.start_after = Some(next);
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn insert_rbac_bytes(rbac: &mut Rbac, kind: &str, bytes: &[u8]) -> Result<()> {
    let value = serde_json::from_slice(bytes)?;
    if insert_rbac_item(rbac, kind, &value) {
        return Ok(());
    }
    Err(Failure::new(
        500,
        "InternalError",
        "invalid stored RBAC object",
    ))
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// Read the four RBAC resource families at one consistent revision.
pub(crate) async fn load_rbac_at(
    store: &Arc<dyn Storage>,
    at: Option<ResourceVersion>,
) -> Result<Rbac> {
    let mut rbac = Rbac::default();
    let mut snapshot = at;
    for kind in [
        "roles",
        "rolebindings",
        "clusterroles",
        "clusterrolebindings",
    ] {
        for object in fetch_rbac_kind(store, kind, &mut snapshot).await? {
            insert_rbac_bytes(&mut rbac, kind, &object.value)?;
        }
    }
    Ok(rbac)
}

impl Api {
    /// # Errors
    /// Returns an error when the operation or validation fails.
    pub(crate) fn rbac_snapshot(&self) -> Result<Arc<Rbac>> {
        self.caches.rbac.snapshot()
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// Non-resource URLs are readable by whoever RBAC grants `get` on the path.
pub(crate) async fn non_resource(
    api: &Api,
    user: &User,
    path: &str,
    denial: &'static str,
) -> Result<()> {
    if !api
        .rbac_snapshot()?
        .allows(user, &AuthRequest::NonResource { verb: "get", path })
    {
        return Err(Failure::new(403, "Forbidden", denial));
    }
    Ok(())
}

/// What an authorized resource request may see: its selection, narrowed to
/// the node's own Pods for node grants, and a relationship guard that keeps
/// node reads of Secrets and ConfigMaps honest for the life of a stream.
pub(crate) struct Grant {
    pub selection: Selection,
    pub read_guard: Option<nodes::ReadGuard>,
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// # Panics
/// Panics when a precondition or fixture check fails.
pub(crate) async fn resource(
    api: &Api,
    user: &User,
    target: &Target,
    verb: &'static str,
    mut selection: Selection,
) -> Result<Grant> {
    let selected_name = selection.exact_name().map(str::to_owned);
    let attrs = ResourceRequest {
        verb,
        group: target.resource.group,
        resource: target.resource.plural,
        subresource: target.subresource,
        namespace: target.namespace.as_deref(),
        name: target.name.as_deref().or_else(|| {
            matches!(verb, "list" | "watch")
                .then(|| selected_name.as_deref())
                .flatten()
        }),
    };
    let rbac_allowed = api
        .rbac_snapshot()?
        .allows(user, &AuthRequest::Resource(attrs.clone()));
    let node_allowed = if let Some(node) = user.node_name() {
        let related = nodes::related(api, node, target, attrs.name).await?;
        h3s_auth::node_allows(
            user,
            &attrs,
            selection.exact_field("spec.nodeName"),
            related,
        )
    } else {
        false
    };
    let allowed = node_resource_allowed(user, node_allowed, rbac_allowed, target, verb);
    if !allowed {
        return Err(Failure::new(
            403,
            "Forbidden",
            format!(
                "user {} cannot {verb} {}",
                user.name, target.resource.plural
            ),
        ));
    }
    let mut read_guard = None;
    if node_allowed {
        let node = user.node_name().expect("node grant requires node identity");
        if target.resource.kind == "Pod" && matches!(verb, "list" | "watch") {
            // Also constrain name-only watches: a recreated Pod assigned to
            // another worker must not enter this node's stream.
            selection = selection.with_field("spec.nodeName", node);
        }
        if matches!(target.resource.kind, "Secret" | "ConfigMap") {
            read_guard = Some(nodes::ReadGuard::new(
                node,
                target,
                attrs.name.expect("relationship name"),
            ));
        }
    }
    Ok(Grant {
        selection,
        read_guard,
    })
}

fn node_resource_allowed(
    user: &User,
    node_allowed: bool,
    rbac_allowed: bool,
    target: &Target,
    verb: &str,
) -> bool {
    if user.node_name().is_none() {
        return rbac_allowed;
    }
    node_allowed
        || (rbac_allowed
            && target.resource.kind == "Node"
            && matches!(verb, "get" | "list" | "watch"))
}

/// The RBAC API group these objects live in.
const RBAC_GROUP: &str = "rbac.authorization.k8s.io";

/// The permissions a rule set grants, one entry per (verb, group, resource,
/// resource name). `*` stays literal: a principal holds only what its own
/// rules match, so a rule granting `*` is a grant the principal must already
/// have to pass it on.
fn granted(rules: &Value) -> Vec<(String, String, String, Option<String>)> {
    let list = |value: &Value| -> Option<Vec<String>> {
        value.as_array().map(|a| {
            a.iter()
                .filter_map(|v| v.as_str())
                .map(str::to_owned)
                .collect()
        })
    };
    let mut out = Vec::new();
    for rule in rules.as_array().into_iter().flatten() {
        let groups = list(&rule["apiGroups"]).unwrap_or_else(|| vec![String::new()]);
        let resources = list(&rule["resources"]).unwrap_or_default();
        let verbs = list(&rule["verbs"]).unwrap_or_default();
        let names: Vec<Option<String>> = match list(&rule["resourceNames"]) {
            Some(names) if !names.is_empty() => names.into_iter().map(Some).collect(),
            _ => vec![None],
        };
        for verb in &verbs {
            for group in &groups {
                for resource in &resources {
                    for name in &names {
                        out.push((verb.clone(), group.clone(), resource.clone(), name.clone()));
                    }
                }
            }
        }
    }
    out
}
fn request<'a>(
    verb: &'a str,
    group: &'a str,
    resource: &'a str,
    subresource: Option<&'a str>,
    namespace: Option<&'a str>,
    name: Option<&'a str>,
) -> ResourceRequest<'a> {
    ResourceRequest {
        verb,
        group,
        resource,
        subresource,
        namespace,
        name,
    }
}
fn escalation_denied(what: &str) -> Failure {
    Failure::new(
        403,
        "Forbidden",
        format!("user cannot grant permissions it does not hold: {what}"),
    )
}
fn split_resource(resource: &str) -> (&str, Option<&str>) {
    match resource.split_once('/') {
        Some((resource, subresource)) => (resource, Some(subresource)),
        None => (resource, None),
    }
}
/// # Errors
/// Returns an error when the operation or validation fails.
/// Kubernetes escalation prevention: a principal may create or change an RBAC
/// object only within what it already holds, unless it may `escalate` that
/// object kind. A binding asks the same question about the role it references,
/// unless the principal may `bind` that role. A bootstrap administrator is
/// unaffected, so cluster bootstrap still works.
fn nonempty_namespace(namespace: Option<&str>) -> Option<&str> {
    namespace.filter(|namespace| !namespace.is_empty())
}

pub(crate) async fn escalation(
    api: &Api,
    user: &User,
    target: &Target,
    verb: &str,
    value: &Value,
) -> Result<()> {
    if user.is_superuser() || !matches!(verb, "create" | "update" | "patch") {
        return Ok(());
    }
    let plural = target.resource.plural;
    if !matches!(
        plural,
        "roles" | "rolebindings" | "clusterroles" | "clusterrolebindings"
    ) {
        return Ok(());
    }
    let rbac = api.rbac_snapshot()?;
    let namespace = nonempty_namespace(target.namespace.as_deref());
    if matches!(plural, "roles" | "clusterroles") {
        return ensure_role_within(&rbac, user, namespace, plural, value);
    }
    ensure_binding_within(api, &rbac, user, namespace, value).await
}

struct Action<'a> {
    verb: &'a str,
    group: &'a str,
    resource: &'a str,
    namespace: Option<&'a str>,
    name: Option<&'a str>,
}

fn allowed_action(rbac: &Rbac, user: &User, action: &Action<'_>) -> bool {
    let (resource, subresource) = split_resource(action.resource);
    rbac.allows(
        user,
        &AuthRequest::Resource(request(
            action.verb,
            action.group,
            resource,
            subresource,
            action.namespace,
            action.name,
        )),
    )
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn ensure_granted(
    rules: &Value,
    mut allowed: impl FnMut(&str, &str, &str, Option<&str>) -> bool,
) -> Result<()> {
    for (verb, group, resource, name) in granted(rules) {
        if !allowed(&verb, &group, &resource, name.as_deref()) {
            return Err(escalation_denied(&format!("{verb} on {group}/{resource}")));
        }
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn ensure_role_within(
    rbac: &Rbac,
    user: &User,
    namespace: Option<&str>,
    plural: &str,
    value: &Value,
) -> Result<()> {
    if allowed_action(
        rbac,
        user,
        &Action {
            verb: "escalate",
            group: RBAC_GROUP,
            resource: plural,
            namespace,
            name: None,
        },
    ) {
        return Ok(());
    }
    ensure_granted(&value["rules"], |verb, group, resource, name| {
        allowed_action(
            rbac,
            user,
            &Action {
                verb,
                group,
                resource,
                namespace,
                name,
            },
        )
    })
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn role_reference(role_ref: &Value) -> Result<(&'static str, &str)> {
    let referenced = match role_ref["kind"].as_str() {
        Some("ClusterRole") => "clusterroles",
        Some("Role") => "roles",
        _ => return Err(Failure::new(403, "Forbidden", "invalid roleRef kind")),
    };
    let name = role_ref["name"]
        .as_str()
        .filter(|name| !name.is_empty())
        .ok_or_else(|| Failure::new(403, "Forbidden", "roleRef name is required"))?;
    Ok((referenced, name))
}

fn referenced_role_path(referenced: &str, namespace: Option<&str>, name: &str) -> String {
    match referenced {
        "roles" => format!("/registry/roles/{}/{name}", namespace.unwrap_or("")),
        _ => format!("/registry/clusterroles/{name}"),
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn referenced_role(
    api: &Api,
    referenced: &str,
    namespace: Option<&str>,
    name: &str,
) -> Result<Value> {
    let path = referenced_role_path(referenced, namespace, name);
    let stored = api.store.get(&key(path)?).await?;
    let value = stored.map(object).transpose()?;
    value.ok_or_else(|| Failure::new(403, "Forbidden", "roleRef names a missing role"))
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn ensure_binding_within(
    api: &Api,
    rbac: &Rbac,
    user: &User,
    namespace: Option<&str>,
    value: &Value,
) -> Result<()> {
    let (referenced, name) = role_reference(&value["roleRef"])?;
    if allowed_action(
        rbac,
        user,
        &Action {
            verb: "bind",
            group: RBAC_GROUP,
            resource: referenced,
            namespace,
            name: Some(name),
        },
    ) {
        return Ok(());
    }
    let role = referenced_role(api, referenced, namespace, name).await?;
    let scope = (referenced == "roles").then_some(namespace).flatten();
    let rules = role.get("rules").cloned().unwrap_or(Value::Null);
    ensure_granted(&rules, |verb, group, resource, resource_name| {
        allowed_action(
            rbac,
            user,
            &Action {
                verb,
                group,
                resource,
                namespace: scope,
                name: resource_name,
            },
        )
    })
}

pub(crate) const SAR_PATH: &str = "/apis/authorization.k8s.io/v1/subjectaccessreviews";
pub(crate) const SSAR_PATH: &str = "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews";

fn decision(allowed: bool) -> Value {
    let (reason, denied) = if allowed {
        ("allowed", false)
    } else {
        ("denied", true)
    };
    json!({"allowed": allowed, "denied": denied, "reason": reason})
}

/// # Errors
/// Returns RBAC, decoding, or authorization failures for a review create.
async fn authorize_subject_review(api: &Api, user: &User) -> Result<()> {
    let target = Target {
        resource: crate::resources::SUBJECT_ACCESS_REVIEW,
        namespace: None,
        name: None,
        subresource: None,
    };
    let selection = Selection::parse("", "", target.resource.kind)?;
    resource(api, user, &target, "create", selection)
        .await
        .map(|_| ())
}

/// # Errors
/// Returns request body or wire decoding failures for a review create.
async fn decode_review(request: Request<Body>) -> Result<Value> {
    let (content_type, bytes) = crate::http::body(request).await?;
    crate::wire::decode(&bytes, &content_type)
}

/// # Errors
/// Returns storage errors from Pod relationship lookup.
async fn node_related(api: &Api, node: &str, request: &ResourceRequest<'_>) -> Result<bool> {
    let Some(definition) = crate::resources::RESOURCES.iter().find(|resource| {
        matches!(
            (
                resource.group.eq(request.group),
                resource.plural.eq(request.resource)
            ),
            (true, true)
        )
    }) else {
        return Ok(false);
    };
    let target = Target {
        resource: *definition,
        namespace: request.namespace.map(str::to_owned),
        name: request.name.map(str::to_owned),
        subresource: None,
    };
    nodes::related(api, node, &target, request.name).await
}

/// # Errors
/// Returns storage failures while evaluating review attributes.
async fn resource_allowed(api: &Api, user: &User, attrs: &Value) -> Result<bool> {
    let request = ResourceRequest {
        verb: attrs.get("verb").and_then(Value::as_str).unwrap_or(""),
        group: attrs.get("group").and_then(Value::as_str).unwrap_or(""),
        resource: attrs.get("resource").and_then(Value::as_str).unwrap_or(""),
        subresource: attrs.get("subresource").and_then(Value::as_str),
        namespace: attrs.get("namespace").and_then(Value::as_str),
        name: attrs.get("name").and_then(Value::as_str),
    };
    let rbac = api
        .rbac_snapshot()?
        .allows(user, &AuthRequest::Resource(request.clone()));
    let Some(node) = user.node_name() else {
        return Ok(rbac);
    };
    let related = node_related(api, node, &request).await?;
    if h3s_auth::node_allows(user, &request, None, related) {
        return Ok(true);
    }
    if matches!(
        (request.group, request.resource, request.verb),
        ("", "nodes", "get" | "list" | "watch")
    ) {
        return Ok(rbac);
    }
    Ok(false)
}

/// # Errors
/// Returns storage failures while evaluating a review spec.
async fn evaluate_spec(
    api: &Api,
    caller: &User,
    self_review: bool,
    value: &Value,
) -> Result<Value> {
    let spec = value.pointer("/spec").unwrap_or(&Value::Null);
    let subject = if self_review {
        caller.clone()
    } else {
        User {
            name: spec
                .pointer("/user")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            groups: spec
                .pointer("/groups")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
        }
    };
    let allowed = if let Some(attrs) = spec
        .pointer("/resourceAttributes")
        .filter(|value| value.is_object())
    {
        resource_allowed(api, &subject, attrs).await?
    } else if let Some(attrs) = spec
        .pointer("/nonResourceAttributes")
        .filter(|value| value.is_object())
    {
        let snapshot = api.rbac_snapshot()?;
        let verb = attrs.get("verb").and_then(Value::as_str).unwrap_or("");
        let path = attrs.get("path").and_then(Value::as_str).unwrap_or("");
        snapshot.allows(&subject, &AuthRequest::NonResource { verb, path })
    } else {
        false
    };
    Ok(decision(allowed))
}

/// # Errors
/// Returns authorization failures for SubjectAccessReview callers.
async fn review_kind(api: &Api, user: &User, path: &str) -> Result<&'static str> {
    if path.eq(SSAR_PATH) {
        return Ok("SelfSubjectAccessReview");
    }
    authorize_subject_review(api, user).await?;
    Ok("SubjectAccessReview")
}

/// # Errors
/// Returns method, authorization, decoding, or evaluation failures.
pub(crate) async fn review(
    api: &Api,
    user: &User,
    path: &str,
    request: Request<Body>,
) -> Result<Response> {
    crate::table::ensure_post_json(&request, "authorization reviews support only POST")?;
    let self_review = path.eq(SSAR_PATH);
    let kind = review_kind(api, user, path).await?;
    let value = decode_review(request).await?;
    let status = evaluate_spec(api, user, self_review, &value).await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "apiVersion": "authorization.k8s.io/v1",
            "kind": kind,
            "metadata": {},
            "status": status
        })),
    )
        .into_response())
}

pub(crate) fn is_local_review_path(path: &str) -> bool {
    matches!(
        path.split('/').collect::<Vec<_>>().as_slice(),
        [
            "",
            "apis",
            "authorization.k8s.io",
            "v1",
            "namespaces",
            _,
            "localsubjectaccessreviews"
        ]
    )
}

/// # Errors
/// Returns RBAC or authorization failures for a LocalSubjectAccessReview create.
async fn authorize_local_review(api: &Api, user: &User, namespace: &str) -> Result<()> {
    let target = Target {
        resource: crate::resources::LOCAL_SUBJECT_ACCESS_REVIEW,
        namespace: Some(namespace.to_owned()),
        name: None,
        subresource: None,
    };
    let selection = Selection::parse("", "", target.resource.kind)?;
    resource(api, user, &target, "create", selection).await?;
    Ok(())
}

/// # Errors
/// Returns BadRequest for non-resource attributes or a mismatched namespace.
fn prepare_local_spec(value: &mut Value, namespace: &str) -> Result<()> {
    let Some(spec) = value.get_mut("spec").and_then(Value::as_object_mut) else {
        return Ok(());
    };
    if spec
        .get("nonResourceAttributes")
        .is_some_and(Value::is_object)
    {
        return Err(crate::bad(
            "LocalSubjectAccessReview does not support nonResourceAttributes",
        ));
    }
    let Some(attrs) = spec
        .get_mut("resourceAttributes")
        .and_then(Value::as_object_mut)
    else {
        return Ok(());
    };
    let requested = attrs.get("namespace").and_then(Value::as_str).unwrap_or("");
    if requested.trim().is_empty() {
        attrs.insert("namespace".to_owned(), json!(namespace));
        return Ok(());
    }
    if requested != namespace {
        return Err(crate::bad(
            "resourceAttributes.namespace must match the request namespace",
        ));
    }
    Ok(())
}

/// # Errors
/// Returns method, authorization, validation, decoding, or evaluation failures.
pub(crate) async fn local_review(
    api: &Api,
    user: &User,
    namespace: &str,
    request: Request<Body>,
) -> Result<Response> {
    crate::table::ensure_post_json(&request, "authorization reviews support only POST")?;
    authorize_local_review(api, user, namespace).await?;
    let mut value = decode_review(request).await?;
    prepare_local_spec(&mut value, namespace)?;
    let status = evaluate_spec(api, user, false, &value).await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "apiVersion": "authorization.k8s.io/v1",
            "kind": "LocalSubjectAccessReview",
            "metadata": {},
            "status": status
        })),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use h3s_storage::{SqliteStore, StoredObject};
    use serde_json::json;

    /// # Panics
    /// Panics when a precondition or fixture check fails.
    fn object(key: &str, value: &Value) -> StoredObject {
        StoredObject {
            key: StoreKey::new(key).unwrap(),
            value: serde_json::to_vec(value).unwrap(),
            revision: 0,
        }
    }

    fn role_value() -> Value {
        json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"reader","namespace":"team-a"},"rules":[{"apiGroups":[""],"resources":["configmaps"],"verbs":["get"]}]})
    }

    /// # Panics
    /// Panics when RBAC cache updates, invalidation or key parsing fail.
    #[tokio::test]
    async fn rbac_cache_covers_load_updates_events_and_fail_closed_invalidation() {
        let store: Arc<dyn Storage> = Arc::new(SqliteStore::open(":memory:").await.unwrap());
        let cache = RbacCache::empty();
        assert_eq!(cache.snapshot().err().unwrap().code, 503);
        assert!(cache.apply_local(
            &StoreKey::new("/registry/roles/team-a/reader").unwrap(),
            Some(&role_value())
        ));
        assert!(cache.snapshot().is_err());
        let loaded = load_rbac_at(&store, None).await.unwrap();
        assert!(loaded.roles.is_empty());
        store
            .create(object("/registry/roles/team-a/reader", &role_value()))
            .await
            .unwrap();
        store
            .create(object(
                "/registry/clusterroles/all",
                &json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"all"},"rules":[]}),
            ))
            .await
            .unwrap();
        let loaded = load_rbac_at(&store, None).await.unwrap();
        assert_eq!(loaded.roles.len(), 1);
        assert_eq!(loaded.cluster_roles.len(), 1);
        cache.replace(loaded);
        assert_eq!(cache.snapshot().unwrap().roles.len(), 1);
        let updated = json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"reader","namespace":"team-a"},"rules":[]});
        assert!(cache.apply_local(
            &StoreKey::new("/registry/roles/team-a/reader").unwrap(),
            Some(&updated)
        ));
        assert!(cache
            .snapshot()
            .unwrap()
            .roles
            .first()
            .unwrap()
            .rules
            .as_ref()
            .unwrap()
            .is_empty());
        assert!(cache.apply_event(&WatchEvent {
            previous: None,
            kind: EventKind::Deleted,
            revision: 2,
            object: Some(object("/registry/roles/team-a/reader", &role_value())),
        }));
        assert!(cache.snapshot().unwrap().roles.is_empty());
        assert!(cache.apply_event(&WatchEvent {
            previous: None,
            kind: EventKind::Added,
            revision: 3,
            object: Some(object(
                "/registry/clusterrolebindings/all",
                &json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"all"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"all"},"subjects":[]}),
            )),
        }));
        assert_eq!(cache.snapshot().unwrap().cluster_role_bindings.len(), 1);
        assert!(cache.apply_local(
            &StoreKey::new("/registry/configmaps/default/a").unwrap(),
            None
        ));
        assert!(!cache.apply_event(&WatchEvent {
            previous: None,
            kind: EventKind::Added,
            revision: 4,
            object: Some(StoredObject {
                key: StoreKey::new("/registry/roles/team-a/bad").unwrap(),
                value: b"bad".to_vec(),
                revision: 4,
            }),
        }));
        assert!(cache.snapshot().is_err());
        cache.invalidate();
        cache.replace(Rbac::default());
        assert!(cache.snapshot().is_ok());
        assert_eq!(
            rbac_key_parts("/registry/roles/team-a/reader"),
            Some(("roles", Some("team-a"), "reader"))
        );
        assert_eq!(
            rbac_key_parts("/registry/clusterroles/all"),
            Some(("clusterroles", None, "all"))
        );
        assert_eq!(rbac_key_parts("/registry/configmaps/default/a"), None);
        assert_eq!(
            role_reference(&json!({"kind":"Bad","name":"x"}))
                .unwrap_err()
                .code,
            403
        );
        assert_eq!(
            role_reference(&json!({"kind":"Role","name":""}))
                .unwrap_err()
                .code,
            403
        );
        let user = User {
            name: "u".into(),
            groups: vec!["system:masters".into()],
        };
        assert!(allowed_action(
            &Rbac::default(),
            &user,
            &Action {
                verb: "get",
                group: "",
                resource: "pods",
                namespace: None,
                name: None,
            },
        ));
    }
    fn rbac_json(kind: &str, namespace: Option<&str>, name: &str) -> Value {
        match kind {
            "roles" => {
                json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":name,"namespace":namespace},"rules":[]})
            }
            "rolebindings" => {
                json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":name,"namespace":namespace},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"reader"},"subjects":[]})
            }
            "clusterroles" => {
                json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":name},"rules":[]})
            }
            _ => {
                json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":name},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"reader"},"subjects":[]})
            }
        }
    }

    /// # Panics
    /// Panics when a fixture key is invalid or assertions fail.
    fn apply_local_item(
        cache: &RbacCache,
        kind: &str,
        namespace: Option<&str>,
        name: &str,
        value: Option<&Value>,
    ) -> bool {
        let key = match namespace {
            Some(namespace) => format!("/registry/{kind}/{namespace}/{name}"),
            None => format!("/registry/{kind}/{name}"),
        };
        cache.apply_local(&StoreKey::new(key).unwrap(), value)
    }

    /// # Panics
    /// Panics when an uncontended RBAC change replaces the cached Arc or misses the update.
    #[test]
    fn apply_change_mutates_in_place_when_uncontended() {
        let cache = RbacCache::empty();
        cache.replace(Rbac::default());
        let before = {
            let guard = cache.snapshot.read().unwrap();
            Arc::as_ptr(guard.as_ref().unwrap())
        };
        let role = rbac_json("roles", Some("team-a"), "reader");
        assert!(apply_local_item(
            &cache,
            "roles",
            Some("team-a"),
            "reader",
            Some(&role)
        ));
        let after = {
            let guard = cache.snapshot.read().unwrap();
            Arc::as_ptr(guard.as_ref().unwrap())
        };
        assert_eq!(before, after, "uncontended update keeps the snapshot Arc");
        let snapshot = cache.snapshot().unwrap();
        assert_eq!(snapshot.roles.len(), 1);
        assert_eq!(
            snapshot
                .roles
                .first()
                .and_then(|role| role.metadata.name.as_deref()),
            Some("reader")
        );
    }

    /// # Panics
    /// Panics when a held RBAC snapshot is mutated or copy-on-write loses the update.
    #[test]
    fn apply_change_uses_cow_when_snapshot_is_shared() {
        let cache = RbacCache::empty();
        cache.replace(Rbac::default());
        let role = rbac_json("roles", Some("team-a"), "reader");
        assert!(apply_local_item(
            &cache,
            "roles",
            Some("team-a"),
            "reader",
            Some(&role)
        ));
        let held = cache.snapshot().unwrap();
        let held_ptr = Arc::as_ptr(&held);
        let updated = json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"reader","namespace":"team-a"},"rules":[{"apiGroups":[""],"resources":["pods"],"verbs":["get"]}]});
        assert!(apply_local_item(
            &cache,
            "roles",
            Some("team-a"),
            "reader",
            Some(&updated)
        ));
        let current = cache.snapshot().unwrap();
        assert_ne!(Arc::as_ptr(&current), held_ptr, "shared snapshot copied");
        assert_eq!(
            held.roles
                .first()
                .and_then(|role| role.rules.as_ref())
                .map_or(0, Vec::len),
            0,
            "held snapshot stays immutable"
        );
        assert_eq!(
            current
                .roles
                .first()
                .and_then(|role| role.rules.as_ref())
                .map_or(0, Vec::len),
            1
        );
    }

    /// # Panics
    /// Panics when copy-on-write drops unrelated roles or binding collections.
    #[test]
    fn cow_fallback_preserves_all_unrelated_rbac_collections() {
        let cache = RbacCache::empty();
        cache.replace(Rbac::default());
        for (kind, namespace, name) in [
            ("roles", Some("team-a"), "reader"),
            ("roles", Some("team-b"), "other"),
            ("rolebindings", Some("team-a"), "bind"),
            ("clusterroles", None, "cr"),
            ("clusterrolebindings", None, "crb"),
        ] {
            let value = rbac_json(kind, namespace, name);
            assert!(apply_local_item(
                &cache,
                kind,
                namespace,
                name,
                Some(&value)
            ));
        }
        let held = cache.snapshot().unwrap();
        let updated = json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"reader","namespace":"team-a"},"rules":[{"apiGroups":[""],"resources":["pods"],"verbs":["get"]}]});
        assert!(apply_local_item(
            &cache,
            "roles",
            Some("team-a"),
            "reader",
            Some(&updated)
        ));
        let current = cache.snapshot().unwrap();
        assert_ne!(Arc::as_ptr(&current), Arc::as_ptr(&held));
        assert_eq!(current.roles.len(), 2);
        assert_eq!(current.role_bindings.len(), 1);
        assert_eq!(current.cluster_roles.len(), 1);
        assert_eq!(current.cluster_role_bindings.len(), 1);
        assert!(current
            .roles
            .iter()
            .any(|role| role.metadata.name.as_deref() == Some("other")));
        assert_eq!(held.roles.len(), 2);
    }

    /// # Panics
    /// Panics when invalid RBAC JSON fails open or partially mutates the cache.
    #[test]
    fn invalid_rbac_json_fails_closed_without_partial_mutation() {
        let cache = RbacCache::empty();
        cache.replace(Rbac::default());
        let valid = rbac_json("roles", Some("team-a"), "reader");
        assert!(apply_local_item(
            &cache,
            "roles",
            Some("team-a"),
            "reader",
            Some(&valid)
        ));
        let invalid = json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"bad","namespace":"team-a"},"rules":"not-an-array"});
        assert!(!apply_local_item(
            &cache,
            "roles",
            Some("team-a"),
            "bad",
            Some(&invalid)
        ));
        let error = cache.snapshot().err().unwrap();
        assert_eq!(error.code, 503);
        assert_eq!(error.reason, "ServiceUnavailable");
        assert!(apply_local_item(
            &cache,
            "roles",
            Some("team-a"),
            "reader",
            Some(&valid)
        ));
        assert!(
            cache.snapshot().is_err(),
            "invalid change keeps cache closed"
        );
    }

    /// # Panics
    /// Panics when local RBAC deletion removes unrelated entries or misses its kind.
    #[test]
    fn local_rbac_deletes_keep_unrelated_roles_and_bindings() {
        let cache = RbacCache::empty();
        cache.replace(Rbac::default());
        let role = rbac_json("roles", Some("team-a"), "reader");
        let writer = rbac_json("roles", Some("team-a"), "writer");
        let other = rbac_json("roles", Some("team-b"), "reader");
        assert!(apply_local_item(
            &cache,
            "roles",
            Some("team-a"),
            "reader",
            Some(&role)
        ));
        assert!(apply_local_item(
            &cache,
            "roles",
            Some("team-a"),
            "writer",
            Some(&writer)
        ));
        assert!(apply_local_item(
            &cache,
            "roles",
            Some("team-b"),
            "reader",
            Some(&other)
        ));
        assert!(apply_local_item(
            &cache,
            "roles",
            Some("team-a"),
            "reader",
            None
        ));
        let snapshot = cache.snapshot().unwrap();
        assert_eq!(snapshot.roles.len(), 2);
        assert!(snapshot
            .roles
            .iter()
            .any(|role| role.metadata.name.as_deref() == Some("writer")));
        assert!(snapshot
            .roles
            .iter()
            .any(|role| role.metadata.namespace.as_deref() == Some("team-b")));
        let binding = rbac_json("rolebindings", Some("team-a"), "reader");
        let writer_binding = rbac_json("rolebindings", Some("team-a"), "writer");
        let other_binding = rbac_json("rolebindings", Some("team-b"), "reader");
        assert!(apply_local_item(
            &cache,
            "rolebindings",
            Some("team-a"),
            "reader",
            Some(&binding)
        ));
        assert!(apply_local_item(
            &cache,
            "rolebindings",
            Some("team-a"),
            "writer",
            Some(&writer_binding)
        ));
        assert!(apply_local_item(
            &cache,
            "rolebindings",
            Some("team-b"),
            "reader",
            Some(&other_binding)
        ));
        assert!(apply_local_item(
            &cache,
            "rolebindings",
            Some("team-a"),
            "reader",
            None
        ));
        let snapshot = cache.snapshot().unwrap();
        let bindings = &snapshot.role_bindings;
        assert_eq!(bindings.len(), 2);
        assert!(bindings
            .iter()
            .any(|binding| binding.metadata.name.as_deref() == Some("writer")));
        assert!(bindings
            .iter()
            .any(|binding| binding.metadata.namespace.as_deref() == Some("team-b")));
        let clusterrole = rbac_json("clusterroles", None, "all");
        assert!(apply_local_item(
            &cache,
            "clusterroles",
            None,
            "all",
            Some(&clusterrole)
        ));
        assert!(apply_local_item(&cache, "clusterroles", None, "all", None));
        assert!(cache.snapshot().unwrap().cluster_roles.is_empty());
        let clusterbinding = rbac_json("clusterrolebindings", None, "all");
        assert!(apply_local_item(
            &cache,
            "clusterrolebindings",
            None,
            "all",
            Some(&clusterbinding)
        ));
        assert!(apply_local_item(
            &cache,
            "clusterrolebindings",
            None,
            "all",
            None
        ));
        assert!(cache.snapshot().unwrap().cluster_role_bindings.is_empty());
    }
    /// # Panics
    /// Panics when empty target namespaces are not normalized before RBAC checks.
    #[test]
    fn nonempty_namespace_ignores_empty_strings() {
        assert_eq!(nonempty_namespace(Some("")), None);
        assert_eq!(nonempty_namespace(Some("team-a")), Some("team-a"));
        assert_eq!(nonempty_namespace(None), None);
    }
    /// # Panics
    /// Panics when a namespaced RoleBinding is checked with cluster scope instead of namespace scope.
    #[tokio::test]
    async fn binding_escalation_checks_role_rules_in_namespace_scope() {
        let store: Arc<dyn Storage> = Arc::new(SqliteStore::open(":memory:").await.unwrap());
        store
            .create(object("/registry/roles/team-a/reader", &role_value()))
            .await
            .unwrap();
        let api = Api::new(store).await.unwrap();
        let cache = RbacCache::empty();
        cache.replace(Rbac::default());
        assert!(cache.apply_local(
            &StoreKey::new("/registry/roles/team-a/reader").unwrap(),
            Some(&role_value())
        ));
        let binding = json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"read","namespace":"team-a"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"reader"},"subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"User","name":"alice"}]});
        assert!(cache.apply_local(
            &StoreKey::new("/registry/rolebindings/team-a/read").unwrap(),
            Some(&binding)
        ));
        let rbac = cache.snapshot().unwrap();
        let user = User {
            name: "alice".into(),
            groups: vec!["system:authenticated".into()],
        };
        let value = json!({"roleRef":{"kind":"Role","name":"reader"}});
        assert!(
            ensure_binding_within(&api, &rbac, &user, Some("team-a"), &value)
                .await
                .is_ok()
        );
    }
}
