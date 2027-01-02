#![expect(
    clippy::expect_used,
    reason = "API object lookups are validated by the request path before this module unwraps them"
)]
//! The write pipeline: decode → concurrency → prepare → admit → persist.
//! Delete and Pod binding decode their own option objects and commit under
//! the same admission lock, but never run the resource strategy.
use crate::{
    admission, apply, authz, bad, certificates, http,
    http::Query,
    key, named, node_cidrs, nodes, now, object, patch, pvc,
    resources::{self, Target},
    runtime_class, selectors, serviceaccounts, services, stored, strategy, wire, Api, Failure,
    Result,
};
use axum::{
    body::Body,
    http::{Request, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use h3s_auth::User;
use h3s_storage::{ListSelect, Storage, StoreKey, StoredObject};
use serde_json::{json, Value};
use std::num::NonZeroU64;
use std::sync::Arc;

/// # Errors
/// Returns an error when the operation or validation fails.
pub(crate) async fn execute(
    api: &Api,
    user: &User,
    target: &Target,
    verb: &str,
    query: &Query,
    request: Request<Body>,
) -> Result<Response> {
    let dry_run = parse_dry_run(query)?;
    let (content_type, bytes) = http::body(request).await?;
    let write = Write {
        api,
        user,
        target,
        verb,
        dry_run,
    };
    dispatch_write(&write, &content_type, &bytes, query).await
}

/// # Errors
/// Returns 400 BadRequest when dryRun is neither empty nor All.
fn parse_dry_run(query: &Query) -> Result<bool> {
    match query.get("dryRun") {
        None | Some("") => Ok(false),
        Some("All") => Ok(true),
        Some(_) => Err(bad("dryRun must be All")),
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn ensure_bind_actor(write: &Write<'_>) -> Result<()> {
    if write.user.node_name().is_some() {
        return Err(Failure::new(403, "Forbidden", "nodes may not bind Pods"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn binding_write(write: &Write<'_>, content_type: &str, bytes: &[u8]) -> Result<Response> {
    ensure_bind_actor(write)?;
    let value = wire::decode(bytes, content_type)?;
    if write.dry_run {
        return dry_bind(write.api, write.target, value).await;
    }
    bind(write.api, write.target, value).await
}

/// # Errors
/// Returns binding validation failures without writing the Pod.
async fn dry_bind(api: &Api, target: &Target, value: Value) -> Result<Response> {
    let (binding, node) = parse_binding(target, value)?;
    let _loaded = load_bindable_pod(api, target, &binding, &node).await?;
    Ok(success(201))
}

/// # Errors
/// Returns 422 when `spec.replicas` is missing, non-integer, or negative.
fn extract_scale_replicas(scale: &Value) -> Result<i64> {
    scale
        .get("spec")
        .and_then(|s| s.get("replicas"))
        .and_then(Value::as_i64)
        .filter(|r| *r >= 0)
        .ok_or_else(|| {
            Failure::new(
                422,
                "Invalid",
                "scale spec.replicas must be a nonnegative integer",
            )
        })
}

/// # Errors
/// Returns 409 when a supplied `metadata.resourceVersion` disagrees with storage.
fn check_scale_rv(scale: &Value, current_rv: &str) -> Result<()> {
    let provided = scale
        .get("metadata")
        .and_then(|m| m.get("resourceVersion"))
        .and_then(Value::as_str);
    if provided.is_some_and(|rv| !rv.is_empty() && rv != current_rv) {
        return Err(Failure::new(409, "Conflict", "resourceVersion mismatch"));
    }
    Ok(())
}

/// # Errors
/// Returns 422 when decoding or applying a merge patch fails.
fn apply_scale_merge_patch(bytes: &[u8], current_scale: &Value) -> Result<Value> {
    let patch_val = wire::decode(bytes, "application/json")?;
    let mut merged = current_scale.clone();
    json_patch::merge(&mut merged, &patch_val);
    Ok(merged)
}

/// # Errors
/// Returns 422 when decoding or applying a JSON patch fails.
fn apply_scale_json_patch(bytes: &[u8], current_scale: &Value) -> Result<Value> {
    let ops: json_patch::Patch = serde_json::from_slice(bytes).map_err(|err| {
        Failure::new(400, "BadRequest", format!("invalid JSON patch body: {err}"))
    })?;
    let mut patched = current_scale.clone();
    json_patch::patch(&mut patched, &ops).map_err(|err| {
        Failure::new(400, "BadRequest", format!("scale JSON patch failed: {err}"))
    })?;
    Ok(patched)
}

/// # Errors
/// Returns 415/422 when decoding or applying a scale patch fails.
fn apply_scale_patch(content_type: &str, bytes: &[u8], current_scale: &Value) -> Result<Value> {
    let media = content_type.split(';').next().unwrap_or("").trim();
    match media {
        "application/merge-patch+json" | "application/strategic-merge-patch+json" => {
            apply_scale_merge_patch(bytes, current_scale)
        }
        "application/json-patch+json" => apply_scale_json_patch(bytes, current_scale),
        _ => Err(Failure::new(
            415,
            "UnsupportedMediaType",
            "unsupported scale patch media type",
        )),
    }
}

/// # Errors
/// Returns 415/422 when decoding or applying a scale patch fails.
fn decode_scale_payload(
    verb: &str,
    content_type: &str,
    bytes: &[u8],
    current_scale: &Value,
) -> Result<Value> {
    if verb == "patch" {
        return apply_scale_patch(content_type, bytes, current_scale);
    }
    wire::decode(bytes, content_type)
}

fn update_scaled_parent(parent: &mut Value, replicas: i64) {
    let old_replicas = crate::json_at(parent, &["spec", "replicas"]).as_i64();
    crate::json_set(parent, &["spec", "replicas"], json!(replicas));
    if old_replicas != Some(replicas) {
        let gen = crate::json_at(parent, &["metadata", "generation"])
            .as_i64()
            .unwrap_or(1);
        crate::json_set(parent, &["metadata", "generation"], json!(gen + 1));
    }
}

/// # Errors
/// Returns 409/415/422 when the scale update payload fails validation.
fn apply_scale_update(
    verb: &str,
    content_type: &str,
    bytes: &[u8],
    current_rv: &str,
    parent: &mut Value,
) -> Result<()> {
    let current_scale = crate::read::scale_view(parent);
    let payload = decode_scale_payload(verb, content_type, bytes, &current_scale)?;
    check_scale_rv(&payload, current_rv)?;
    update_scaled_parent(parent, extract_scale_replicas(&payload)?);
    Ok(())
}

/// # Errors
/// Returns storage or serialization errors while committing the scaled parent object.
async fn persist_scale(
    api: &Api,
    k: StoreKey,
    revision: h3s_storage::ResourceVersion,
    parent: &Value,
) -> Result<Response> {
    let saved = api
        .store
        .update(stored(k.clone(), parent)?, revision)
        .await?;
    let updated = object(saved)?;
    api.cache_write(&k, Some(&updated));
    Ok(Json(crate::read::scale_view(&updated)).into_response())
}

/// Handles `PUT` and `PATCH` on `/scale` atomically via optimistic concurrency.
///
/// # Errors
/// Returns 404, 409, 415, 422, or storage errors when scaling cannot proceed.
async fn scale_write(write: &Write<'_>, content_type: &str, bytes: &[u8]) -> Result<Response> {
    let k = named(write.target)?;
    let current = fetch(write.api, &k, "object not found").await?;
    let mut parent = object(current.clone())?;
    let current_rv = current.revision.to_string();
    apply_scale_update(write.verb, content_type, bytes, &current_rv, &mut parent)?;
    if write.dry_run {
        return Ok(Json(crate::read::scale_view(&parent)).into_response());
    }
    persist_scale(write.api, k, current.revision, &parent).await
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn delete_write(write: &Write<'_>, content_type: &str, bytes: &[u8]) -> Result<Response> {
    write.delete(wire::decode(bytes, content_type)?).await
}

/// # Errors
/// Returns 400, 404, 409, or 422 when an Eviction payload or Pod deletion fails.
///
/// # Panics
/// Panics when the resolved eviction target lacks a Pod name or namespace.
async fn eviction_write(write: &Write<'_>, content_type: &str, bytes: &[u8]) -> Result<Response> {
    let value = wire::decode(bytes, content_type)?;
    let name = write.target.name.as_deref().expect("eviction target name");
    let namespace = write
        .target
        .namespace
        .as_deref()
        .expect("eviction namespace");
    let eviction = parse_eviction_request(&value, name, namespace, write.dry_run)?;
    let pod = fetch_eviction_pod(write).await?;
    evict_with_pdb(write, &pod, eviction.dry_run()).await?;
    finish_eviction(write, &eviction).await
}

/// # Errors
/// Returns 400 when the Eviction payload is invalid.
fn parse_eviction_request(
    value: &Value,
    name: &str,
    namespace: &str,
    query_dry_run: bool,
) -> Result<h3s_api::pdb::Eviction> {
    h3s_api::pdb::parse_eviction(value, name, namespace, query_dry_run)
        .map_err(|error| bad(error.message()))
}

/// # Errors
/// Returns 404 or storage/decoding errors when the target Pod cannot be loaded.
async fn fetch_eviction_pod(write: &Write<'_>) -> Result<Value> {
    let current = fetch(write.api, &named(write.target)?, "object not found").await?;
    object(current)
}

/// # Errors
/// Returns dry-run validation or Pod deletion errors.
async fn finish_eviction(write: &Write<'_>, eviction: &h3s_api::pdb::Eviction) -> Result<Response> {
    let options = json!({
        "gracePeriodSeconds": eviction.grace_period_seconds(),
        "preconditions": {
            "uid": eviction.precondition_uid(),
            "resourceVersion": eviction.precondition_resource_version()
        },
        "propagationPolicy": eviction.propagation_policy()
    });
    if eviction.dry_run() {
        write.prepare_delete(&options).await?;
        return Ok(success(201));
    }
    write.delete(options).await
}

/// # Errors
/// Returns 409 when PDB status update conflicts exhaust retries, or denial errors.
///
/// # Panics
/// Panics when the eviction target lacks a namespace.
async fn evict_with_pdb(write: &Write<'_>, pod: &Value, dry_run: bool) -> Result<()> {
    if !h3s_api::pdb::pod_needs_pdb_check(pod) {
        return Ok(());
    }
    let namespace = write
        .target
        .namespace
        .as_deref()
        .expect("eviction namespace");
    evict_pdb_attempts(write, pod, namespace, dry_run).await
}

/// # Errors
/// Returns denial, non-conflict update errors, or 409 after conflict retries.
async fn evict_pdb_attempts(
    write: &Write<'_>,
    pod: &Value,
    namespace: &str,
    dry_run: bool,
) -> Result<()> {
    for _ in 0..4 {
        match attempt_eviction_pdb(write, pod, namespace, dry_run).await {
            Ok(()) => return Ok(()),
            Err(error) if error.code == 409 => {}
            Err(error) => return Err(error),
        }
    }
    Err(Failure::new(
        409,
        "Conflict",
        "PodDisruptionBudget update conflicts exhausted",
    ))
}

/// # Errors
/// Returns PDB denial, listing/update errors for one eviction attempt.
async fn attempt_eviction_pdb(
    write: &Write<'_>,
    pod: &Value,
    namespace: &str,
    dry_run: bool,
) -> Result<()> {
    let pdbs = namespace_pdbs(write, namespace).await?;
    let decision = h3s_api::pdb::check_eviction(&pdbs, pod, &now());
    if let Some(denial) = decision.denial() {
        return Err(eviction_failure(denial));
    }
    let Some(updated) = decision.updated_pdb() else {
        return Ok(());
    };
    if dry_run {
        return Ok(());
    }
    update_pdb_status(write, namespace, updated).await
}

/// # Errors
/// Returns list or stored object decoding errors while loading namespace PDBs.
async fn namespace_pdbs(write: &Write<'_>, namespace: &str) -> Result<Vec<Value>> {
    let mut select = ListSelect::new(format!("/registry/poddisruptionbudgets/{namespace}/"));
    select.limit = 4096;
    let page = write.api.store.list(select).await?;
    page.items.into_iter().map(object).collect()
}

fn eviction_failure(denial: &h3s_api::pdb::EvictionDenial) -> Failure {
    let mut failure = Failure::new(denial.code(), denial.reason(), denial.message());
    if let Some(cause) = denial.cause() {
        failure.details = Some(json!({
            "causes": [{"reason": "DisruptionBudget", "message": cause}]
        }));
    }
    failure
}

/// # Errors
/// Returns 409 or validation/storage errors from the PDB `/status` update.
///
/// # Panics
/// Panics when the updated PDB lacks a name or does not parse as a status target.
async fn update_pdb_status(write: &Write<'_>, namespace: &str, updated: &Value) -> Result<()> {
    let name = crate::json_at(updated, &["metadata", "name"])
        .as_str()
        .expect("PDB name");
    let path = format!("/apis/policy/v1/namespaces/{namespace}/poddisruptionbudgets/{name}/status");
    let target = Target::parse(&path).expect("valid PDB status target");
    let body = serde_json::to_vec(updated)?;
    let pdb_write = Write {
        api: write.api,
        user: write.user,
        target: &target,
        verb: "update",
        dry_run: false,
    };
    update_write(&pdb_write, &body, "application/json")
        .await
        .map(|_response| ())
}

/// # Errors
/// Propagates errors from `/binding`, `/eviction`, or `/scale` subresource write handlers.
async fn dispatch_subresource_write(
    write: &Write<'_>,
    content_type: &str,
    bytes: &[u8],
) -> Result<Option<Response>> {
    match write.target.subresource {
        Some("binding") => binding_write(write, content_type, bytes).await.map(Some),
        Some("eviction") => eviction_write(write, content_type, bytes).await.map(Some),
        Some("scale") => scale_write(write, content_type, bytes).await.map(Some),
        _ if write.verb == "delete" => delete_write(write, content_type, bytes).await.map(Some),
        _ => Ok(None),
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn dispatch_write(
    write: &Write<'_>,
    content_type: &str,
    bytes: &[u8],
    query: &Query,
) -> Result<Response> {
    if let "deletecollection" = write.verb {
        return delete_collection_write(write, query).await;
    }
    if let Some(resp) = dispatch_subresource_write(write, content_type, bytes).await? {
        return Ok(resp);
    }
    // An apply is its own verb: it merges field by field and records ownership,
    // so it never runs the patch codecs or the resourceVersion precondition.
    if let Some(options) = apply::options(content_type, query)? {
        return write.apply(bytes, &options).await;
    }
    update_write(write, bytes, content_type).await
}

/// # Errors
/// Returns an error when paginated listing or object decoding fails.
async fn collect_matching_objects(
    store: &Arc<dyn Storage>,
    prefix: &str,
    selection: &selectors::Selection,
) -> Result<(u64, Vec<Value>)> {
    let mut select = ListSelect::new(prefix);
    let mut revision = None;
    let mut values = Vec::new();
    loop {
        let page = store.list(select.clone()).await?;
        let rev = *revision.get_or_insert(page.revision);
        select.at_revision = Some(rev);
        for stored in page.items {
            let value = object(stored)?;
            values.extend(selection.matches(&value).then_some(value));
        }
        let Some(next) = page.next_after else {
            break;
        };
        select.start_after = Some(next);
    }
    Ok((revision.unwrap_or_default(), values))
}

/// # Errors
/// Returns an error when per-object delete fails after 409 retries.
async fn delete_collection_item(single: &Write<'_>) -> Result<bool> {
    for _ in 0..4 {
        let error = match single.delete(json!({})).await {
            Ok(_) => return Ok(true),
            Err(error) => error,
        };
        if matches!(error.code, 404) {
            return Ok(false);
        }
        if !matches!(error.code, 409) {
            return Err(error);
        }
    }
    Err(Failure::new(
        409,
        "Conflict",
        "delete collection retries exhausted",
    ))
}

/// # Errors
/// Returns an error when collection selectors, listing, or per-object delete fails.
async fn delete_collection_write(write: &Write<'_>, query: &Query) -> Result<Response> {
    let selection = selectors::Selection::parse(
        query.get("labelSelector").unwrap_or(""),
        query.get("fieldSelector").unwrap_or(""),
        write.target.resource.kind,
    )?;
    let (revision, values) =
        collect_matching_objects(&write.api.store, &write.target.prefix(), &selection).await?;
    let mut items = Vec::with_capacity(values.len());
    for value in values {
        let Some(name) = value.pointer("/metadata/name").and_then(Value::as_str) else {
            continue;
        };
        let target = Target {
            resource: write.target.resource,
            namespace: write.target.namespace.clone(),
            name: Some(name.to_owned()),
            subresource: None,
        };
        let single = Write {
            api: write.api,
            user: write.user,
            target: &target,
            verb: "delete",
            dry_run: write.dry_run,
        };
        if delete_collection_item(&single).await? {
            items.push(value);
        }
    }
    Ok(Json(json!({
        "apiVersion": write.target.resource.api_version(),
        "kind": format!("{}List", write.target.resource.kind),
        "metadata": {"resourceVersion": revision.to_string()},
        "items": items
    }))
    .into_response())
}

fn apply_namespace_finalize(old: &Value, incoming: &Value) -> Value {
    let mut value = old.clone();
    let finalizers: Vec<Value> = crate::json_at(incoming, &["spec", "finalizers"])
        .as_array()
        .cloned()
        .unwrap_or_default();
    crate::json_set(&mut value, &["spec", "finalizers"], json!(finalizers));
    if finalizers.is_empty() {
        crate::json_set(&mut value, &["metadata", "finalizers"], json!([]));
    }
    value
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn update_write(write: &Write<'_>, bytes: &[u8], content_type: &str) -> Result<Response> {
    let Decoded {
        mut value,
        key,
        namespace,
    } = write.decode(bytes, content_type).await?;
    let (expected, old) = write.concurrency(&key, &mut value).await?;
    let mut value =
        if let (Some("finalize"), Some(current)) = (write.target.subresource, old.as_ref()) {
            apply_namespace_finalize(current, &value)
        } else {
            write.prepare(value, old.as_ref())?
        };
    let _admission_guard = write.api.admission_writes.lock().await;
    write
        .admit(&key, &mut value, old.as_ref(), namespace.as_ref())
        .await?;
    write.persist(key, value, expected).await
}

struct Write<'a> {
    api: &'a Api,
    user: &'a User,
    target: &'a Target,
    verb: &'a str,
    dry_run: bool,
}
struct Decoded {
    value: Value,
    key: StoreKey,
    /// The enclosing Namespace object of a namespaced write.
    namespace: Option<Value>,
}
/// # Errors
/// Returns an error when the operation or validation fails.
async fn fetch(api: &Api, k: &StoreKey, missing: &'static str) -> Result<StoredObject> {
    api.store
        .get(k)
        .await?
        .ok_or_else(|| Failure::new(404, "NotFound", missing))
}
/// # Panics
/// Panics when a precondition or fixture check fails.
fn success(code: u16) -> Response {
    (
        StatusCode::from_u16(code).expect("known status"),
        Json(json!({"apiVersion":"v1","kind":"Status","status":"Success","code":code})),
    )
        .into_response()
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// # Panics
/// Panics when a precondition or fixture check fails.
async fn admit_kind_body(
    api: &Api,
    target: &Target,
    value: &mut Value,
    old: Option<&Value>,
    namespace: Option<&Value>,
) -> Result<()> {
    match target.resource.kind {
        "Namespace" => admission::namespace(value),
        "Pod" => {
            runtime_class::admit_pod(api, namespace.expect("namespaced Pod"), value, old).await
        }
        "Service" => services::assign(&api.store, value, old).await,
        _ => Ok(()),
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_gvk(target: &Target, value: &Value) -> Result<()> {
    let matches = value["apiVersion"].as_str() == Some(&target.resource.api_version())
        && value["kind"].as_str() == Some(target.resource.kind);
    if !matches {
        return Err(bad("apiVersion/kind does not match the endpoint"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn normalized_name(verb: &str, value: &mut Value) -> Result<String> {
    if verb == "create"
        && crate::json_at(value, &["metadata", "name"])
            .as_str()
            .is_none_or(str::is_empty)
    {
        if let Some(prefix) = crate::json_at(value, &["metadata", "generateName"])
            .as_str()
            .map(str::to_owned)
        {
            let suffix = uuid::Uuid::new_v4().simple().to_string();
            let short = suffix.get(..5).unwrap_or(&suffix);
            let prefix: String = prefix.chars().take(58).collect();
            crate::json_set(
                value,
                &["metadata", "name"],
                format!("{prefix}{short}").into(),
            );
        }
    }
    crate::json_at(value, &["metadata", "name"])
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| bad("metadata.name is required"))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_name(target: &Target, name: &str) -> Result<()> {
    if !target.resource.valid_name(name) {
        return Err(if target.resource.kind == "IPAddress" {
            Failure::new(422, "Invalid", "invalid or mismatched metadata.name")
        } else {
            bad("invalid or mismatched metadata.name")
        });
    }
    if target.name.as_ref().is_some_and(|wanted| wanted != name) {
        return Err(bad("invalid or mismatched metadata.name"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn fetch_namespace(api: &Api, namespace: &str) -> Result<Value> {
    let namespace_key = key(format!("/registry/namespaces/{namespace}"))?;
    object(fetch(api, &namespace_key, "namespace not found").await?)
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn resolve_namespace(
    api: &Api,
    verb: &str,
    target: &Target,
    value: &mut Value,
) -> Result<Option<Value>> {
    let Some(namespace) = &target.namespace else {
        return cluster_namespace(value);
    };
    if crate::json_at(value, &["metadata", "namespace"])
        .as_str()
        .is_some_and(|declared| !declared.is_empty() && declared != namespace)
    {
        return Err(bad("metadata.namespace mismatch"));
    }
    crate::json_set(value, &["metadata", "namespace"], namespace.clone().into());
    let current = fetch_namespace(api, namespace).await?;
    admission::lifecycle(&current, verb == "create")?;
    Ok(Some(current))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn cluster_namespace(value: &mut Value) -> Result<Option<Value>> {
    if crate::json_at(value, &["metadata", "namespace"])
        .as_str()
        .is_some_and(|namespace| !namespace.is_empty())
    {
        return Err(bad("cluster-scoped resource cannot set namespace"));
    }
    if let Some(metadata) = value["metadata"].as_object_mut() {
        metadata.remove("namespace");
    }
    Ok(None)
}

fn default_service_status_transition_times(target: &Target, verb: &str, value: &mut Value) {
    if !matches!(
        (target.resource.kind, target.subresource, verb),
        ("Service", Some("status"), "update" | "patch")
    ) {
        return;
    }
    let Some(conditions) = value
        .pointer_mut("/status/conditions")
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    let fallback = now();
    for condition in conditions {
        let Some(object) = condition.as_object_mut() else {
            continue;
        };
        if object
            .get("lastTransitionTime")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
        {
            object.insert("lastTransitionTime".to_owned(), json!(fallback));
        }
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn normalize_request(target: &Target, verb: &str, mut value: Value) -> Result<(Value, String)> {
    validate_gvk(target, &value)?;
    default_service_status_transition_times(target, verb, &mut value);
    let mut value = target.resource.normalize(value)?;
    let name = normalized_name(verb, &mut value)?;
    validate_name(target, &name)?;
    Ok((value, name))
}

/// # Errors
/// Returns 422/409 when patched metadata or resourceVersion validation fails.
fn finalize_patched(patched: &mut Value, revision: String) -> Result<()> {
    ensure_patched_metadata(patched)?;
    apply_patched_revision(patched, revision)
}

/// # Errors
/// Returns 422 when a patch drops the top-level object or its metadata map.
fn ensure_patched_metadata(patched: &Value) -> Result<()> {
    if !patched.is_object() || !patched["metadata"].is_object() {
        return Err(Failure::new(
            422,
            "Invalid",
            "patch must preserve object metadata",
        ));
    }
    Ok(())
}

/// # Errors
/// Returns 422 for non-string resourceVersion or 409 when it disagrees with `revision`.
fn validate_patched_revision(rv: &Value, revision: &str) -> Result<()> {
    if !rv.is_null() && !rv.is_string() {
        return Err(Failure::new(
            422,
            "Invalid",
            "resourceVersion must be a string",
        ));
    }
    if rv.as_str().is_some_and(|found| found != revision) {
        return Err(Failure::new(
            409,
            "Conflict",
            "patch resourceVersion precondition failed",
        ));
    }
    Ok(())
}

/// # Errors
/// Returns 422 for missing metadata/non-string resourceVersion or 409 on precondition mismatch.
fn apply_patched_revision(patched: &mut Value, revision: String) -> Result<()> {
    let Some(meta) = patched.get_mut("metadata").and_then(Value::as_object_mut) else {
        return Err(Failure::new(
            422,
            "Invalid",
            "patch must preserve object metadata",
        ));
    };
    if let Some(rv) = meta.get("resourceVersion") {
        validate_patched_revision(rv, &revision)?;
    }
    meta.insert("resourceVersion".into(), revision.into());
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn applied_value(
    resource: resources::Resource,
    old: Option<&Value>,
    applied: Value,
    options: &apply::Options,
) -> Result<Value> {
    match old {
        Some(current) => apply::server_side(resource, current.clone(), applied, options),
        None => {
            let mut created = apply::server_side(
                resource,
                json!({"apiVersion": crate::json_at(&applied, &["apiVersion"]), "kind": crate::json_at(&applied, &["kind"]), "metadata": {}}),
                applied,
                options,
            )?;
            crate::json_set(
                &mut created,
                &["metadata", "uid"],
                uuid::Uuid::new_v4().to_string().into(),
            );
            crate::json_set(
                &mut created,
                &["metadata", "creationTimestamp"],
                now().into(),
            );
            Ok(created)
        }
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn create_concurrency(value: &mut Value) -> Result<(Option<u64>, Option<Value>)> {
    if crate::json_at(value, &["metadata", "resourceVersion"])
        .as_str()
        .is_some_and(|version| !version.is_empty())
    {
        return Err(bad("create cannot set resourceVersion"));
    }
    crate::json_set(
        value,
        &["metadata", "uid"],
        uuid::Uuid::new_v4().to_string().into(),
    );
    crate::json_set(value, &["metadata", "creationTimestamp"], now().into());
    Ok((None, None))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn observed_revision(value: &Value) -> Result<Option<u64>> {
    let observed = crate::json_at(value, &["metadata", "resourceVersion"])
        .as_str()
        .filter(|version| !version.is_empty());
    match observed {
        Some(version) => version
            .parse::<u64>()
            .map(Some)
            .map_err(|error| bad(format!("invalid resourceVersion: {error}"))),
        None => Ok(None),
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_observed_revision(old: &StoredObject, revision: u64) -> Result<u64> {
    if old.revision != revision {
        return Err(Failure::new(
            409,
            "Conflict",
            "resourceVersion precondition failed",
        ));
    }
    Ok(revision)
}

fn allow_unconditional_update(kind: &str) -> bool {
    const KINDS: &[&str] = &[
        "ConfigMap",
        "Secret",
        "ServiceAccount",
        "Service",
        "Endpoints",
        "EndpointSlice",
        "Ingress",
        "IngressClass",
        "NetworkPolicy",
        "PodTemplate",
        "Role",
        "RoleBinding",
        "ClusterRole",
        "ClusterRoleBinding",
        "Event",
    ];
    KINDS.contains(&kind)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn update_revision(old: &StoredObject, value: &Value, kind: &str) -> Result<u64> {
    if let Some(revision) = observed_revision(value)? {
        return check_observed_revision(old, revision);
    }
    if allow_unconditional_update(kind) {
        return Ok(old.revision);
    }
    Err(bad("update requires metadata.resourceVersion"))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn immutable_metadata(old: &Value, value: &mut Value) -> Result<()> {
    if crate::json_at(value, &["metadata", "uid"])
        .as_str()
        .is_some_and(|uid| Some(uid) != crate::json_at(old, &["metadata", "uid"]).as_str())
    {
        return Err(Failure::new(409, "Conflict", "UID is immutable"));
    }
    for field in ["uid", "creationTimestamp"] {
        let copied = crate::json_at(old, &["metadata", field]).clone();
        crate::json_set(value, &["metadata", field], copied);
    }
    Ok(())
}

/// # Errors
/// Returns 400 when Secret stringData is not a string map or has non-string values.
fn fold_string_data(value: &mut Value) -> Result<()> {
    let Some(strings) = value.as_object_mut().and_then(|v| v.remove("stringData")) else {
        return Ok(());
    };
    let strings = strings
        .as_object()
        .ok_or_else(|| bad("stringData must be a string map"))?;
    if !value.get("data").is_some_and(Value::is_object) {
        crate::json_set(value, &["data"], json!({}));
    }
    for (k, v) in strings {
        let plain = v
            .as_str()
            .ok_or_else(|| bad("stringData values must be strings"))?;
        crate::json_set(value, &["data", k.as_str()], STANDARD.encode(plain).into());
    }
    Ok(())
}

impl Write<'_> {
    /// # Errors
    /// Returns an error when the operation or validation fails.
    /// Wire bytes (or a patch over the stored object) become one normalized
    /// object whose apiVersion, kind, name and namespace match the endpoint.
    /// `Resource::normalize` runs here and nowhere else on the write path.
    async fn decode(&self, bytes: &[u8], content_type: &str) -> Result<Decoded> {
        let value = if self.verb == "patch" {
            self.patched(bytes, content_type).await?
        } else {
            wire::decode(bytes, content_type)?
        };
        self.normalized(value).await
    }
    /// # Errors
    /// Returns an error when the operation or validation fails.
    /// `value` is a complete object for the endpoint, never a patch over one.
    async fn normalized(&self, value: Value) -> Result<Decoded> {
        let target = self.target;
        let (mut value, name) = normalize_request(target, self.verb, value)?;
        let namespace = resolve_namespace(self.api, self.verb, target, &mut value).await?;
        Ok(Decoded {
            value,
            key: key(format!("{}{name}", target.prefix()))?,
            namespace,
        })
    }
    /// # Errors
    /// Returns an error when the operation or validation fails.
    /// Server-Side Apply: merge the applied object into what is stored, or
    /// into nothing when this is the first apply of that name, then run the
    /// ordinary strategy, admission and commit.
    async fn apply(&self, bytes: &[u8], options: &apply::Options) -> Result<Response> {
        let decoded = self.apply_decoded(bytes).await?;
        let stored = self.api.store.get(&decoded.key).await?;
        let old = stored.clone().map(object).transpose()?;
        let mut value = self.prepare_apply(decoded.value, old.as_ref(), options)?;
        let expected = stored.as_ref().map(|stored| stored.revision);
        let _admission_guard = self.api.admission_writes.lock().await;
        self.admit(
            &decoded.key,
            &mut value,
            old.as_ref(),
            decoded.namespace.as_ref(),
        )
        .await?;
        self.persist(decoded.key, value, expected).await
    }

    /// # Errors
    /// Returns an error when the operation or validation fails.
    async fn apply_decoded(&self, bytes: &[u8]) -> Result<Decoded> {
        if self.target.subresource.is_some() {
            return Err(Failure::new(
                400,
                "BadRequest",
                "server-side apply writes the whole object, not a subresource",
            ));
        }
        let value = wire::decode(bytes, "application/json")?;
        self.normalized(value).await
    }

    /// # Errors
    /// Returns an error when the operation or validation fails.
    fn prepare_apply(
        &self,
        applied: Value,
        old: Option<&Value>,
        options: &apply::Options,
    ) -> Result<Value> {
        let merged = applied_value(self.target.resource, old, applied, options)?;
        self.prepare(merged, old)
    }

    /// # Errors
    /// Returns an error when the operation or validation fails.
    /// A patch applies to the stored object. The result must keep metadata
    /// and may only name the revision it was computed against.
    async fn patched(&self, bytes: &[u8], content_type: &str) -> Result<Value> {
        let current = fetch(self.api, &named(self.target)?, "object not found").await?;
        let revision = current.revision.to_string();
        let mut patched =
            patch::apply(self.target.resource, object(current)?, bytes, content_type)?;
        finalize_patched(&mut patched, revision)?;
        Ok(patched)
    }
    /// # Errors
    /// Returns an error when the operation or validation fails.
    /// Update and patch name the revision they observed; create refuses one.
    /// Returns the expected revision and the stored object for updates.
    async fn concurrency(
        &self,
        k: &StoreKey,
        value: &mut Value,
    ) -> Result<(Option<u64>, Option<Value>)> {
        if !matches!(self.verb, "update" | "patch") {
            return create_concurrency(value);
        }
        let old_stored = fetch(self.api, k, "object not found").await?;
        let rv = update_revision(&old_stored, value, self.target.resource.kind)?;
        let old = object(old_stored)?;
        immutable_metadata(&old, value)?;
        Ok((Some(rv), Some(old)))
    }
    /// # Errors
    /// Returns an error when the operation or validation fails.
    /// Kind strategy: defaults, validation and immutability against the
    /// stored object. Secret stringData folds into data first.
    fn prepare(&self, mut value: Value, old: Option<&Value>) -> Result<Value> {
        self.pre_prepare(&mut value, old)?;
        strategy::prepare(
            self.target.resource,
            value,
            old,
            self.target.subresource.is_some(),
        )
    }
    /// # Errors
    /// Returns 422 for invalid CSR specs and 400 for invalid Secret stringData.
    fn pre_prepare(&self, value: &mut Value, old: Option<&Value>) -> Result<()> {
        if self.target.resource.kind == "CertificateSigningRequest" {
            return certificates::prepare(value, old, self.user, self.target.subresource);
        }
        if self.target.resource.kind == "Secret" {
            return fold_string_data(value);
        }
        Ok(())
    }
    /// # Errors
    /// Returns an error when the operation or validation fails.
    /// Admission after the strategy: ServiceAccount projection, namespace and
    /// Pod policy, Service IP allocation, node restriction, size, node CIDRs.
    async fn admit(
        &self,
        k: &StoreKey,
        value: &mut Value,
        old: Option<&Value>,
        namespace: Option<&Value>,
    ) -> Result<()> {
        self.admit_pod_account(value).await?;
        self.admit_kind_if_needed(value, old, namespace).await?;
        self.admit_policy(value, old).await?;
        self.admit_node_cidr(k, value, old).await
    }

    /// # Errors
    /// Returns an error when the operation or validation fails.
    /// # Panics
    /// Panics when a precondition or fixture check fails.
    async fn admit_pod_account(&self, value: &mut Value) -> Result<()> {
        if self.target.resource.kind != "Pod" || self.verb != "create" {
            return Ok(());
        }
        let namespace = self.target.namespace.as_deref().expect("Pod namespace");
        serviceaccounts::admit(&self.api.store, namespace, value).await
    }

    /// # Errors
    /// Returns an error when the operation or validation fails.
    async fn admit_kind_if_needed(
        &self,
        value: &mut Value,
        old: Option<&Value>,
        namespace: Option<&Value>,
    ) -> Result<()> {
        if self.target.subresource.is_some() {
            return Ok(());
        }
        self.admit_kind(value, old, namespace).await
    }

    /// # Errors
    /// Returns an error when the operation or validation fails.
    async fn admit_policy(&self, value: &mut Value, old: Option<&Value>) -> Result<()> {
        authz::escalation(self.api, self.user, self.target, self.verb, value).await?;
        nodes::admit(self.user, self.target, self.verb, value, old)?;
        patch::check_size(value)
    }

    /// # Errors
    /// Returns an error when the operation or validation fails.
    async fn admit_kind(
        &self,
        value: &mut Value,
        old: Option<&Value>,
        namespace: Option<&Value>,
    ) -> Result<()> {
        if let ("PersistentVolumeClaim", true, false) =
            (self.target.resource.kind, old.is_none(), self.dry_run)
        {
            pvc::bind(&self.api.store, value).await?;
        }
        if let ("Service", true) = (self.target.resource.kind, self.dry_run) {
            services::validate_dry_run(&self.api.store, value, old).await?;
        } else {
            admit_kind_body(self.api, self.target, value, old, namespace).await?;
        }
        runtime_class::admit_template(self.api, self.target, value).await
    }

    /// # Errors
    /// Returns an error when the operation or validation fails.
    async fn admit_node_cidr(
        &self,
        k: &StoreKey,
        value: &mut Value,
        old: Option<&Value>,
    ) -> Result<()> {
        if self.target.resource.kind != "Node" {
            return Ok(());
        }
        let Some(configured) = &self.api.node_cidrs else {
            return Ok(());
        };
        // Do not reserve a subnet for a duplicate create that will fail.
        if old.is_none() && self.api.store.get(k).await?.is_some() {
            return Err(Failure::new(409, "AlreadyExists", "Node already exists"));
        }
        if self.dry_run {
            return node_cidrs::validate_dry_run(value, old);
        }
        node_cidrs::admit(&self.api.store, configured, value, old).await
    }
    /// # Errors
    /// Returns an error when the operation or validation fails.
    /// Compare-and-set commit. A namespace whose last finalizer just cleared
    /// is removed in the same request.
    async fn persist(&self, k: StoreKey, value: Value, expected: Option<u64>) -> Result<Response> {
        if self.dry_run {
            return Ok((persist_code(expected), Json(value)).into_response());
        }
        let obj = stored(k.clone(), &value)?;
        let result = self.commit_storage(obj, &value, expected).await?;
        if self.finalize_namespace(&k, &result).await? {
            return Ok(success(200));
        }
        finish_persist(self.api, &k, &value, persist_code(expected), result)
    }

    /// # Errors
    /// Returns an error when the operation or validation fails.
    async fn commit_storage(
        &self,
        obj: StoredObject,
        value: &Value,
        expected: Option<u64>,
    ) -> Result<StoredObject> {
        match expected {
            Some(rv) => self.api.store.update(obj, rv).await.map_err(Failure::from),
            None => self.create_with_rollback(obj, value).await,
        }
    }

    /// # Errors
    /// Returns an error when the operation or validation fails.
    async fn finalize_namespace(&self, k: &StoreKey, result: &StoredObject) -> Result<bool> {
        if self.target.resource.kind != "Namespace" {
            return Ok(false);
        }
        let current = object(result.clone())?;
        if deletion_requested(&current) && !finalizers_pending(&current) {
            self.api.store.delete(k, result.revision).await?;
            self.api.cache_write(k, None);
            return Ok(true);
        }
        Ok(false)
    }
    /// Create a new object and roll back a failed Service allocation reservation.
    ///
    /// # Errors
    /// Returns the storage create failure; the reservation release is best effort.
    async fn create_with_rollback(&self, obj: StoredObject, value: &Value) -> Result<StoredObject> {
        match self.api.store.create(obj).await {
            Ok(created) => Ok(created),
            Err(error) => {
                if self.target.resource.kind == "Service" {
                    let uid = value
                        .get("metadata")
                        .and_then(|metadata| metadata.get("uid"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let _rollback = services::release(&self.api.store, "Service", uid).await;
                }
                Err(error.into())
            }
        }
    }
    /// # Errors
    /// Returns an error when the operation or validation fails.
    async fn delete(&self, options: Value) -> Result<Response> {
        let (k, current, obj, uid) = self.prepare_delete(&options).await?;
        let _admission_guard = self.api.admission_writes.lock().await;
        nodes::admit(self.user, self.target, self.verb, &obj, Some(&obj))?;
        if self.dry_run {
            return Ok(success(200));
        }
        self.commit_delete(k, current, obj, &uid, &options).await
    }

    /// # Errors
    /// Returns an error when the operation or validation fails.
    async fn prepare_delete(
        &self,
        options: &Value,
    ) -> Result<(StoreKey, StoredObject, Value, String)> {
        let k = named(self.target)?;
        let current = fetch(self.api, &k, "object not found").await?;
        let obj = object(current.clone())?;
        validate_delete(options, &obj)?;
        let uid = object_uid(&obj);
        Ok((k, current, obj, uid))
    }

    /// # Errors
    /// Returns an error when the operation or validation fails.
    async fn commit_delete(
        &self,
        k: StoreKey,
        current: StoredObject,
        obj: Value,
        uid: &str,
        options: &Value,
    ) -> Result<Response> {
        if self.target.resource.kind == "Namespace" {
            return delete_namespace(self.api, k, current, obj).await;
        }
        if finalizers_pending(&obj) {
            return mark_finalizing(self.api, k, current, obj).await;
        }
        let kind = self.target.resource.kind;
        delete_committed_object(self.api, &k, &current, &obj, options, kind).await?;
        self.api.cache_write(&k, None);
        services::release(&self.api.store, self.target.resource.kind, uid).await?;
        Ok(success(200))
    }
}

/// Build the marked Pod revision for graceful deletion when grace applies.
fn marked_pod_deletion(obj: &Value, options: &Value) -> Option<Value> {
    if deletion_requested(obj) {
        return None;
    }
    let spec_grace = crate::json_at(obj, &["spec", "terminationGracePeriodSeconds"]).as_i64();
    let grace = options
        .get("gracePeriodSeconds")
        .and_then(Value::as_i64)
        .or(spec_grace)
        .unwrap_or(30);
    let grace = u64::try_from(grace).ok().and_then(NonZeroU64::new)?;
    let mut marked = obj.clone();
    let timestamp_path = &["metadata", "deletionTimestamp"];
    crate::json_set(&mut marked, timestamp_path, now().into());
    let grace_path = &["metadata", "deletionGracePeriodSeconds"];
    crate::json_set(&mut marked, grace_path, json!(grace.get()));
    let spec_path = &["spec", "terminationGracePeriodSeconds"];
    if crate::json_at(&marked, spec_path).is_null() {
        crate::json_set(&mut marked, spec_path, json!(30));
    }
    Some(marked)
}

/// Delete a Pod immediately, or stamp deletion metadata first when grace applies.
///
/// # Errors
/// Returns storage or serialization failures while updating or deleting the Pod.
async fn delete_committed_object(
    api: &Api,
    k: &StoreKey,
    current: &StoredObject,
    obj: &Value,
    options: &Value,
    kind: &str,
) -> Result<()> {
    let revision = if let "Pod" = kind {
        if let Some(marked) = marked_pod_deletion(obj, options) {
            let update = stored(k.clone(), &marked)?;
            api.store.update(update, current.revision).await?.revision
        } else {
            current.revision
        }
    } else {
        current.revision
    };
    api.store.delete(k, revision).await?;
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_delete(options: &Value, obj: &Value) -> Result<()> {
    check_delete_preconditions(options, obj)?;
    check_delete_policy(options)
}

/// Mark a finalized object for deletion while preserving its finalizers.
///
/// # Errors
/// Returns update or serialization failures while writing deletionTimestamp.
async fn mark_finalizing(
    api: &Api,
    k: StoreKey,
    current: StoredObject,
    mut obj: Value,
) -> Result<Response> {
    if deletion_requested(&obj) {
        return Ok((StatusCode::OK, Json(obj)).into_response());
    }
    crate::json_set(&mut obj, &["metadata", "deletionTimestamp"], now().into());
    let result = api
        .store
        .update(stored(k.clone(), &obj)?, current.revision)
        .await?;
    let updated = object(result)?;
    api.cache_write(&k, Some(&updated));
    Ok((StatusCode::OK, Json(updated)).into_response())
}

/// Validate optional delete preconditions against the stored metadata.
///
/// # Errors
/// Returns a conflict failure when a uid or resourceVersion precondition differs.
fn check_delete_preconditions(options: &Value, obj: &Value) -> Result<()> {
    let preconditions = options.get("preconditions");
    for (field, actual) in [
        (
            "uid",
            obj.pointer("/metadata/uid")
                .and_then(Value::as_str)
                .unwrap_or(""),
        ),
        (
            "resourceVersion",
            obj.pointer("/metadata/resourceVersion")
                .and_then(Value::as_str)
                .unwrap_or(""),
        ),
    ] {
        if preconditions
            .and_then(|value| value.get(field))
            .and_then(Value::as_str)
            .is_some_and(|value| value != actual)
        {
            return Err(Failure::new(409, "Conflict", "delete precondition failed"));
        }
    }
    Ok(())
}

/// Reject delete propagation modes outside background deletion.
///
/// # Errors
/// Returns an invalid failure for non-background propagation or orphan dependents.
fn check_delete_policy(options: &Value) -> Result<()> {
    let foreground = options
        .get("propagationPolicy")
        .and_then(Value::as_str)
        .is_some_and(|policy| policy != "Background");
    let orphan = options.get("orphanDependents").and_then(Value::as_bool) == Some(true);
    if foreground || orphan {
        return Err(Failure::new(
            422,
            "Invalid",
            "only background deletion is implemented; foreground and orphan propagation are unsupported",
        ));
    }
    Ok(())
}

/// Read the object UID without an indexing panic on malformed stored JSON.
fn object_uid(obj: &Value) -> String {
    obj.get("metadata")
        .and_then(|metadata| metadata.get("uid"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned()
}

fn deletion_requested(obj: &Value) -> bool {
    obj["metadata"]["deletionTimestamp"]
        .as_str()
        .is_some_and(|s| !s.is_empty())
}
fn finalizers_pending(obj: &Value) -> bool {
    obj["metadata"]["finalizers"]
        .as_array()
        .is_some_and(|a| a.iter().any(|v| v.as_str().is_some_and(|s| !s.is_empty())))
}
const NAMESPACE_FINALIZER: &str = "kubernetes";
const PROTECTED_NAMESPACES: &[&str] = &["default", "kube-system", "kube-public", "kube-node-lease"];
/// Namespace deletion is two-phase: mark Terminating with the `kubernetes`
/// finalizer, then remove once the namespace controller clears it.
fn namespace_finalizers(obj: &Value) -> Vec<String> {
    let mut finalizers: Vec<String> = crate::json_at(obj, &["metadata", "finalizers"])
        .as_array()
        .map(|array| {
            array
                .iter()
                .filter_map(|value| {
                    value
                        .as_str()
                        .filter(|text| !text.is_empty())
                        .map(str::to_owned)
                })
                .collect()
        })
        .unwrap_or_default();
    if !finalizers.iter().any(|item| item == NAMESPACE_FINALIZER) {
        finalizers.push(NAMESPACE_FINALIZER.into());
    }
    finalizers
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn finish_namespace_delete(
    api: &Api,
    k: StoreKey,
    current: StoredObject,
    obj: Value,
) -> Result<Response> {
    if !finalizers_pending(&obj) {
        api.store.delete(&k, current.revision).await?;
        api.cache_write(&k, None);
        return Ok(success(200));
    }
    Ok((StatusCode::OK, Json(obj)).into_response())
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn mark_namespace_terminating(
    api: &Api,
    k: StoreKey,
    current: StoredObject,
    mut obj: Value,
) -> Result<Response> {
    crate::json_set(&mut obj, &["metadata", "deletionTimestamp"], now().into());
    crate::json_set(&mut obj, &["status", "phase"], "Terminating".into());
    let finalizers = json!(namespace_finalizers(&obj));
    crate::json_set(&mut obj, &["metadata", "finalizers"], finalizers);
    let result = api.store.update(stored(k, &obj)?, current.revision).await?;
    Ok((StatusCode::OK, Json(object(result)?)).into_response())
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// Namespace deletion is two-phase: mark Terminating with the `kubernetes`
/// finalizer, then remove once the namespace controller clears it.
async fn delete_namespace(
    api: &Api,
    k: StoreKey,
    current: StoredObject,
    obj: Value,
) -> Result<Response> {
    let name = obj["metadata"]["name"].as_str().unwrap_or("");
    if PROTECTED_NAMESPACES.contains(&name) {
        return Err(Failure::new(
            403,
            "Forbidden",
            "this namespace cannot be deleted",
        ));
    }
    if deletion_requested(&obj) {
        return finish_namespace_delete(api, k, current, obj).await;
    }
    mark_namespace_terminating(api, k, current, obj).await
}

fn persist_code(expected: Option<u64>) -> StatusCode {
    if expected.is_some() {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// `pods/{name}/binding`: the scheduler's one-shot assignment of a Pod to a
/// Node. The Pod must be unbound, alive, and match any stated preconditions.
fn finish_persist(
    api: &Api,
    k: &StoreKey,
    value: &Value,
    code: StatusCode,
    result: StoredObject,
) -> Result<Response> {
    api.cache_write(k, Some(value));
    Ok((code, Json(object(result)?)).into_response())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_binding_fields(value: &Value) -> Result<()> {
    if value["kind"] != "Binding" || value["apiVersion"] != "v1" {
        return Err(bad("binding requires v1 Binding"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_binding_metadata(
    target: &Target,
    binding: &k8s_openapi::api::core::v1::Binding,
) -> Result<()> {
    let name_ok = binding.metadata.name.as_ref() == target.name.as_ref();
    let namespace_ok = binding
        .metadata
        .namespace
        .as_ref()
        .is_none_or(|namespace| Some(namespace) == target.namespace.as_ref());
    if !name_ok || !namespace_ok {
        return Err(bad("binding metadata does not match endpoint"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_binding_target(binding: &k8s_openapi::api::core::v1::Binding) -> Result<()> {
    let kind_ok = binding.target.kind.as_deref() == Some("Node");
    let version_ok = binding
        .target
        .api_version
        .as_deref()
        .is_none_or(|version| version == "v1");
    if !kind_ok || !version_ok {
        return Err(bad("binding target must be a v1 Node"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn binding_node(binding: &k8s_openapi::api::core::v1::Binding) -> Result<String> {
    binding
        .target
        .name
        .as_deref()
        .filter(|name| resources::valid_name(name))
        .map(str::to_owned)
        .ok_or_else(|| bad("binding target node name is required"))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_binding(
    target: &Target,
    binding: &k8s_openapi::api::core::v1::Binding,
) -> Result<String> {
    validate_binding_metadata(target, binding)?;
    validate_binding_target(binding)?;
    binding_node(binding)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn parse_binding(
    target: &Target,
    value: Value,
) -> Result<(k8s_openapi::api::core::v1::Binding, String)> {
    validate_binding_fields(&value)?;
    let binding: k8s_openapi::api::core::v1::Binding = serde_json::from_value(value)?;
    let node = validate_binding(target, &binding)?;
    Ok((binding, node))
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn ensure_binding_node(api: &Api, node: &str) -> Result<()> {
    fetch(
        api,
        &key(format!("/registry/nodes/{node}"))?,
        "binding target node not found",
    )
    .await?;
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn bindable_pod(
    stored: StoredObject,
    binding: &k8s_openapi::api::core::v1::Binding,
) -> Result<(Value, u64)> {
    let revision = stored.revision;
    let pod = object(stored)?;
    check_bindable(&pod, binding, revision)?;
    Ok((pod, revision))
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn load_bindable_pod(
    api: &Api,
    target: &Target,
    binding: &k8s_openapi::api::core::v1::Binding,
    node: &str,
) -> Result<(StoreKey, Value, u64)> {
    ensure_binding_node(api, node).await?;
    let k = named(target)?;
    let stored_pod = fetch(api, &k, "Pod not found").await?;
    let (pod, revision) = bindable_pod(stored_pod, binding)?;
    Ok((k, pod, revision))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_bindable(
    pod: &Value,
    binding: &k8s_openapi::api::core::v1::Binding,
    revision: u64,
) -> Result<()> {
    let bound_or_deleting = crate::json_at(pod, &["spec", "nodeName"])
        .as_str()
        .is_some_and(|node| !node.is_empty())
        || !crate::json_at(pod, &["metadata", "deletionTimestamp"]).is_null();
    if bound_or_deleting {
        return Err(Failure::new(
            409,
            "Conflict",
            "Pod is already bound or terminating",
        ));
    }
    let revision_text = revision.to_string();
    let uid_mismatch = binding
        .metadata
        .uid
        .as_deref()
        .is_some_and(|uid| Some(uid) != crate::json_at(pod, &["metadata", "uid"]).as_str());
    let revision_mismatch = binding
        .metadata
        .resource_version
        .as_deref()
        .is_some_and(|rv| rv != revision_text);
    if uid_mismatch || revision_mismatch {
        return Err(Failure::new(409, "Conflict", "binding precondition failed"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn increment_generation(pod: &mut Value) -> Result<()> {
    let generation = pod["metadata"]["generation"].as_i64().unwrap_or(1);
    pod["metadata"]["generation"] = generation
        .checked_add(1)
        .ok_or_else(|| Failure::new(422, "Invalid", "generation overflow"))?
        .into();
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn commit_binding(
    api: &Api,
    k: StoreKey,
    mut pod: Value,
    node: String,
    revision: u64,
) -> Result<Response> {
    crate::json_set(&mut pod, &["spec", "nodeName"], node.into());
    increment_generation(&mut pod)?;
    let _admission_guard = api.admission_writes.lock().await;
    api.store.update(stored(k.clone(), &pod)?, revision).await?;
    api.cache_write(&k, Some(&pod));
    Ok(success(201))
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn bind(api: &Api, target: &Target, value: Value) -> Result<Response> {
    let (binding, node) = parse_binding(target, value)?;
    let (k, pod, revision) = load_bindable_pod(api, target, &binding, &node).await?;
    commit_binding(api, k, pod, node, revision).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use h3s_storage::{Error, Lease, LeaseId, ObjectList, SqliteStore, WatchSelect, WatchStream};
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    /// # Panics
    ///
    /// Panics when UID extraction from metadata fails.
    #[test]
    fn object_uid_reads_metadata_uid() {
        assert_eq!(object_uid(&json!({"metadata":{"uid":"abc"}})), "abc");
        assert_eq!(object_uid(&json!({})), "");
    }

    /// # Panics
    ///
    /// Panics when delete preconditions accept a mismatch or reject a match.
    #[test]
    fn delete_preconditions_check_uid_and_resource_version() {
        let obj = json!({"metadata":{"uid":"u","resourceVersion":"7"}});
        assert!(check_delete_preconditions(&json!({}), &obj).is_ok());
        let matching = json!({"preconditions":{"uid":"u","resourceVersion":"7"}});
        assert!(check_delete_preconditions(&matching, &obj).is_ok());
        let wrong_uid = json!({"preconditions":{"uid":"other"}});
        let error = check_delete_preconditions(&wrong_uid, &obj).unwrap_err();
        assert_eq!(error.code, 409);
        let wrong_revision = json!({"preconditions":{"resourceVersion":"6"}});
        let error = check_delete_preconditions(&wrong_revision, &obj).unwrap_err();
        assert_eq!(error.code, 409);
    }

    /// # Panics
    ///
    /// Panics when delete propagation policy validation diverges from contract.
    /// # Panics
    /// Panics when namespace finalizers keep empty entries or duplicate the kubernetes finalizer.
    #[test]
    fn namespace_finalizers_filter_empty_and_append_once() {
        assert_eq!(
            namespace_finalizers(&json!({"metadata":{"finalizers":["","x","kubernetes"]}})),
            vec!["x".to_owned(), "kubernetes".to_owned()]
        );
        assert_eq!(
            namespace_finalizers(&json!({"metadata":{"finalizers":["x"]}})),
            vec!["x".to_owned(), "kubernetes".to_owned()]
        );
        assert_eq!(
            namespace_finalizers(&json!({})),
            vec!["kubernetes".to_owned()]
        );
    }

    /// # Panics
    /// Panics when delete policy validation accepts foreground or orphan modes.
    #[test]
    fn delete_policy_allows_background_and_rejects_other_modes() {
        assert!(check_delete_policy(&json!({})).is_ok());
        assert!(check_delete_policy(&json!({"propagationPolicy":"Background"})).is_ok());
        let foreground = json!({"propagationPolicy":"Foreground"});
        assert_eq!(check_delete_policy(&foreground).unwrap_err().code, 422);
        let orphan_policy = json!({"propagationPolicy":"Orphan"});
        assert_eq!(check_delete_policy(&orphan_policy).unwrap_err().code, 422);
        let orphan_flag = json!({"orphanDependents": true});
        assert_eq!(check_delete_policy(&orphan_flag).unwrap_err().code, 422);
        assert!(check_delete_policy(&json!({"orphanDependents": false})).is_ok());
    }
    /// # Panics
    /// Panics when namespace finish does not remove an empty namespace or returns it while finalizers remain.
    #[tokio::test]
    async fn finish_namespace_delete_covers_removal_and_finalizer_paths() {
        let store: Arc<dyn h3s_storage::Storage> =
            Arc::new(h3s_storage::SqliteStore::open(":memory:").await.unwrap());
        let k = key("/registry/namespaces/team-a".into()).unwrap();
        let created = store
            .create(stored(k.clone(), &json!({"apiVersion":"v1","kind":"Namespace","metadata":{"name":"team-a"},"spec":{}})).unwrap())
            .await
            .unwrap();
        let api = Api::new(Arc::clone(&store)).await.unwrap();
        let pending = finish_namespace_delete(
            &api,
            k.clone(),
            created.clone(),
            json!({"metadata":{"name":"team-a","finalizers":["x"]}}),
        )
        .await
        .unwrap();
        assert_eq!(pending.status(), 200);
        assert!(store.get(&k).await.unwrap().is_some());
        let obj = object(created.clone()).unwrap();
        let result = finish_namespace_delete(&api, k.clone(), created, obj)
            .await
            .unwrap();
        assert_eq!(result.status(), 200);
        assert!(store.get(&k).await.unwrap().is_none());
    }
    /// # Panics
    /// Panics when the requested resource kind is unknown.
    fn write_target(kind: &str, namespace: Option<&str>, name: Option<&str>) -> Target {
        Target {
            resource: *crate::resources::RESOURCES
                .iter()
                .find(|resource| resource.kind == kind)
                .unwrap(),
            namespace: namespace.map(str::to_owned),
            name: name.map(str::to_owned),
            subresource: None,
        }
    }

    /// # Panics
    /// Panics when write helper validation accepts wrong kinds, namespaces or bind actors.
    #[tokio::test]
    async fn write_helpers_reject_wrong_gvk_namespace_and_node_binders() {
        let store: Arc<dyn h3s_storage::Storage> =
            Arc::new(h3s_storage::SqliteStore::open(":memory:").await.unwrap());
        let api = Api::new(store).await.unwrap();
        let configmap = write_target("ConfigMap", Some("team-a"), Some("c"));
        assert!(validate_gvk(&configmap, &json!({"apiVersion":"v1","kind":"ConfigMap"})).is_ok());
        assert_eq!(
            validate_gvk(&configmap, &json!({"apiVersion":"v1","kind":"Secret"}))
                .unwrap_err()
                .code,
            400
        );
        let mut scoped = json!({"metadata":{"name":"c"}});
        assert_eq!(cluster_namespace(&mut scoped).unwrap(), None);
        let mut illegal = json!({"metadata":{"name":"c","namespace":"team-a"}});
        assert_eq!(cluster_namespace(&mut illegal).unwrap_err().code, 400);
        let node = h3s_auth::User {
            name: "system:node:n1".into(),
            groups: vec!["system:nodes".into()],
        };
        let write = Write {
            api: &api,
            user: &node,
            target: &configmap,
            verb: "create",
            dry_run: false,
        };
        assert_eq!(ensure_bind_actor(&write).unwrap_err().code, 403);
        let human = h3s_auth::User {
            name: "alice".into(),
            groups: vec!["system:authenticated".into()],
        };
        let allowed = Write {
            user: &human,
            ..write
        };
        assert!(ensure_bind_actor(&allowed).is_ok());
    }

    /// # Panics
    /// Panics when binding validation accepts wrong fields, metadata or targets.
    #[test]
    fn validate_binding_rejects_wrong_fields_metadata_and_targets() {
        let target = Target {
            resource: *crate::resources::RESOURCES
                .iter()
                .find(|resource| resource.kind == "Pod")
                .unwrap(),
            namespace: Some("team-a".into()),
            name: Some("pod-a".into()),
            subresource: Some("binding"),
        };
        assert!(validate_binding_fields(&json!({"apiVersion":"v1","kind":"Binding"})).is_ok());
        assert_eq!(
            validate_binding_fields(&json!({"apiVersion":"v1","kind":"Pod"}))
                .unwrap_err()
                .code,
            400
        );
        let valid: k8s_openapi::api::core::v1::Binding = serde_json::from_value(json!({"apiVersion":"v1","kind":"Binding","metadata":{"name":"pod-a","namespace":"team-a"},"target":{"apiVersion":"v1","kind":"Node","name":"node-a"}})).unwrap();
        assert!(validate_binding_metadata(&target, &valid).is_ok());
        assert!(validate_binding_target(&valid).is_ok());
        let wrong_name: k8s_openapi::api::core::v1::Binding =
            serde_json::from_value(json!({"metadata":{"name":"other"},"target":{"kind":"Node"}}))
                .unwrap();
        assert_eq!(
            validate_binding_metadata(&target, &wrong_name)
                .unwrap_err()
                .code,
            400
        );
        let wrong_namespace: k8s_openapi::api::core::v1::Binding = serde_json::from_value(
            json!({"metadata":{"name":"pod-a","namespace":"other"},"target":{"kind":"Node"}}),
        )
        .unwrap();
        assert_eq!(
            validate_binding_metadata(&target, &wrong_namespace)
                .unwrap_err()
                .code,
            400
        );
        let wrong_target: k8s_openapi::api::core::v1::Binding = serde_json::from_value(
            json!({"metadata":{"name":"pod-a"},"target":{"kind":"Service"}}),
        )
        .unwrap();
        assert_eq!(
            validate_binding_target(&wrong_target).unwrap_err().code,
            400
        );
    }
    /// # Panics
    /// Panics when naming, binding preconditions or generation updates accept bad input.
    #[test]
    fn normalized_name_binding_preconditions_and_generation_cover_edges() {
        let mut update = json!({"metadata":{"generateName":"x-"}});
        assert!(normalized_name("update", &mut update).is_err());
        let mut created = json!({"metadata":{"generateName":"pod-"}});
        assert!(normalized_name("create", &mut created)
            .unwrap()
            .starts_with("pod-"));
        let pod = json!({"metadata":{"uid":"u1"},"spec":{}});
        let wrong_uid: k8s_openapi::api::core::v1::Binding = serde_json::from_value(
            json!({"metadata":{"uid":"wrong"},"target":{"kind":"Node","name":"n"}}),
        )
        .unwrap();
        assert_eq!(check_bindable(&pod, &wrong_uid, 7).unwrap_err().code, 409);
        let wrong_revision: k8s_openapi::api::core::v1::Binding = serde_json::from_value(
            json!({"metadata":{"resourceVersion":"8"},"target":{"kind":"Node","name":"n"}}),
        )
        .unwrap();
        assert_eq!(
            check_bindable(&pod, &wrong_revision, 7).unwrap_err().code,
            409
        );
        let good: k8s_openapi::api::core::v1::Binding =
            serde_json::from_value(json!({"target":{"kind":"Node","name":"n"}})).unwrap();
        assert!(check_bindable(&pod, &good, 7).is_ok());
        let bound = json!({"metadata":{"uid":"u1"},"spec":{"nodeName":"node-a"}});
        assert_eq!(check_bindable(&bound, &good, 7).unwrap_err().code, 409);
        let mut generation = json!({"metadata":{"generation":4}});
        increment_generation(&mut generation).unwrap();
        assert_eq!(
            crate::json_at(&generation, &["metadata", "generation"]),
            &json!(5)
        );
    }

    /// # Panics
    /// Panics if patched metadata or revision validation differs.
    #[test]
    fn ensure_patched_metadata_and_validate_revision_enforce_rules() {
        assert!(
            ensure_patched_metadata(&json!("str")).is_err(),
            "non-object"
        );
        assert!(
            ensure_patched_metadata(&json!({"spec": {}})).is_err(),
            "no metadata"
        );
        assert!(
            ensure_patched_metadata(&json!({"metadata": "bad"})).is_err(),
            "bad metadata"
        );
        assert!(
            ensure_patched_metadata(&json!({"metadata": {}})).is_ok(),
            "valid metadata"
        );
        assert!(
            validate_patched_revision(&json!(null), "5").is_ok(),
            "null rv ok"
        );
        assert_eq!(
            validate_patched_revision(&json!(42), "5")
                .err()
                .map(|f| f.code),
            Some(422),
            "non-str rv"
        );
        assert!(
            validate_patched_revision(&json!("5"), "5").is_ok(),
            "matching rv ok"
        );
        assert_eq!(
            validate_patched_revision(&json!("6"), "5")
                .err()
                .map(|f| f.code),
            Some(409),
            "mismatch rv"
        );
    }

    /// # Panics
    /// Panics if applying or finalizing patched revision differs.
    #[test]
    fn apply_and_finalize_patched_revision_update_metadata() {
        let mut obj = json!({"metadata": {}});
        assert!(
            apply_patched_revision(&mut obj, "7".into()).is_ok(),
            "apply rv"
        );
        assert_eq!(
            obj.get("metadata").and_then(|m| m.get("resourceVersion")),
            Some(&json!("7"))
        );
        assert!(
            apply_patched_revision(&mut json!({}), "7".into()).is_err(),
            "missing meta"
        );
        let mut full = json!({"metadata": {}});
        assert!(
            finalize_patched(&mut full, "9".into()).is_ok(),
            "finalize ok"
        );
        assert_eq!(
            full.get("metadata").and_then(|m| m.get("resourceVersion")),
            Some(&json!("9"))
        );
        assert!(
            finalize_patched(&mut json!({}), "9".into()).is_err(),
            "finalize rejects"
        );
    }

    /// # Panics
    /// Panics when scale replica bounds, RV checks, or generation bumping drift.
    #[test]
    fn scale_helpers_validate_replicas_rv_and_generation() {
        assert_eq!(
            extract_scale_replicas(&json!({"spec": {"replicas": 0}})).ok(),
            Some(0)
        );
        assert_eq!(
            extract_scale_replicas(&json!({"spec": {"replicas": 4}})).ok(),
            Some(4)
        );
        assert!(extract_scale_replicas(&json!({"spec": {"replicas": -1}})).is_err());
        assert!(extract_scale_replicas(&json!({"spec": {}})).is_err());
        assert!(check_scale_rv(&json!({"metadata": {}}), "7").is_ok());
        assert!(check_scale_rv(&json!({"metadata": {"resourceVersion": ""}}), "7").is_ok());
        assert!(check_scale_rv(&json!({"metadata": {"resourceVersion": "7"}}), "7").is_ok());
        assert!(check_scale_rv(&json!({"metadata": {"resourceVersion": "6"}}), "7").is_err());
        let mut parent = json!({"metadata": {"generation": 2}, "spec": {"replicas": 1}});
        update_scaled_parent(&mut parent, 1);
        assert_eq!(parent.pointer("/metadata/generation"), Some(&json!(2)));
        update_scaled_parent(&mut parent, 3);
        assert_eq!(parent.pointer("/metadata/generation"), Some(&json!(3)));
        assert_eq!(parent.pointer("/spec/replicas"), Some(&json!(3)));
    }

    /// # Panics
    /// Panics when scale PUT or PATCH payload decoding drifts.
    #[test]
    fn decode_scale_payload_supports_put_and_patch_codecs() {
        let cur = json!({"spec": {"replicas": 1}});
        let put = decode_scale_payload(
            "update",
            "application/json",
            br#"{"spec":{"replicas":2}}"#,
            &cur,
        );
        assert_eq!(
            put.ok()
                .and_then(|v| v.pointer("/spec/replicas").and_then(Value::as_i64)),
            Some(2)
        );
        let merge = decode_scale_payload(
            "patch",
            "application/merge-patch+json",
            br#"{"spec":{"replicas":3}}"#,
            &cur,
        );
        assert_eq!(
            merge
                .ok()
                .and_then(|v| v.pointer("/spec/replicas").and_then(Value::as_i64)),
            Some(3)
        );
        let smerge = decode_scale_payload(
            "patch",
            "application/strategic-merge-patch+json",
            br#"{"spec":{"replicas":5}}"#,
            &cur,
        );
        assert_eq!(
            smerge
                .ok()
                .and_then(|v| v.pointer("/spec/replicas").and_then(Value::as_i64)),
            Some(5)
        );
    }

    /// # Panics
    /// Panics when JSON patch or unsupported media handling on scale payloads drifts.
    #[test]
    fn decode_scale_payload_handles_json_patch_and_rejections() {
        let cur = json!({"spec": {"replicas": 1}});
        let jp_body = br#"[{"op":"replace","path":"/spec/replicas","value":6}]"#;
        let jp = decode_scale_payload("patch", "application/json-patch+json", jp_body, &cur);
        assert_eq!(
            jp.ok()
                .and_then(|v| v.pointer("/spec/replicas").and_then(Value::as_i64)),
            Some(6)
        );
        assert!(
            decode_scale_payload("patch", "application/json-patch+json", b"bad", &cur).is_err()
        );
        let fail_jp = br#"[{"op":"test","path":"/spec/replicas","value":99}]"#;
        assert!(
            decode_scale_payload("patch", "application/json-patch+json", fail_jp, &cur).is_err()
        );
        assert!(decode_scale_payload("patch", "text/plain", b"{}", &cur).is_err());
    }

    /// # Panics
    /// Panics when defaulted status timestamp assertions fail.
    fn assert_defaulted_status_times(body: &Value) {
        let conditions = body
            .pointer("/status/conditions")
            .and_then(Value::as_array)
            .expect("conditions");
        for (index, condition) in conditions.iter().take(3).enumerate() {
            let time = condition
                .get("lastTransitionTime")
                .and_then(Value::as_str)
                .expect("stamped");
            assert!(
                time::OffsetDateTime::parse(time, &time::format_description::well_known::Rfc3339)
                    .is_ok(),
                "condition {index} time {time}"
            );
        }
        assert_eq!(
            conditions
                .get(3)
                .and_then(|condition| condition.get("lastTransitionTime")),
            Some(&json!("2020-01-01T00:00:00Z")),
            "existing time preserved"
        );
    }

    /// # Panics
    /// Panics when Service status condition timestamp defaulting misses or mutates other writes.
    #[test]
    fn service_status_condition_transition_times_default_before_validation() {
        let service = *crate::resources::RESOURCES
            .iter()
            .find(|resource| resource.kind == "Service")
            .expect("Service resource");
        let target = |subresource| Target {
            resource: service,
            namespace: Some("default".into()),
            name: Some("web".into()),
            subresource,
        };
        let mut body = json!({"status":{"conditions":[
            {"type":"A","status":"True"},
            {"type":"B","status":"False","lastTransitionTime":null},
            {"type":"C","status":"True","lastTransitionTime":""},
            {"type":"D","status":"True","lastTransitionTime":"2020-01-01T00:00:00Z"},
            "not-object"
        ]}});
        default_service_status_transition_times(&target(Some("status")), "update", &mut body);
        assert_defaulted_status_times(&body);
        let mut patched = json!({"status":{"conditions":[{"type":"A","status":"True"}]}});
        default_service_status_transition_times(&target(Some("status")), "patch", &mut patched);
        assert!(patched
            .pointer("/status/conditions/0/lastTransitionTime")
            .is_some());
        let mut plain = json!({"status":{"conditions":[{"type":"A","status":"True"}]}});
        default_service_status_transition_times(&target(None), "update", &mut plain);
        default_service_status_transition_times(&target(Some("status")), "create", &mut plain);
        assert!(plain
            .pointer("/status/conditions/0/lastTransitionTime")
            .is_none());
        let mut empty = json!({});
        default_service_status_transition_times(&target(Some("status")), "update", &mut empty);
        assert_eq!(empty, json!({}), "missing conditions untouched");
    }

    /// # Panics
    /// Panics when Pod delete helper skips marked, zero-grace, or defaulted paths.
    #[tokio::test]
    async fn delete_committed_object_covers_marked_zero_and_grace_branches() {
        let store: Arc<dyn h3s_storage::Storage> =
            Arc::new(h3s_storage::SqliteStore::open(":memory:").await.unwrap());
        let api = Api::new(Arc::clone(&store)).await.unwrap();
        let cases = [
            (
                "marked",
                json!({"metadata":{"name":"marked","deletionTimestamp":"2026-01-01T00:00:00Z"},"spec":{"terminationGracePeriodSeconds":5}}),
                json!({}),
            ),
            (
                "zero",
                json!({"metadata":{"name":"zero"},"spec":{"terminationGracePeriodSeconds":5}}),
                json!({"gracePeriodSeconds":0}),
            ),
            (
                "default",
                json!({"metadata":{"name":"default"},"spec":{}}),
                json!({}),
            ),
            (
                "preserved",
                json!({"metadata":{"name":"preserved"},"spec":{"terminationGracePeriodSeconds":12}}),
                json!({"gracePeriodSeconds":17}),
            ),
        ];
        for (suffix, value, options) in cases {
            let k = key(format!("/registry/pods/team-a/{suffix}")).unwrap();
            let created = store
                .create(stored(k.clone(), &value).unwrap())
                .await
                .unwrap();
            delete_committed_object(&api, &k, &created, &value, &options, "Pod")
                .await
                .unwrap();
            assert!(store.get(&k).await.unwrap().is_none(), "{suffix}");
        }
    }

    struct ConflictOnDelete {
        inner: SqliteStore,
        conflicts: AtomicUsize,
        update_conflicts: AtomicUsize,
        update_attempts: AtomicUsize,
        zero_on_conflict: bool,
        update_error: bool,
    }

    impl ConflictOnDelete {
        fn new(inner: SqliteStore, conflicts: usize) -> Self {
            Self {
                inner,
                conflicts: AtomicUsize::new(conflicts),
                update_conflicts: AtomicUsize::new(0),
                update_attempts: AtomicUsize::new(0),
                zero_on_conflict: false,
                update_error: false,
            }
        }
        fn with_updates(inner: SqliteStore, conflicts: usize, zero_on_conflict: bool) -> Self {
            let mut store = Self::new(inner, 0);
            store.update_conflicts = AtomicUsize::new(conflicts);
            store.zero_on_conflict = zero_on_conflict;
            store
        }
        fn with_update_error(inner: SqliteStore) -> Self {
            let mut store = Self::new(inner, 0);
            store.update_error = true;
            store
        }
    }

    impl Storage for ConflictOnDelete {
        fn get<'life0, 'life1, 'async_trait>(
            &'life0 self,
            key: &'life1 StoreKey,
        ) -> Pin<
            Box<
                dyn Future<Output = h3s_storage::Result<Option<StoredObject>>>
                    + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { self.inner.get(key).await })
        }

        fn list<'life0, 'async_trait>(
            &'life0 self,
            sel: ListSelect,
        ) -> Pin<Box<dyn Future<Output = h3s_storage::Result<ObjectList>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { self.inner.list(sel).await })
        }

        fn create<'life0, 'async_trait>(
            &'life0 self,
            obj: StoredObject,
        ) -> Pin<Box<dyn Future<Output = h3s_storage::Result<StoredObject>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { self.inner.create(obj).await })
        }

        fn update<'life0, 'async_trait>(
            &'life0 self,
            obj: StoredObject,
            rv: h3s_storage::ResourceVersion,
        ) -> Pin<Box<dyn Future<Output = h3s_storage::Result<StoredObject>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                let attempt = self.update_attempts.fetch_add(1, Ordering::SeqCst) + 1;
                if self.update_error {
                    return Err(Error::Worker("update failed".into()));
                }
                let remaining = self.update_conflicts.load(Ordering::SeqCst);
                if remaining > 0 {
                    self.update_conflicts.store(remaining - 1, Ordering::SeqCst);
                    if self.zero_on_conflict && attempt == 1 {
                        if let Some(current) = self.inner.get(&obj.key).await? {
                            let mut payload: Value =
                                serde_json::from_slice(&current.value).unwrap();
                            if let Some(status) =
                                payload.get_mut("status").and_then(Value::as_object_mut)
                            {
                                status.insert("disruptionsAllowed".into(), json!(0));
                            }
                            let updated = StoredObject {
                                key: current.key.clone(),
                                value: serde_json::to_vec(&payload).unwrap(),
                                revision: 0,
                            };
                            let _ = self.inner.update(updated, current.revision).await?;
                        }
                    }
                    return Err(Error::Conflict {
                        expected: rv,
                        actual: rv.saturating_add(1),
                    });
                }
                self.inner.update(obj, rv).await
            })
        }

        fn delete<'life0, 'life1, 'async_trait>(
            &'life0 self,
            key: &'life1 StoreKey,
            rv: h3s_storage::ResourceVersion,
        ) -> Pin<Box<dyn Future<Output = h3s_storage::Result<()>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                let remaining = self.conflicts.load(Ordering::SeqCst);
                if remaining > 0 {
                    self.conflicts.store(remaining - 1, Ordering::SeqCst);
                    return Err(Error::Conflict {
                        expected: rv,
                        actual: rv.saturating_add(1),
                    });
                }
                self.inner.delete(key, rv).await
            })
        }

        fn watch<'life0, 'async_trait>(
            &'life0 self,
            sel: WatchSelect,
        ) -> Pin<Box<dyn Future<Output = h3s_storage::Result<WatchStream>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { self.inner.watch(sel).await })
        }

        fn compact<'life0, 'async_trait>(
            &'life0 self,
            rev: h3s_storage::ResourceVersion,
        ) -> Pin<Box<dyn Future<Output = h3s_storage::Result<()>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { self.inner.compact(rev).await })
        }

        fn maintain<'life0, 'async_trait>(
            &'life0 self,
            window: h3s_storage::ResourceVersion,
        ) -> Pin<Box<dyn Future<Output = h3s_storage::Result<u64>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { self.inner.maintain(window).await })
        }

        fn lease_grant<'life0, 'async_trait>(
            &'life0 self,
            ttl: Duration,
        ) -> Pin<Box<dyn Future<Output = h3s_storage::Result<Lease>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { self.inner.lease_grant(ttl).await })
        }

        fn lease_keepalive<'life0, 'async_trait>(
            &'life0 self,
            id: LeaseId,
        ) -> Pin<Box<dyn Future<Output = h3s_storage::Result<()>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { self.inner.lease_keepalive(id).await })
        }
    }

    /// # Panics
    /// Panics when the fixed test user cannot be built.
    fn test_user() -> h3s_auth::User {
        h3s_auth::User {
            name: "alice".into(),
            groups: vec![],
        }
    }

    fn delete_write_fixture<'a>(api: &'a Api, user: &'a User, target: &'a Target) -> Write<'a> {
        Write {
            api,
            user,
            target,
            verb: "delete",
            dry_run: false,
        }
    }

    /// # Panics
    /// Panics when delete_collection_item handles missing or malformed objects incorrectly.
    #[tokio::test]
    async fn delete_collection_item_skips_missing_and_propagates_errors() {
        let store: Arc<dyn Storage> = Arc::new(SqliteStore::open(":memory:").await.unwrap());
        let api = Api::new(Arc::clone(&store)).await.unwrap();
        let user = test_user();
        let missing = write_target("ConfigMap", Some("team-a"), Some("missing"));
        let single = delete_write_fixture(&api, &user, &missing);
        assert_eq!(
            delete_collection_item(&single).await.ok(),
            Some(false),
            "missing object skipped"
        );
        let bad_key = key("/registry/configmaps/team-a/bad".into()).unwrap();
        store
            .create(StoredObject {
                key: bad_key,
                value: b"{invalid".to_vec(),
                revision: 0,
            })
            .await
            .unwrap();
        let bad = write_target("ConfigMap", Some("team-a"), Some("bad"));
        let single = delete_write_fixture(&api, &user, &bad);
        let failure = delete_collection_item(&single).await.unwrap_err();
        assert_eq!(
            failure.code, 500,
            "malformed stored object error propagated"
        );
    }

    /// # Panics
    /// Panics when delete_collection_item does not retry up to four conflicts.
    #[tokio::test]
    async fn delete_collection_item_retries_conflicts_up_to_four_attempts() {
        let user = test_user();
        for (conflicts, expected) in [(3usize, Ok(true)), (4usize, Err(409))] {
            let store = Arc::new(ConflictOnDelete::new(
                SqliteStore::open(":memory:").await.unwrap(),
                conflicts,
            ));
            let cloned: Arc<ConflictOnDelete> = Arc::clone(&store);
            let storage: Arc<dyn Storage> = cloned;
            let api = Api::new(Arc::clone(&storage)).await.unwrap();
            let k = key("/registry/configmaps/team-a/held".into()).unwrap();
            storage
                .create(StoredObject {
                    key: k.clone(),
                    value: serde_json::to_vec(&json!({
                        "apiVersion": "v1", "kind": "ConfigMap",
                        "metadata": {"name": "held", "namespace": "team-a"}
                    }))
                    .unwrap(),
                    revision: 0,
                })
                .await
                .unwrap();
            let target = write_target("ConfigMap", Some("team-a"), Some("held"));
            let single = delete_write_fixture(&api, &user, &target);
            let outcome = delete_collection_item(&single)
                .await
                .map_err(|error| error.code);
            assert_eq!(outcome, expected, "conflicts={conflicts}");
            assert_eq!(
                store.conflicts.load(Ordering::SeqCst),
                0,
                "conflict count consumed"
            );
            assert_eq!(
                storage.get(&k).await.unwrap().is_none(),
                expected.is_ok(),
                "object deletion outcome conflicts={conflicts}"
            );
        }
    }

    /// # Panics
    /// Panics when seeding the namespace or PDB fixture fails.
    async fn seed_pdb_eviction_objects(storage: &Arc<dyn Storage>, pdb_name: &str) {
        let namespace = json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {"name": "team-a"}
        });
        let namespace_key = key("/registry/namespaces/team-a".into()).unwrap();
        storage
            .create(StoredObject {
                key: namespace_key,
                value: serde_json::to_vec(&namespace).unwrap(),
                revision: 0,
            })
            .await
            .unwrap();
        let pdb = json!({
            "apiVersion": "policy/v1",
            "kind": "PodDisruptionBudget",
            "metadata": {"name": pdb_name, "namespace": "team-a", "generation": 1},
            "spec": {"minAvailable": 1, "selector": {"matchLabels": {"app": "web"}}},
            "status": {
                "observedGeneration": 1,
                "desiredHealthy": 1,
                "currentHealthy": 1,
                "disruptionsAllowed": 1,
                "expectedPods": 1
            }
        });
        let pdb_key = key(format!("/registry/poddisruptionbudgets/team-a/{pdb_name}")).unwrap();
        storage
            .create(StoredObject {
                key: pdb_key,
                value: serde_json::to_vec(&pdb).unwrap(),
                revision: 0,
            })
            .await
            .unwrap();
    }

    fn eviction_pod_value() -> Value {
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "web",
                "namespace": "team-a",
                "labels": {"app": "web"}
            },
            "status": {
                "phase": "Running",
                "conditions": [{
                    "type": "Ready",
                    "status": "True",
                    "lastTransitionTime": "2026-01-01T00:00:00Z"
                }]
            }
        })
    }

    /// # Panics
    /// Panics when PDB eviction updates do not retry after a conflict.
    #[tokio::test]
    async fn evict_with_pdb_retries_conflicts() {
        let user = test_user();
        let pod = eviction_pod_value();
        let inner = SqliteStore::open(":memory:").await.unwrap();
        let store = Arc::new(ConflictOnDelete::with_updates(inner, 1, false));
        let cloned: Arc<ConflictOnDelete> = Arc::clone(&store);
        let storage: Arc<dyn Storage> = cloned;
        let api = Api::new(Arc::clone(&storage)).await.unwrap();
        seed_pdb_eviction_objects(&storage, "guard").await;
        let target = write_target("Pod", Some("team-a"), Some("web"));
        let write = Write {
            api: &api,
            user: &user,
            target: &target,
            verb: "create",
            dry_run: false,
        };
        assert!(evict_with_pdb(&write, &pod, false).await.is_ok(), "retried");
        assert_eq!(
            store.update_attempts.load(Ordering::SeqCst),
            2,
            "two attempts"
        );
        let pdb_key = key("/registry/poddisruptionbudgets/team-a/guard".into()).unwrap();
        let saved = object(storage.get(&pdb_key).await.unwrap().unwrap()).unwrap();
        assert_eq!(
            saved.pointer("/status/disruptionsAllowed"),
            Some(&json!(0)),
            "budget"
        );
        assert!(
            saved.pointer("/status/disruptedPods/web").is_some(),
            "recorded"
        );
    }

    /// # Panics
    /// Panics when a competing update is not rechecked before retrying.
    #[tokio::test]
    async fn evict_with_pdb_rechecks_budget_after_conflict() {
        let user = test_user();
        let pod = eviction_pod_value();
        let inner = SqliteStore::open(":memory:").await.unwrap();
        let race = Arc::new(ConflictOnDelete::with_updates(inner, 1, true));
        let race_clone: Arc<ConflictOnDelete> = Arc::clone(&race);
        let race_storage: Arc<dyn Storage> = race_clone;
        let race_api = Api::new(Arc::clone(&race_storage)).await.unwrap();
        seed_pdb_eviction_objects(&race_storage, "guard").await;
        let target = write_target("Pod", Some("team-a"), Some("web"));
        let race_write = Write {
            api: &race_api,
            user: &user,
            target: &target,
            verb: "create",
            dry_run: false,
        };
        let error = evict_with_pdb(&race_write, &pod, false).await.unwrap_err();
        assert_eq!(error.code, 429, "recheck after conflict denies");
        assert_eq!(
            race.update_attempts.load(Ordering::SeqCst),
            1,
            "denial stops"
        );
        let pdb_key = key("/registry/poddisruptionbudgets/team-a/guard".into()).unwrap();
        let saved = object(race_storage.get(&pdb_key).await.unwrap().unwrap()).unwrap();
        assert_eq!(
            saved.pointer("/status/disruptionsAllowed"),
            Some(&json!(0)),
            "kept"
        );
        assert!(
            saved.pointer("/status/disruptedPods").is_none(),
            "no disruption"
        );
    }

    /// # Panics
    /// Panics when PDB eviction conflicts are not bounded to four attempts.
    #[tokio::test]
    async fn evict_with_pdb_bounds_conflicts() {
        let user = test_user();
        let pod = eviction_pod_value();
        let target = write_target("Pod", Some("team-a"), Some("web"));
        let inner = SqliteStore::open(":memory:").await.unwrap();
        let store = Arc::new(ConflictOnDelete::with_updates(inner, 10, false));
        let cloned: Arc<ConflictOnDelete> = Arc::clone(&store);
        let storage: Arc<dyn Storage> = cloned;
        let api = Api::new(Arc::clone(&storage)).await.unwrap();
        seed_pdb_eviction_objects(&storage, "guard").await;
        let write = Write {
            api: &api,
            user: &user,
            target: &target,
            verb: "create",
            dry_run: false,
        };
        let error = evict_with_pdb(&write, &pod, false).await.unwrap_err();
        assert_eq!(error.code, 409, "conflict retries exhausted");
        assert_eq!(
            store.update_attempts.load(Ordering::SeqCst),
            4,
            "four attempts"
        );
        let pdb_key = key("/registry/poddisruptionbudgets/team-a/guard".into()).unwrap();
        let saved = object(storage.get(&pdb_key).await.unwrap().unwrap()).unwrap();
        assert_eq!(
            saved.pointer("/status/disruptionsAllowed"),
            Some(&json!(1)),
            "unchanged"
        );
    }

    /// # Panics
    /// Panics when non-conflict PDB update errors are retried or swallowed.
    #[tokio::test]
    async fn evict_with_pdb_propagates_storage_errors() {
        let user = test_user();
        let pod = eviction_pod_value();
        let target = write_target("Pod", Some("team-a"), Some("web"));
        let inner = SqliteStore::open(":memory:").await.unwrap();
        let failing = Arc::new(ConflictOnDelete::with_update_error(inner));
        let failing_clone: Arc<ConflictOnDelete> = Arc::clone(&failing);
        let failing_storage: Arc<dyn Storage> = failing_clone;
        let failing_api = Api::new(Arc::clone(&failing_storage)).await.unwrap();
        seed_pdb_eviction_objects(&failing_storage, "guard").await;
        let failing_write = Write {
            api: &failing_api,
            user: &user,
            target: &target,
            verb: "create",
            dry_run: false,
        };
        let error = evict_with_pdb(&failing_write, &pod, false)
            .await
            .unwrap_err();
        assert_eq!(error.code, 500, "storage error propagated");
        assert_eq!(
            failing.update_attempts.load(Ordering::SeqCst),
            1,
            "one attempt"
        );
    }

    /// # Panics
    /// Panics when dry-run eviction touches PDB status.
    #[tokio::test]
    async fn evict_with_pdb_dry_run_skips_update() {
        let user = test_user();
        let target = write_target("Pod", Some("team-a"), Some("web"));
        let inner = SqliteStore::open(":memory:").await.unwrap();
        let store = Arc::new(ConflictOnDelete::with_updates(inner, 10, false));
        let cloned: Arc<ConflictOnDelete> = Arc::clone(&store);
        let storage: Arc<dyn Storage> = cloned;
        let api = Api::new(Arc::clone(&storage)).await.unwrap();
        seed_pdb_eviction_objects(&storage, "guard").await;
        let write = Write {
            api: &api,
            user: &user,
            target: &target,
            verb: "create",
            dry_run: false,
        };
        assert!(
            evict_with_pdb(&write, &eviction_pod_value(), true)
                .await
                .is_ok(),
            "dry-run"
        );
        assert_eq!(store.update_attempts.load(Ordering::SeqCst), 0, "no update");
        let pdb_key = key("/registry/poddisruptionbudgets/team-a/guard".into()).unwrap();
        let saved = object(storage.get(&pdb_key).await.unwrap().unwrap()).unwrap();
        assert_eq!(
            saved.pointer("/status/disruptionsAllowed"),
            Some(&json!(1)),
            "untouched"
        );
    }

    /// # Panics
    /// Panics when terminal Pod eviction touches PDB status.
    #[tokio::test]
    async fn evict_with_pdb_terminal_bypass_skips_update() {
        let user = test_user();
        let target = write_target("Pod", Some("team-a"), Some("web"));
        let inner = SqliteStore::open(":memory:").await.unwrap();
        let store = Arc::new(ConflictOnDelete::with_updates(inner, 10, false));
        let cloned: Arc<ConflictOnDelete> = Arc::clone(&store);
        let storage: Arc<dyn Storage> = cloned;
        let api = Api::new(Arc::clone(&storage)).await.unwrap();
        seed_pdb_eviction_objects(&storage, "guard").await;
        let write = Write {
            api: &api,
            user: &user,
            target: &target,
            verb: "create",
            dry_run: false,
        };
        let mut terminal = eviction_pod_value();
        if let Some(status) = terminal.get_mut("status").and_then(Value::as_object_mut) {
            status.insert("phase".into(), json!("Succeeded"));
        }
        assert!(
            evict_with_pdb(&write, &terminal, false).await.is_ok(),
            "terminal"
        );
        assert_eq!(store.update_attempts.load(Ordering::SeqCst), 0, "no update");
        let pdb_key = key("/registry/poddisruptionbudgets/team-a/guard".into()).unwrap();
        let saved = object(storage.get(&pdb_key).await.unwrap().unwrap()).unwrap();
        assert_eq!(
            saved.pointer("/status/disruptionsAllowed"),
            Some(&json!(1)),
            "untouched"
        );
    }

    /// # Panics
    /// Panics when deletecollection rejects invalid selectors incorrectly.
    #[tokio::test]
    async fn delete_collection_write_rejects_invalid_selector() {
        let store: Arc<dyn Storage> = Arc::new(SqliteStore::open(":memory:").await.unwrap());
        let api = Api::new(Arc::clone(&store)).await.unwrap();
        let user = test_user();
        let target = write_target("ConfigMap", Some("team-a"), None);
        let write = Write {
            api: &api,
            user: &user,
            target: &target,
            verb: "deletecollection",
            dry_run: false,
        };
        let query = Query {
            params: std::collections::BTreeMap::from([("fieldSelector".into(), "invalid".into())]),
            commands: Vec::new(),
        };
        let failure = delete_collection_write(&write, &query).await.unwrap_err();
        assert_eq!(failure.code, 400, "invalid selector error");
    }

    /// # Panics
    /// Panics when deletecollection fails on a stored object without metadata.name.
    #[tokio::test]
    async fn delete_collection_write_skips_objects_without_metadata_name() {
        let store: Arc<dyn Storage> = Arc::new(SqliteStore::open(":memory:").await.unwrap());
        let api = Api::new(Arc::clone(&store)).await.unwrap();
        let k = key("/registry/configmaps/team-a/nameless".into()).unwrap();
        store
            .create(StoredObject {
                key: k,
                value: serde_json::to_vec(&json!({
                    "apiVersion": "v1", "kind": "ConfigMap", "metadata": {}
                }))
                .unwrap(),
                revision: 0,
            })
            .await
            .unwrap();
        let user = test_user();
        let target = write_target("ConfigMap", Some("team-a"), None);
        let write = Write {
            api: &api,
            user: &user,
            target: &target,
            verb: "deletecollection",
            dry_run: false,
        };
        let query = Query {
            params: std::collections::BTreeMap::new(),
            commands: Vec::new(),
        };
        let response = delete_collection_write(&write, &query).await.unwrap();
        assert_eq!(response.status(), 200, "nameless object skipped");
    }
}
