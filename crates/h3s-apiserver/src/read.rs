//! Reads: a single object, a paged list snapshot, or a watch stream. Node
//! grants pass a relationship guard that is re-checked as items are served.
use crate::{bad, named, nodes, object, resources::Target, table, Api, Failure, Result};
use axum::{
    body::{Body, Bytes},
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use futures_util::StreamExt;
use h3s_storage::{
    EventKind, ListSelect, ObjectList, ResourceVersion, RingRead, Storage, StoreKey, WatchEvent,
    WatchSelect,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{collections::BTreeMap, convert::Infallible, sync::Arc, time::Duration};

fn format_read_response(
    target: &Target,
    table_req: Option<table::TableRequest>,
    value: serde_json::Value,
) -> serde_json::Value {
    if target.subresource == Some("scale") {
        return scale_view(&value);
    }
    format_get_body(table_req, target.resource.kind, value)
}

fn format_get_body(
    table_req: Option<table::TableRequest>,
    kind: &str,
    value: serde_json::Value,
) -> serde_json::Value {
    match table_req {
        Some(req) => table::render_single(req, kind, value),
        None => value,
    }
}

fn format_scale_selector(obj: &serde_json::Value) -> String {
    let Some(map) = crate::json_at(obj, &["spec", "selector", "matchLabels"]).as_object() else {
        return String::new();
    };
    let mut pairs: Vec<String> = map
        .iter()
        .filter_map(|(k, v)| v.as_str().map(|s| format!("{k}={s}")))
        .collect();
    pairs.sort_unstable();
    pairs.join(",")
}

fn scale_metadata(obj: &serde_json::Value) -> serde_json::Value {
    let mut meta = serde_json::Map::new();
    for field in [
        "name",
        "namespace",
        "uid",
        "resourceVersion",
        "creationTimestamp",
    ] {
        if let Some(val) = crate::json_at(obj, &["metadata", field]).as_str() {
            meta.insert(field.to_owned(), json!(val));
        }
    }
    serde_json::Value::Object(meta)
}

/// Builds an `autoscaling/v1` `Scale` representation of a scalable workload object.
pub(crate) fn scale_view(obj: &serde_json::Value) -> serde_json::Value {
    let spec_replicas = crate::json_at(obj, &["spec", "replicas"])
        .as_i64()
        .unwrap_or(1);
    let status_replicas = crate::json_at(obj, &["status", "replicas"])
        .as_i64()
        .unwrap_or(0);
    json!({
        "apiVersion": "autoscaling/v1",
        "kind": "Scale",
        "metadata": scale_metadata(obj),
        "spec": {"replicas": spec_replicas},
        "status": {
            "replicas": status_replicas,
            "selector": format_scale_selector(obj)
        }
    })
}

/// # Errors
/// Returns an error when the operation or validation fails.
pub(crate) async fn get(
    api: &Api,
    target: &Target,
    table_req: Option<table::TableRequest>,
) -> Result<Response> {
    let obj = api
        .store
        .get(&named(target)?)
        .await?
        .ok_or_else(|| Failure::new(404, "NotFound", "object not found"))?;
    Ok(Json(format_read_response(target, table_req, object(obj)?)).into_response())
}

#[derive(Serialize, Deserialize)]
struct Continue {
    revision: u64,
    key: String,
    prefix: String,
    labels: String,
    fields: String,
}
/// # Errors
/// Returns an error when the operation or validation fails.
fn number(q: &BTreeMap<String, String>, name: &str) -> Result<Option<u64>> {
    q.get(name)
        .map(|v| v.parse().map_err(|_| bad("invalid numeric query value")))
        .transpose()
}

struct ListQuery {
    labels: String,
    fields: String,
    limit: usize,
    select: ListSelect,
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn decode_continue(token: &str) -> Result<Continue> {
    let bytes = URL_SAFE_NO_PAD
        .decode(token)
        .map_err(|error| bad(format!("invalid continue token: {error}")))?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn continue_scope_matches(token: &Continue, target: &Target, labels: &str, fields: &str) -> bool {
    token.prefix == target.prefix() && token.labels == labels && token.fields == fields
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn continue_revision(select: &ListSelect, token: &Continue) -> Result<ResourceVersion> {
    let mismatch = select
        .at_revision
        .is_some_and(|revision| revision != 0 && revision != token.revision);
    if mismatch {
        return Err(bad("continue token resourceVersion mismatch"));
    }
    Ok(token.revision)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn apply_continue(
    select: &mut ListSelect,
    target: &Target,
    labels: &str,
    fields: &str,
    token: &str,
) -> Result<()> {
    let token = decode_continue(token)?;
    if !continue_scope_matches(&token, target, labels, fields) {
        return Err(bad("continue token scope or selector mismatch"));
    }
    let revision = continue_revision(select, &token)?;
    select.at_revision = Some(revision);
    select.start_after = Some(crate::key(token.key)?);
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn parse_list_query(target: &Target, q: &BTreeMap<String, String>) -> Result<ListQuery> {
    let mut select = ListSelect::new(target.prefix());
    select.at_revision = number(q, "resourceVersion")?;
    let limit = number(q, "limit")?
        .filter(|limit| *limit > 0)
        .unwrap_or(256)
        .min(4096) as usize;
    let labels = q.get("labelSelector").cloned().unwrap_or_default();
    let fields = q.get("fieldSelector").cloned().unwrap_or_default();
    if let Some(token) = q.get("continue").filter(|token| !token.is_empty()) {
        apply_continue(&mut select, target, &labels, &fields, token)?;
    }
    Ok(ListQuery {
        labels,
        fields,
        limit,
        select,
    })
}

struct ListStep {
    lines: Vec<Bytes>,
    scanned: usize,
    returned: usize,
    next: Option<StoreKey>,
    page_next: Option<StoreKey>,
    done: bool,
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn selected_object(
    api: &Api,
    stored: h3s_storage::StoredObject,
    selection: &crate::selectors::Selection,
    read_guard: Option<&nodes::ReadGuard>,
) -> std::io::Result<Option<serde_json::Value>> {
    let value = object(stored).map_err(|error| {
        std::io::Error::other(format!("invalid stored list object: {}", error.value()))
    })?;
    if !selection.matches(&value) {
        return Ok(None);
    }
    if let Some(guard) = read_guard {
        guard.check(api).await.map_err(|error| {
            std::io::Error::other(format!(
                "node object relationship revoked or unavailable: {}",
                error.value()
            ))
        })?;
    }
    Ok(Some(value))
}

fn list_stopped(returned: usize, limit: usize, scanned: usize) -> bool {
    returned >= limit || scanned >= 4096
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn append_list_value(
    value: Option<serde_json::Value>,
    lines: &mut Vec<Bytes>,
    returned: &mut usize,
) -> std::io::Result<()> {
    let Some(value) = value else {
        return Ok(());
    };
    if *returned > 0 {
        lines.push(Bytes::from_static(b","));
    }
    lines.push(Bytes::from(
        serde_json::to_vec(&value).map_err(std::io::Error::other)?,
    ));
    *returned += 1;
    Ok(())
}

struct ListContext<'a> {
    api: &'a Api,
    selection: &'a crate::selectors::Selection,
    read_guard: Option<&'a nodes::ReadGuard>,
    limit: usize,
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn list_step(
    context: &ListContext<'_>,
    page: ObjectList,
    mut scanned: usize,
    mut returned: usize,
) -> std::io::Result<ListStep> {
    let page_next = page.next_after;
    let count = page.items.len();
    let mut lines = Vec::new();
    for (index, stored) in page.items.into_iter().enumerate() {
        scanned += 1;
        let cursor = stored.key.clone();
        let value =
            selected_object(context.api, stored, context.selection, context.read_guard).await?;
        append_list_value(value, &mut lines, &mut returned)?;
        if list_stopped(returned, context.limit, scanned) {
            let next = (index + 1 < count || page_next.is_some()).then_some(cursor);
            return Ok(ListStep {
                lines,
                scanned,
                returned,
                next,
                page_next: None,
                done: true,
            });
        }
    }
    Ok(ListStep {
        lines,
        scanned,
        returned,
        next: None,
        page_next,
        done: false,
    })
}

fn list_start(target: &Target) -> String {
    format!(
        "{{\"apiVersion\":{},\"kind\":{},\"items\":[",
        json!(target.resource.api_version()),
        json!(format!("{}List", target.resource.kind))
    )
}

fn continue_token(
    revision: ResourceVersion,
    next: Option<&StoreKey>,
    prefix: &str,
    labels: &str,
    fields: &str,
) -> String {
    next.and_then(|key| {
        serde_json::to_vec(&Continue {
            revision,
            key: key.as_str().into(),
            prefix: prefix.to_owned(),
            labels: labels.to_owned(),
            fields: fields.to_owned(),
        })
        .ok()
    })
    .map(|bytes| URL_SAFE_NO_PAD.encode(bytes))
    .unwrap_or_default()
}

/// Decodes and appends a matching object to `items` if allowed by `context`.
///
/// # Errors
/// Returns `InternalError` when decoding or relationship guards fail.
async fn push_table_item(
    context: &ListContext<'_>,
    stored: h3s_storage::StoredObject,
    items: &mut Vec<serde_json::Value>,
) -> Result<()> {
    if let Some(value) = selected_object(context.api, stored, context.selection, context.read_guard)
        .await
        .map_err(|error| Failure::new(500, "InternalError", error.to_string()))?
    {
        items.push(value);
    }
    Ok(())
}

/// Scans one storage page into `items`, returning `Some(continue_cursor)` when stopped.
///
/// # Errors
/// Returns an error when object decoding or relationship guards fail.
async fn collect_table_page(
    context: &ListContext<'_>,
    page: ObjectList,
    scanned: &mut usize,
    items: &mut Vec<serde_json::Value>,
) -> Result<Option<Option<StoreKey>>> {
    let page_next = page.next_after;
    let count = page.items.len();
    for (index, stored) in page.items.into_iter().enumerate() {
        *scanned += 1;
        let cursor = stored.key.clone();
        push_table_item(context, stored, items).await?;
        if list_stopped(items.len(), context.limit, *scanned) {
            return Ok(Some(
                (index + 1 < count || page_next.is_some()).then_some(cursor),
            ));
        }
    }
    Ok(page_next.is_none().then_some(None))
}

/// Collects matched list items for server-side `Table` rendering.
///
/// # Errors
/// Returns an error when storage reads or relationship guards fail.
async fn collect_table_items(
    api: &Api,
    first_page: ObjectList,
    query: &mut ListQuery,
    selection: &crate::selectors::Selection,
    read_guard: Option<&nodes::ReadGuard>,
) -> Result<(Vec<serde_json::Value>, Option<StoreKey>)> {
    let context = ListContext {
        api,
        selection,
        read_guard,
        limit: query.limit,
    };
    let mut page = first_page;
    let mut items = Vec::new();
    let mut scanned = 0;
    loop {
        let page_next = page.next_after.clone();
        if let Some(done) = collect_table_page(&context, page, &mut scanned, &mut items).await? {
            return Ok((items, done));
        }
        query.select.start_after = page_next;
        page = api.store.list(query.select.clone()).await?;
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn remaining_item_count(
    api: &Api,
    selection: &crate::selectors::Selection,
    read_guard: Option<&nodes::ReadGuard>,
    mut select: ListSelect,
    cursor: &StoreKey,
) -> std::io::Result<u64> {
    select.start_after = Some(cursor.clone());
    let mut remaining = 0u64;
    loop {
        let page = api
            .store
            .list(select.clone())
            .await
            .map_err(std::io::Error::other)?;
        let next_after = page.next_after.clone();
        for stored in page.items {
            remaining = remaining.saturating_add(u64::from(
                selected_object(api, stored, selection, read_guard)
                    .await?
                    .is_some(),
            ));
        }
        let Some(next) = next_after else {
            break;
        };
        select.start_after = Some(next);
    }
    Ok(remaining)
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn apply_remaining_count(
    api: &Api,
    selection: &crate::selectors::Selection,
    read_guard: Option<&nodes::ReadGuard>,
    select: ListSelect,
    next: Option<&StoreKey>,
    body: &mut serde_json::Value,
) -> Result<()> {
    let Some(cursor) = next else {
        return Ok(());
    };
    let remaining = remaining_item_count(api, selection, read_guard, select, cursor)
        .await
        .map_err(|error| bad(error.to_string()))?;
    if body.get("metadata").is_some() {
        crate::json_set(body, &["metadata", "remainingItemCount"], json!(remaining));
    } else {
        crate::json_set(body, &["remainingItemCount"], json!(remaining));
    }
    Ok(())
}

struct ListCall<'a> {
    api: &'a Api,
    target: &'a Target,
    query: ListQuery,
    selection: crate::selectors::Selection,
    read_guard: Option<nodes::ReadGuard>,
    page: ObjectList,
    revision: ResourceVersion,
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn list_table(mut call: ListCall<'_>, req: table::TableRequest) -> Result<Response> {
    let (items, next) = collect_table_items(
        call.api,
        call.page,
        &mut call.query,
        &call.selection,
        call.read_guard.as_ref(),
    )
    .await?;
    let token = continue_token(
        call.revision,
        next.as_ref(),
        &call.target.prefix(),
        &call.query.labels,
        &call.query.fields,
    );
    let mut body = table::render_list(
        req,
        call.target.resource.kind,
        &call.revision.to_string(),
        &token,
        items,
    );
    apply_remaining_count(
        call.api,
        &call.selection,
        call.read_guard.as_ref(),
        call.query.select.clone(),
        next.as_ref(),
        &mut body,
    )
    .await?;
    Ok(Json(body).into_response())
}

struct ListBody {
    lines: Vec<u8>,
    select: ListSelect,
    next: Option<StoreKey>,
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn collect_list_body(
    api: &Api,
    selection: &crate::selectors::Selection,
    read_guard: Option<&nodes::ReadGuard>,
    mut select: ListSelect,
    mut page: ObjectList,
    limit: usize,
) -> Result<ListBody> {
    let store = Arc::clone(&api.store);
    let context = ListContext {
        api,
        selection,
        read_guard,
        limit,
    };
    let mut body = Vec::new();
    let mut scanned = 0;
    let mut returned = 0;
    let mut next = None;
    loop {
        let mut step = list_step(&context, page, scanned, returned)
            .await
            .map_err(|error| bad(error.to_string()))?;
        body.extend(
            std::mem::take(&mut step.lines)
                .iter()
                .flat_map(|line| line.iter().copied()),
        );
        scanned = step.scanned;
        returned = step.returned;
        if step.done {
            next = step.next;
            break;
        }
        let Some(cursor) = step.page_next else {
            break;
        };
        select.start_after = Some(cursor);
        page = store.list(select.clone()).await?;
    }
    Ok(ListBody {
        lines: body,
        select,
        next,
    })
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn list_json(call: ListCall<'_>) -> Result<Response> {
    let limit = call.query.limit;
    let start = list_start(call.target);
    let body = collect_list_body(
        call.api,
        &call.selection,
        call.read_guard.as_ref(),
        call.query.select,
        call.page,
        limit,
    )
    .await?;
    let token = continue_token(
        call.revision,
        body.next.as_ref(),
        &call.target.prefix(),
        &call.query.labels,
        &call.query.fields,
    );
    let mut metadata = json!({"resourceVersion":call.revision.to_string(),"continue":token});
    apply_remaining_count(
        call.api,
        &call.selection,
        call.read_guard.as_ref(),
        body.select,
        body.next.as_ref(),
        &mut metadata,
    )
    .await?;
    let mut bytes = start.into_bytes();
    bytes.extend_from_slice(&body.lines);
    bytes.extend_from_slice(format!("],\"metadata\":{}}}", metadata).as_bytes());
    Ok((
        [("content-type", "application/json")],
        Body::from(Bytes::from(bytes)),
    )
        .into_response())
}

/// # Errors
/// Returns an error when the operation or validation fails.
pub(crate) async fn list(
    api: &Api,
    target: &Target,
    q: &BTreeMap<String, String>,
    selection: crate::selectors::Selection,
    read_guard: Option<nodes::ReadGuard>,
    table_req: Option<table::TableRequest>,
) -> Result<Response> {
    let mut query = parse_list_query(target, q)?;
    let page = api.store.list(query.select.clone()).await?;
    let revision = page.revision;
    query.select.at_revision = Some(revision);
    let call = ListCall {
        api,
        target,
        query,
        selection,
        read_guard,
        page,
        revision,
    };
    if let Some(req) = table_req {
        return list_table(call, req).await;
    }
    list_json(call).await
}

const BOOKMARK_INTERVAL: Duration = Duration::from_secs(10);

struct WatchOptions {
    initial: Option<bool>,
    requested: Option<ResourceVersion>,
    timeout: Duration,
    bookmarks: bool,
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn parse_initial(q: &BTreeMap<String, String>) -> Result<Option<bool>> {
    match q.get("sendInitialEvents").map(String::as_str) {
        None => Ok(None),
        Some("true") => Ok(Some(true)),
        Some("false") => Ok(Some(false)),
        Some(_) => Err(bad("sendInitialEvents must be true or false")),
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_mode(initial: Option<bool>, mode: &str) -> Result<()> {
    match (initial, mode) {
        (Some(_), "NotOlderThan") | (None, "") => Ok(()),
        (Some(_), _) => Err(bad(
            "sendInitialEvents requires resourceVersionMatch=NotOlderThan",
        )),
        _ => Err(bad("watch resourceVersionMatch requires sendInitialEvents")),
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_continue_mode(q: &BTreeMap<String, String>, mode: &str) -> Result<()> {
    if !mode.is_empty() && q.get("continue").is_some_and(|value| !value.is_empty()) {
        return Err(bad("watch resourceVersionMatch forbids continue"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_watch_match(initial: Option<bool>, q: &BTreeMap<String, String>) -> Result<()> {
    let mode = q
        .get("resourceVersionMatch")
        .map(String::as_str)
        .unwrap_or("");
    validate_mode(initial, mode)?;
    validate_continue_mode(q, mode)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn parse_watch_requested(q: &BTreeMap<String, String>) -> Result<Option<ResourceVersion>> {
    if q.get("resourceVersion").is_some_and(String::is_empty) {
        return Ok(None);
    }
    number(q, "resourceVersion")
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn parse_watch_timeout(q: &BTreeMap<String, String>) -> Result<Duration> {
    let seconds = number(q, "timeoutSeconds")?.unwrap_or(300).clamp(1, 600);
    Ok(Duration::from_secs(seconds))
}

impl WatchOptions {
    /// # Errors
    /// Returns an error when the operation or validation fails.
    fn parse(q: &BTreeMap<String, String>) -> Result<Self> {
        let initial = parse_initial(q)?;
        validate_watch_match(initial, q)?;
        let requested = parse_watch_requested(q)?;
        let timeout = parse_watch_timeout(q)?;
        Ok(Self {
            initial,
            requested,
            timeout,
            bookmarks: q.get("allowWatchBookmarks").is_some_and(|v| v == "true"),
        })
    }
}

struct WatchAnchor {
    cursor: ResourceVersion,
    snapshot: Option<ResourceVersion>,
    initial_pending: bool,
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn current_revision(store: &Arc<dyn Storage>, prefix: &str) -> Result<ResourceVersion> {
    let mut select = ListSelect::new(prefix);
    select.limit = 1;
    Ok(store.list(select).await?.revision)
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn validate_anchor(
    store: &Arc<dyn Storage>,
    prefix: &str,
    revision: ResourceVersion,
) -> Result<()> {
    let mut select = ListSelect::new(prefix);
    select.at_revision = Some(revision);
    select.limit = 1;
    let _ = store.list(select).await?;
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn anchor_initial(
    api: &Api,
    prefix: &str,
    requested: Option<ResourceVersion>,
) -> Result<WatchAnchor> {
    let current = current_revision(&api.store, prefix).await?;
    if let Some(requested) = requested.filter(|revision| *revision > current) {
        return Err(h3s_storage::Error::FutureRevision { requested, current }.into());
    }
    Ok(WatchAnchor {
        cursor: current,
        snapshot: Some(current),
        initial_pending: true,
    })
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn anchor_resume(
    api: &Api,
    prefix: &str,
    requested: Option<ResourceVersion>,
) -> Result<WatchAnchor> {
    let cursor = match requested {
        Some(revision) => {
            validate_anchor(&api.store, prefix, revision).await?;
            revision
        }
        None => current_revision(&api.store, prefix).await?,
    };
    Ok(WatchAnchor {
        cursor,
        snapshot: None,
        initial_pending: false,
    })
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn anchor_legacy(
    api: &Api,
    prefix: &str,
    requested: Option<ResourceVersion>,
) -> Result<WatchAnchor> {
    if let Some(revision) = requested {
        validate_anchor(&api.store, prefix, revision).await?;
        return Ok(WatchAnchor {
            cursor: revision,
            snapshot: None,
            initial_pending: false,
        });
    }
    let current = current_revision(&api.store, prefix).await?;
    Ok(WatchAnchor {
        cursor: current,
        snapshot: Some(current),
        initial_pending: false,
    })
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn watch_anchor(api: &Api, prefix: &str, options: &WatchOptions) -> Result<WatchAnchor> {
    let requested = options.requested.filter(|revision| *revision != 0);
    match options.initial {
        Some(true) => anchor_initial(api, prefix, requested).await,
        Some(false) => anchor_resume(api, prefix, requested).await,
        None => anchor_legacy(api, prefix, requested).await,
    }
}

fn json_line(value: &serde_json::Value) -> Bytes {
    Bytes::from(format!("{value}\n"))
}

fn error_line(error: &Failure) -> Bytes {
    json_line(&json!({"type":"ERROR","object":error.value()}))
}

fn bookmark_line(version: &str, kind: &str, revision: ResourceVersion, bound: bool) -> Bytes {
    let mut metadata = json!({"resourceVersion":revision.to_string()});
    if bound {
        crate::json_set(
            &mut metadata,
            &["annotations"],
            json!({"k8s.io/initial-events-end":"true"}),
        );
    }
    json_line(
        &json!({"type":"BOOKMARK","object":{"apiVersion":version,"kind":kind,"metadata":metadata}}),
    )
}

struct SnapshotPage {
    lines: Vec<Bytes>,
    next: Option<StoreKey>,
    stop: Option<Failure>,
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn snapshot_line(
    api: &Api,
    stored: h3s_storage::StoredObject,
    selection: &crate::selectors::Selection,
    read_guard: Option<&nodes::ReadGuard>,
) -> Result<Option<Bytes>> {
    if let Some(guard) = read_guard {
        guard.check(api).await?;
    }
    let value = object(stored)?;
    if !selection.matches(&value) {
        return Ok(None);
    }
    Ok(Some(json_line(&json!({"type":"ADDED","object":value}))))
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn snapshot_page(
    api: &Api,
    target: &Target,
    anchor: ResourceVersion,
    start: Option<StoreKey>,
    selection: &crate::selectors::Selection,
    read_guard: Option<&nodes::ReadGuard>,
) -> Result<SnapshotPage> {
    let mut select = ListSelect::new(target.prefix());
    select.at_revision = Some(anchor);
    select.start_after = start;
    select.limit = 256;
    let page = api.store.list(select).await?;
    let mut lines = Vec::new();
    for stored in page.items {
        match snapshot_line(api, stored, selection, read_guard).await {
            Ok(Some(line)) => lines.push(line),
            Ok(None) => {}
            Err(error) => {
                return Ok(SnapshotPage {
                    lines,
                    next: None,
                    stop: Some(error),
                });
            }
        }
    }
    Ok(SnapshotPage {
        lines,
        next: page.next_after,
        stop: None,
    })
}

enum EventOutcome {
    Line(Bytes),
    Skip,
    Stop(Failure),
}

#[cfg(test)]
impl EventOutcome {
    fn is_line(&self) -> bool {
        matches!(self, Self::Line(_))
    }

    fn is_stop(&self) -> bool {
        matches!(self, Self::Stop(_))
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn stored_value(value: Option<h3s_storage::StoredObject>) -> Result<Option<serde_json::Value>> {
    value.map(object).transpose()
}

fn event_line(revision: ResourceVersion, wire_type: &str, value: &serde_json::Value) -> Bytes {
    let mut value = value.clone();
    crate::json_set(
        &mut value,
        &["metadata", "resourceVersion"],
        revision.to_string().into(),
    );
    json_line(&json!({"type":wire_type,"object":value}))
}

fn transition_outcome(
    revision: ResourceVersion,
    before: bool,
    after: bool,
    current: Option<serde_json::Value>,
    previous: Option<serde_json::Value>,
) -> EventOutcome {
    if !before && !after {
        return EventOutcome::Skip;
    }
    if after {
        let Some(value) = current else {
            return EventOutcome::Skip;
        };
        let wire_type = if before { "MODIFIED" } else { "ADDED" };
        return EventOutcome::Line(event_line(revision, wire_type, &value));
    }
    let Some(value) = previous else {
        return EventOutcome::Skip;
    };
    EventOutcome::Line(event_line(revision, "DELETED", &value))
}

fn object_outcome(event: WatchEvent, selection: &crate::selectors::Selection) -> EventOutcome {
    let current = match stored_value(event.object) {
        Ok(value) => value,
        Err(error) => return EventOutcome::Stop(error),
    };
    let previous = match stored_value(event.previous) {
        Ok(value) => value,
        Err(error) => return EventOutcome::Stop(error),
    };
    let before = previous
        .as_ref()
        .is_some_and(|value| selection.matches(value));
    let after = event.kind != EventKind::Deleted
        && current
            .as_ref()
            .is_some_and(|value| selection.matches(value));
    transition_outcome(event.revision, before, after, current, previous)
}

fn bookmark_outcome(
    event: &WatchEvent,
    bookmarks: bool,
    initial_pending: &mut bool,
    version: &str,
    kind: &str,
) -> EventOutcome {
    if !bookmarks && !*initial_pending {
        return EventOutcome::Skip;
    }
    let bound = *initial_pending;
    *initial_pending = false;
    EventOutcome::Line(bookmark_line(version, kind, event.revision, bound))
}

struct WatchBatch {
    lines: Vec<Bytes>,
    stop: Option<Bytes>,
    done: bool,
}

impl WatchBatch {
    fn empty() -> Self {
        Self {
            lines: Vec::new(),
            stop: None,
            done: false,
        }
    }

    fn stopped(line: Bytes) -> Self {
        Self {
            stop: Some(line),
            ..Self::empty()
        }
    }
}

type FallbackNext =
    std::result::Result<Option<h3s_storage::Result<WatchEvent>>, tokio::time::error::Elapsed>;

struct WatchBody {
    api: Api,
    target: Target,
    selection: crate::selectors::Selection,
    read_guard: Option<nodes::ReadGuard>,
    bookmarks: bool,
    version: String,
    kind: &'static str,
    prefix: String,
    cursor: ResourceVersion,
    initial_pending: bool,
    snapshot: Option<(ResourceVersion, Option<StoreKey>)>,
    deadline: tokio::time::Instant,
    bookmark_at: tokio::time::Instant,
    fallback: Option<h3s_storage::WatchStream>,
}

impl WatchBody {
    fn new(
        api: &Api,
        target: &Target,
        selection: crate::selectors::Selection,
        read_guard: Option<nodes::ReadGuard>,
        options: &WatchOptions,
        anchor: &WatchAnchor,
    ) -> Self {
        let now = tokio::time::Instant::now();
        Self {
            api: api.clone(),
            target: target.clone(),
            selection,
            read_guard,
            bookmarks: options.bookmarks,
            version: target.resource.api_version(),
            kind: target.resource.kind,
            prefix: target.prefix(),
            cursor: anchor.cursor,
            initial_pending: anchor.initial_pending,
            snapshot: anchor.snapshot.map(|anchor| (anchor, None)),
            deadline: now + options.timeout,
            bookmark_at: now + BOOKMARK_INTERVAL,
            fallback: None,
        }
    }

    fn into_stream(
        self,
    ) -> impl futures_util::Stream<Item = std::result::Result<Bytes, Infallible>> + Send {
        let mut body = self;
        async_stream::stream! {
            let _watches = body.api.watching();
            let snapshot_anchor = body.snapshot.as_ref().map(|(anchor, _)| *anchor);
            while let Some((anchor, start)) = body.snapshot.take() {
                let page = body.load_snapshot(anchor, start).await;
                for line in page.lines { yield Ok::<Bytes, Infallible>(line); }
                if let Some(error) = page.stop {
                    yield Ok::<Bytes, Infallible>(error_line(&error));
                    return;
                }
            }
            if let Some(anchor) = snapshot_anchor {
                if body.initial_pending || body.bookmarks {
                    yield Ok::<Bytes, Infallible>(bookmark_line(
                        &body.version,
                        body.kind,
                        anchor,
                        body.initial_pending,
                    ));
                }
                body.initial_pending = false;
                body.cursor = anchor;
            }
            loop {
                let batch = body.next_step().await;
                for line in batch.lines { yield Ok::<Bytes, Infallible>(line); }
                if let Some(line) = batch.stop {
                    yield Ok::<Bytes, Infallible>(line);
                    break;
                }
                if batch.done { break; }
            }
        }
    }

    async fn load_snapshot(
        &mut self,
        anchor: ResourceVersion,
        start: Option<StoreKey>,
    ) -> SnapshotPage {
        match snapshot_page(
            &self.api,
            &self.target,
            anchor,
            start,
            &self.selection,
            self.read_guard.as_ref(),
        )
        .await
        {
            Ok(page) => {
                if let Some(next) = page.next.as_ref() {
                    self.snapshot = Some((anchor, Some(next.clone())));
                }
                page
            }
            Err(error) => SnapshotPage {
                lines: Vec::new(),
                next: None,
                stop: Some(error),
            },
        }
    }

    async fn next_step(&mut self) -> WatchBatch {
        if let Some(next) = self.poll_fallback().await {
            return self.finish_fallback(next).await;
        }
        self.poll_hub().await
    }

    async fn poll_fallback(&mut self) -> Option<FallbackNext> {
        let stream = self.fallback.as_mut()?;
        Some(tokio::time::timeout_at(self.deadline, stream.next()).await)
    }

    async fn poll_hub(&mut self) -> WatchBatch {
        match self
            .api
            .caches
            .hub
            .read_from(&self.prefix, self.cursor)
            .await
        {
            RingRead::Events(events, next) => {
                self.cursor = next;
                self.consume_or_wait(events).await
            }
            _ => self.start_fallback().await,
        }
    }

    async fn consume_or_wait(&mut self, events: Vec<WatchEvent>) -> WatchBatch {
        let batch = self.consume(events).await;
        if batch.lines.is_empty() && batch.stop.is_none() {
            self.wait_step().await
        } else {
            batch
        }
    }

    async fn finish_fallback(&mut self, next: FallbackNext) -> WatchBatch {
        match next {
            Err(_) | Ok(None) => WatchBatch {
                done: true,
                ..WatchBatch::empty()
            },
            Ok(Some(Err(error))) => WatchBatch::stopped(error_line(&Failure::from(error))),
            Ok(Some(Ok(event))) => self.consume(vec![event]).await,
        }
    }

    async fn consume(&mut self, events: Vec<WatchEvent>) -> WatchBatch {
        let mut batch = WatchBatch::empty();
        for event in events {
            match self.convert(event).await {
                EventOutcome::Line(line) => batch.lines.push(line),
                EventOutcome::Skip => {}
                EventOutcome::Stop(error) => {
                    batch.stop = Some(error_line(&error));
                    break;
                }
            }
        }
        batch
    }

    async fn convert(&mut self, event: WatchEvent) -> EventOutcome {
        if let Some(guard) = &self.read_guard {
            if let Err(error) = guard.check(&self.api).await {
                return EventOutcome::Stop(error);
            }
        }
        if event.kind == EventKind::Bookmark {
            return bookmark_outcome(
                &event,
                self.bookmarks,
                &mut self.initial_pending,
                &self.version,
                self.kind,
            );
        }
        object_outcome(event, &self.selection)
    }

    async fn start_fallback(&mut self) -> WatchBatch {
        let select = WatchSelect::new(self.prefix.clone(), Some(self.cursor));
        match self.api.store.watch(select).await {
            Ok(stream) => {
                self.fallback = Some(stream);
                self.wait_step().await
            }
            Err(error) => WatchBatch::stopped(error_line(&Failure::from(error))),
        }
    }

    async fn wait_step(&mut self) -> WatchBatch {
        let now = tokio::time::Instant::now();
        let wait_until = if self.bookmarks {
            self.bookmark_at.min(self.deadline)
        } else {
            self.deadline
        };
        if now >= wait_until {
            if now >= self.deadline {
                return WatchBatch {
                    done: true,
                    ..WatchBatch::empty()
                };
            }
            self.bookmark_at = now + BOOKMARK_INTERVAL;
            return WatchBatch {
                lines: vec![bookmark_line(&self.version, self.kind, self.cursor, false)],
                ..WatchBatch::empty()
            };
        }
        tokio::select! {
            _ = self.api.caches.hub.wait_for_change(self.cursor) => {},
            _ = tokio::time::sleep_until(wait_until) => {},
        }
        WatchBatch::empty()
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
pub(crate) async fn watch(
    api: &Api,
    target: &Target,
    q: &BTreeMap<String, String>,
    selection: crate::selectors::Selection,
    read_guard: Option<nodes::ReadGuard>,
) -> Result<Response> {
    let options = WatchOptions::parse(q)?;
    let prefix = target.prefix();
    let anchor = watch_anchor(api, &prefix, &options).await?;
    let body = WatchBody::new(api, target, selection, read_guard, &options, &anchor);
    Ok((
        [("content-type", "application/json")],
        Body::from_stream(body.into_stream()),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resources::RESOURCES;
    use h3s_storage::{SqliteStore, StoredObject};

    /// # Panics
    /// Panics when a precondition or fixture check fails.
    fn target() -> Target {
        Target {
            resource: *RESOURCES.iter().find(|r| r.kind == "ConfigMap").unwrap(),
            namespace: Some("team-a".into()),
            name: None,
            subresource: None,
        }
    }

    /// # Panics
    /// Panics when a precondition or fixture check fails.
    fn event(kind: EventKind, revision: ResourceVersion, value: &str) -> WatchEvent {
        WatchEvent {
            previous: None,
            kind,
            revision,
            object: Some(StoredObject {
                key: StoreKey::new("/registry/configmaps/team-a/a").unwrap(),
                value: value.as_bytes().to_vec(),
                revision,
            }),
        }
    }

    /// # Panics
    /// Panics when a precondition or fixture check fails.
    fn selection() -> crate::selectors::Selection {
        crate::selectors::Selection::parse("", "", "ConfigMap").unwrap()
    }

    fn query_map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    /// # Panics
    /// Panics when watch query validation accepts invalid combinations.
    #[test]
    fn watch_options_reject_invalid_and_parse_valid_configuration() {
        let invalid = [
            vec![("sendInitialEvents", "maybe")],
            vec![("sendInitialEvents", "true")],
            vec![("resourceVersionMatch", "Exact")],
            vec![("resourceVersion", "bad")],
            vec![("timeoutSeconds", "bad")],
            vec![
                ("sendInitialEvents", "true"),
                ("resourceVersionMatch", "NotOlderThan"),
                ("continue", "x"),
            ],
        ];
        for pairs in invalid {
            let map = query_map(&pairs);
            assert!(WatchOptions::parse(&map).is_err(), "{pairs:?}");
        }
        let wrong_match = WatchOptions::parse(&query_map(&[("sendInitialEvents", "true")]))
            .err()
            .unwrap();
        assert!(wrong_match.message.contains("NotOlderThan"));
        let valid = query_map(&[
            ("sendInitialEvents", "true"),
            ("resourceVersionMatch", "NotOlderThan"),
            ("timeoutSeconds", "10"),
            ("allowWatchBookmarks", "true"),
        ]);
        let options = WatchOptions::parse(&valid).unwrap();
        assert_eq!(options.initial, Some(true));
        assert!(options.bookmarks);
        assert_eq!(options.timeout, Duration::from_secs(10));
        assert!(
            parse_watch_requested(&query_map(&[("resourceVersion", "")]))
                .unwrap()
                .is_none()
        );
    }

    /// # Panics
    /// Panics when continue tokens accept mismatched scopes or revisions.
    #[test]
    fn continue_tokens_validate_scope_revision_and_encoding() {
        let mut select = ListSelect::new(target().prefix());
        let token = Continue {
            revision: 5,
            key: "/registry/configmaps/team-a/a".into(),
            prefix: target().prefix(),
            labels: String::new(),
            fields: String::new(),
        };
        let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&token).unwrap());
        assert!(apply_continue(&mut select, &target(), "", "", &encoded).is_ok());
        assert!(apply_continue(&mut select, &target(), "x", "", &encoded).is_err());
        assert!(apply_continue(&mut select, &target(), "", "", "not-base64!").is_err());
        let mut select = ListSelect::new(target().prefix());
        select.at_revision = Some(0);
        assert!(apply_continue(&mut select, &target(), "", "", &encoded).is_ok());
        let mut select = ListSelect::new(target().prefix());
        select.at_revision = Some(6);
        assert!(apply_continue(&mut select, &target(), "", "", &encoded).is_err());
    }

    /// # Panics
    /// Panics when event conversion misclassifies bookmarks, skips or invalid rows.
    #[tokio::test]
    async fn event_conversion_covers_bookmarks_skips_and_invalid_rows() {
        let mut pending = false;
        let bookmark = WatchEvent {
            previous: None,
            kind: EventKind::Bookmark,
            revision: 4,
            object: None,
        };
        assert!(matches!(
            bookmark_outcome(&bookmark, false, &mut pending, "v1", "ConfigMap"),
            EventOutcome::Skip
        ));
        pending = true;
        assert!(matches!(
            bookmark_outcome(&bookmark, false, &mut pending, "v1", "ConfigMap"),
            EventOutcome::Line(_)
        ));
        assert!(!pending);
        pending = true;
        assert!(matches!(
            bookmark_outcome(&bookmark, true, &mut pending, "v1", "ConfigMap"),
            EventOutcome::Line(_)
        ));
        assert!(!pending);
        assert!(matches!(
            object_outcome(
                event(EventKind::Added, 1, r#"{"metadata":{"name":"a"}}"#),
                &selection()
            ),
            EventOutcome::Line(_)
        ));
        assert!(matches!(
            object_outcome(
                event(EventKind::Deleted, 2, r#"{"metadata":{"name":"a"}}"#),
                &selection()
            ),
            EventOutcome::Skip
        ));
        assert!(matches!(
            object_outcome(event(EventKind::Added, 3, "bad-json"), &selection()),
            EventOutcome::Stop(_)
        ));
        let mut bad_previous = event(EventKind::Modified, 5, r#"{"metadata":{"name":"a"}}"#);
        bad_previous.previous = Some(StoredObject {
            key: StoreKey::new("/registry/configmaps/team-a/a").unwrap(),
            value: b"bad-json".to_vec(),
            revision: 4,
        });
        assert!(matches!(
            object_outcome(bad_previous, &selection()),
            EventOutcome::Stop(_)
        ));
        let mut mismatch = event(EventKind::Modified, 4, r#"{"metadata":{"name":"a"}}"#);
        mismatch.previous = Some(StoredObject {
            key: StoreKey::new("/registry/configmaps/team-a/b").unwrap(),
            value: br#"{"metadata":{"name":"b","namespace":"team-a"}}"#.to_vec(),
            revision: 3,
        });
        assert!(matches!(
            object_outcome(mismatch, &selection()),
            EventOutcome::Line(_)
        ));
    }

    /// # Panics
    /// Panics when snapshot pages omit matches or fail to stop on a revoked guard.
    #[tokio::test]
    async fn snapshot_page_covers_success_and_guard_stop() {
        let store: Arc<dyn Storage> = Arc::new(SqliteStore::open(":memory:").await.unwrap());
        store
            .create(StoredObject {
                key: StoreKey::new("/registry/configmaps/team-a/a").unwrap(),
                value: serde_json::to_vec(&json!({"metadata":{"name":"a","namespace":"team-a"}}))
                    .unwrap(),
                revision: 0,
            })
            .await
            .unwrap();
        let api = Api::new(store).await.unwrap();
        let page = snapshot_page(&api, &target(), 1, None, &selection(), None)
            .await
            .unwrap();
        assert_eq!(page.lines.len(), 1);
        assert!(page.next.is_none());
        assert!(page.stop.is_none());
        let page = snapshot_page(
            &api,
            &target(),
            1,
            None,
            &selection(),
            Some(&nodes::ReadGuard::new("missing", &target(), "x")),
        )
        .await
        .unwrap();
        assert!(page.stop.is_some());
    }
    /// # Panics
    /// Panics when the Pod target resource is absent from the resource table.
    fn pod_target() -> Target {
        Target {
            resource: *RESOURCES.iter().find(|r| r.kind == "Pod").unwrap(),
            namespace: None,
            name: None,
            subresource: None,
        }
    }

    /// # Panics
    /// Panics when a node-scoped watch selection or watch body cannot be created.
    fn spawn_node_watcher(
        api: &Api,
        base: ResourceVersion,
        index: usize,
    ) -> tokio::task::JoinHandle<Vec<Bytes>> {
        let api = api.clone();
        let target = pod_target();
        let fields = format!("spec.nodeName=node-{index:02}");
        let selection = crate::selectors::Selection::parse("", &fields, "Pod").unwrap();
        let options = WatchOptions {
            initial: None,
            requested: None,
            timeout: Duration::from_secs(5),
            bookmarks: false,
        };
        let anchor = WatchAnchor {
            cursor: base,
            snapshot: None,
            initial_pending: false,
        };
        tokio::spawn(async move {
            let mut body = WatchBody::new(&api, &target, selection, None, &options, &anchor);
            let mut lines = Vec::new();
            while lines.is_empty() {
                let batch = body.next_step().await;
                lines.extend(batch.lines);
                if let Some(stop) = batch.stop {
                    lines.push(stop);
                    break;
                }
                if batch.done {
                    break;
                }
            }
            lines
        })
    }

    /// # Panics
    /// Panics when a synthetic pod event revision overflows or publishing fails.
    async fn publish_node_events(api: &Api, base: ResourceVersion) {
        for index in 0..50 {
            let offset = u64::try_from(index).unwrap() + 1;
            let revision = base + offset;
            let node = format!("node-{index:02}");
            let name = format!("pod-{index:02}");
            let value = json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": name,
                    "namespace": "default",
                    "resourceVersion": revision.to_string()
                },
                "spec": {"nodeName": node}
            });
            let key = StoreKey::new(format!("/registry/pods/default/pod-{index:02}")).unwrap();
            let event = WatchEvent {
                previous: None,
                kind: EventKind::Added,
                revision,
                object: Some(StoredObject {
                    key,
                    value: serde_json::to_vec(&value).unwrap(),
                    revision,
                }),
            };
            assert!(api.caches.hub.publish(event).await, "publish {revision}");
        }
    }

    /// # Panics
    /// Panics when any of 50 node watchers drops, duplicates, or cross-delivers events.
    #[tokio::test]
    async fn fifty_node_watchers_receive_only_own_pod_events_without_drops() {
        let store: Arc<dyn Storage> = Arc::new(SqliteStore::open(":memory:").await.unwrap());
        let api = Api::new(store).await.unwrap();
        let base = api.caches.hub.current_revision().await;
        let tasks: Vec<_> = (0..50)
            .map(|index| spawn_node_watcher(&api, base, index))
            .collect();
        publish_node_events(&api, base).await;
        let results = tokio::time::timeout(
            Duration::from_secs(5),
            futures_util::future::join_all(tasks),
        )
        .await
        .expect("fanout timeout");
        for (index, result) in results.into_iter().enumerate() {
            let lines = result.unwrap();
            assert_eq!(lines.len(), 1, "node-{index:02} event count");
            let line = lines.first().unwrap();
            let value: serde_json::Value = serde_json::from_slice(line.as_ref()).unwrap();
            assert_eq!(value.get("type"), Some(&json!("ADDED")));
            let node = format!("node-{index:02}");
            assert_eq!(value.pointer("/object/spec/nodeName"), Some(&json!(node)));
            let pod = format!("pod-{index:02}");
            assert_eq!(value.pointer("/object/metadata/name"), Some(&json!(pod)));
        }
        assert_eq!(crate::cache::WATCH_HUB_CAPACITY, 4096);
    }

    /// # Panics
    /// Panics when a compacted watch cursor does not receive an explicit 410 Expired error.
    #[tokio::test]
    async fn stale_watch_receives_410_expired_after_compaction() {
        let store: Arc<dyn Storage> = Arc::new(SqliteStore::open(":memory:").await.unwrap());
        let api = Api::new(Arc::clone(&store)).await.unwrap();
        let old_cursor = current_revision(&store, "/registry/").await.unwrap();
        store
            .create(StoredObject {
                key: StoreKey::new("/registry/configmaps/default/a").unwrap(),
                value: serde_json::to_vec(&json!({"metadata":{"name":"a","namespace":"default"}}))
                    .unwrap(),
                revision: 0,
            })
            .await
            .unwrap();
        let floor = current_revision(&store, "/registry/").await.unwrap();
        assert!(floor > old_cursor);
        store.compact(floor).await.unwrap();
        api.caches.hub.set_floor(floor).await;
        let target = pod_target();
        let selection = crate::selectors::Selection::parse("", "", "Pod").unwrap();
        let options = WatchOptions {
            initial: None,
            requested: None,
            timeout: Duration::from_secs(1),
            bookmarks: false,
        };
        let anchor = WatchAnchor {
            cursor: old_cursor,
            snapshot: None,
            initial_pending: false,
        };
        let mut body = WatchBody::new(&api, &target, selection, None, &options, &anchor);
        let batch = body.poll_hub().await;
        assert!(batch.lines.is_empty());
        let line = batch.stop.expect("410 stop line");
        let value: serde_json::Value = serde_json::from_slice(line.as_ref()).unwrap();
        assert_eq!(value.get("type"), Some(&json!("ERROR")));
        assert_eq!(value.pointer("/object/code"), Some(&json!(410)));
        assert_eq!(value.pointer("/object/reason"), Some(&json!("Expired")));
        assert_eq!(value.pointer("/object/status"), Some(&json!("Failure")));
    }

    /// # Panics
    /// Panics when watch body fallback, snapshot or wait paths misbehave.
    #[tokio::test]
    async fn watch_body_covers_snapshot_and_guard_failures() {
        let store: Arc<dyn Storage> = Arc::new(SqliteStore::open(":memory:").await.unwrap());
        let api = Api::new(store).await.unwrap();
        let options = WatchOptions {
            initial: None,
            requested: None,
            timeout: Duration::from_secs(1),
            bookmarks: true,
        };
        let anchor = WatchAnchor {
            cursor: 0,
            snapshot: Some(99),
            initial_pending: true,
        };
        let mut body = WatchBody::new(&api, &target(), selection(), None, &options, &anchor);
        let page = body.load_snapshot(99, None).await;
        assert!(page.stop.is_some());
        assert!(body
            .convert(event(EventKind::Bookmark, 4, "{}"))
            .await
            .is_line());
        let guard = nodes::ReadGuard::new("missing", &target(), "x");
        let mut guarded =
            WatchBody::new(&api, &target(), selection(), Some(guard), &options, &anchor);
        assert!(guarded
            .convert(event(EventKind::Added, 5, r#"{"metadata":{"name":"a"}}"#))
            .await
            .is_stop());
    }

    /// # Panics
    /// Panics when fallback streams or bookmark waits return the wrong batch.
    #[tokio::test]
    async fn watch_body_covers_fallback_streams_and_bookmark_waits() {
        let store: Arc<dyn Storage> = Arc::new(SqliteStore::open(":memory:").await.unwrap());
        let api = Api::new(store).await.unwrap();
        let options = WatchOptions {
            initial: None,
            requested: None,
            timeout: Duration::from_secs(1),
            bookmarks: true,
        };
        let anchor = WatchAnchor {
            cursor: 0,
            snapshot: None,
            initial_pending: false,
        };
        let mut body = WatchBody::new(&api, &target(), selection(), None, &options, &anchor);
        body.fallback = Some(Box::pin(futures_util::stream::iter(vec![Ok(event(
            EventKind::Added,
            6,
            r#"{"metadata":{"name":"a"}}"#,
        ))])));
        let batch = body.next_step().await;
        assert!(!batch.lines.is_empty());
        assert!(body.poll_fallback().await.unwrap().is_ok());
        body.fallback = Some(Box::pin(futures_util::stream::empty()));
        assert!(body.next_step().await.done);
        let error = h3s_storage::Error::Worker("watch failed".into());
        body.fallback = Some(Box::pin(futures_util::stream::iter(vec![Err(error)])));
        assert!(body.next_step().await.stop.is_some());
        body.fallback = None;
        body.prefix = "invalid".into();
        assert!(body.next_step().await.stop.is_some());
        body.fallback = Some(Box::pin(futures_util::stream::pending()));
        body.deadline = tokio::time::Instant::now();
        assert!(body.next_step().await.done);
        body.deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        body.bookmark_at = tokio::time::Instant::now();
        assert!(!body.wait_step().await.lines.is_empty());
        assert!(body.bookmark_at > tokio::time::Instant::now());
        body.deadline = tokio::time::Instant::now();
        assert!(body.wait_step().await.done);
    }
    /// # Panics
    /// Panics when remaining item counting ignores filters or multi-page storage scans.
    #[tokio::test]
    async fn remaining_item_count_counts_filtered_and_multipage_remainders() {
        let store: Arc<dyn Storage> = Arc::new(SqliteStore::open(":memory:").await.unwrap());
        let api = Api::new(store).await.unwrap();
        for (name, label) in [("item-0", "web"), ("item-1", "other"), ("item-2", "web")] {
            api.store
                .create(StoredObject {
                    key: StoreKey::new(format!("/registry/configmaps/team-a/{name}")).unwrap(),
                    value: serde_json::to_vec(&json!({"metadata":{"name":name,"namespace":"team-a","labels":{"app":label}}})).unwrap(),
                    revision: 0,
                })
                .await
                .unwrap();
        }
        let selection = crate::selectors::Selection::parse("app=web", "", "ConfigMap").unwrap();
        let mut select = ListSelect::new(target().prefix());
        select.limit = 1;
        let cursor = StoreKey::new("/registry/configmaps/team-a/item-0").unwrap();
        let remaining = remaining_item_count(&api, &selection, None, select.clone(), &cursor)
            .await
            .unwrap();
        assert_eq!(
            remaining, 1,
            "only matching items after cursor across pages"
        );
        let last = StoreKey::new("/registry/configmaps/team-a/item-2").unwrap();
        let none = remaining_item_count(&api, &selection, None, select, &last)
            .await
            .unwrap();
        assert_eq!(none, 0, "no matching items after last cursor");
    }

    /// # Panics
    /// Panics when paged list steps miscount scanned objects.
    #[tokio::test]
    async fn list_step_increments_scanned_from_nonzero_start() {
        let store: Arc<dyn Storage> = Arc::new(SqliteStore::open(":memory:").await.unwrap());
        store
            .create(StoredObject {
                key: StoreKey::new("/registry/configmaps/team-a/a").unwrap(),
                value: serde_json::to_vec(&json!({"metadata":{"name":"a","namespace":"team-a"}}))
                    .unwrap(),
                revision: 0,
            })
            .await
            .unwrap();
        let api = Api::new(store).await.unwrap();
        let selection = selection();
        let list = api
            .store
            .list(ListSelect::new(target().prefix()))
            .await
            .unwrap();
        let context = ListContext {
            api: &api,
            selection: &selection,
            read_guard: None,
            limit: 2,
        };
        let step = list_step(&context, list, 1, 0).await.unwrap();
        assert_eq!(step.scanned, 2);
        assert_eq!(step.returned, 1);
    }
    /// # Panics
    /// Panics when a zero list limit is not replaced by the default page size.
    #[test]
    fn parse_list_query_zero_limit_defaults_to_page_size() {
        let query = parse_list_query(&target(), &query_map(&[("limit", "0")])).unwrap();
        assert_eq!(query.limit, 256);
        let capped = parse_list_query(&target(), &query_map(&[("limit", "5000")])).unwrap();
        assert_eq!(capped.limit, 4096);
    }
    /// # Panics
    /// Panics when the hub event branch is skipped or initial watch anchors accept future revisions.
    #[tokio::test]
    async fn poll_hub_and_anchor_initial_cover_error_paths() {
        let store: Arc<dyn Storage> = Arc::new(SqliteStore::open(":memory:").await.unwrap());
        let api = Api::new(Arc::clone(&store)).await.unwrap();
        let current = current_revision(&api.store, &target().prefix())
            .await
            .unwrap();
        assert!(validate_anchor(&api.store, &target().prefix(), current + 1)
            .await
            .is_err());
        assert!(validate_anchor(&api.store, &target().prefix(), current)
            .await
            .is_ok());
        assert!(anchor_initial(&api, &target().prefix(), Some(current + 1))
            .await
            .is_err());
        let event_value = event(
            EventKind::Added,
            current + 1,
            r#"{"metadata":{"name":"a","namespace":"team-a"}}"#,
        );
        assert!(api.caches.hub.publish(event_value).await);
        let options = WatchOptions {
            initial: None,
            requested: None,
            timeout: Duration::from_millis(1),
            bookmarks: false,
        };
        let anchor = WatchAnchor {
            cursor: current,
            snapshot: None,
            initial_pending: false,
        };
        let mut body = WatchBody::new(&api, &target(), selection(), None, &options, &anchor);
        let batch = body.poll_hub().await;
        assert_eq!(batch.lines.len(), 1);
        assert_eq!(body.cursor, current + 1);
    }

    /// # Panics
    /// Panics when `collect_table_page` miscounts scanned items or misses either continue branch.
    async fn run_table_page_case(with_second_item: bool, with_page_next: bool) {
        let store: Arc<dyn Storage> = Arc::new(SqliteStore::open(":memory:").await.unwrap());
        let api = Api::new(store).await.unwrap();
        let selection = selection();
        let context = ListContext {
            api: &api,
            selection: &selection,
            read_guard: None,
            limit: 1,
        };
        let key_a = StoreKey::new("/registry/configmaps/team-a/a").unwrap();
        let key_b = StoreKey::new("/registry/configmaps/team-a/b").unwrap();
        let obj = |k: &StoreKey, n: &str| StoredObject {
            key: k.clone(),
            value: serde_json::to_vec(&json!({"metadata":{"name":n,"namespace":"team-a"}}))
                .unwrap(),
            revision: 1,
        };
        let list = if with_second_item {
            vec![obj(&key_a, "a"), obj(&key_b, "b")]
        } else {
            vec![obj(&key_a, "a")]
        };
        let next_after = with_page_next.then_some(key_b);
        let (mut scanned, mut items) = (0, Vec::new());
        let done = collect_table_page(
            &context,
            ObjectList {
                items: list,
                revision: 1,
                next_after,
            },
            &mut scanned,
            &mut items,
        )
        .await
        .unwrap();
        let expected = (with_second_item || with_page_next).then_some(key_a);
        assert_eq!((scanned, items.len(), done), (1, 1, Some(expected)));
    }

    /// # Panics
    /// Panics when `collect_table_page` miscounts scanned items or misses either continue branch.
    #[tokio::test]
    async fn collect_table_page_tracks_scanned_and_both_continue_branches() {
        run_table_page_case(true, false).await;
        run_table_page_case(false, true).await;
        run_table_page_case(false, false).await;
    }

    /// # Panics
    /// Panics when `scale_view` drops metadata, replicas, or sorted selector.
    #[test]
    fn scale_view_formats_metadata_replicas_and_selector() {
        let obj = serde_json::json!({
            "metadata": {"name": "web", "namespace": "ns", "uid": "u1", "resourceVersion": "5"},
            "spec": {"replicas": 3, "selector": {"matchLabels": {"z": "1", "a": "2"}}},
            "status": {"replicas": 2}
        });
        let view = scale_view(&obj);
        assert_eq!(
            view.get("apiVersion"),
            Some(&serde_json::json!("autoscaling/v1"))
        );
        assert_eq!(view.get("kind"), Some(&serde_json::json!("Scale")));
        assert_eq!(
            view.pointer("/metadata/name"),
            Some(&serde_json::json!("web"))
        );
        assert_eq!(view.pointer("/spec/replicas"), Some(&serde_json::json!(3)));
        assert_eq!(
            view.pointer("/status/replicas"),
            Some(&serde_json::json!(2))
        );
        assert_eq!(
            view.pointer("/status/selector"),
            Some(&serde_json::json!("a=2,z=1"))
        );
        assert_eq!(format_scale_selector(&serde_json::json!({})), "");
    }
}
