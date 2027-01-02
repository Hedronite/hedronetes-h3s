//! Server-side `meta.k8s.io/v1` (and `v1beta1`) `Table` negotiation and rendering.
use crate::{json_at, Failure, Result};
use axum::http::HeaderValue;
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// Controls which representation of each row object is included in `Table.rows`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IncludeObject {
    Object,
    Metadata,
    None,
}

/// Negotiated Kubernetes Table API version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TableVersion {
    V1,
    V1Beta1,
}

impl TableVersion {
    fn api_version(self) -> &'static str {
        match self {
            Self::V1 => "meta.k8s.io/v1",
            Self::V1Beta1 => "meta.k8s.io/v1beta1",
        }
    }
}

/// Parsed server-side table request from `Accept` and query parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TableRequest {
    pub version: TableVersion,
    pub include: IncludeObject,
}

#[derive(Clone, Copy)]
struct ColDef {
    name: &'static str,
    kind: &'static str,
    priority: u8,
    description: &'static str,
}

const fn col(
    name: &'static str,
    kind: &'static str,
    priority: u8,
    description: &'static str,
) -> ColDef {
    ColDef {
        name,
        kind,
        priority,
        description,
    }
}

const POD_COLS: &[ColDef] = &[
    col("NAME", "string", 0, "Name of the pod"),
    col("READY", "string", 0, "Ready containers over total"),
    col("STATUS", "string", 0, "Phase or terminating status"),
    col("RESTARTS", "integer", 0, "Total container restarts"),
    col("AGE", "string", 0, "Time since creation"),
    col("IP", "string", 1, "Pod IP address"),
    col("NODE", "string", 1, "Scheduled node name"),
];
const PODTEMPLATE_COLS: &[ColDef] = &[
    col("NAME", "string", 0, "Name of the podtemplate"),
    col(
        "CONTAINERS",
        "string",
        0,
        "Names of each container in the template.",
    ),
    col(
        "IMAGES",
        "string",
        0,
        "Images referenced by each container in the template.",
    ),
    col(
        "POD LABELS",
        "string",
        0,
        "The labels for the pod template.",
    ),
];
const NODE_COLS: &[ColDef] = &[
    col("NAME", "string", 0, "Name of the node"),
    col("STATUS", "string", 0, "Readiness and schedulability"),
    col("ROLES", "string", 0, "Assigned node roles"),
    col("AGE", "string", 0, "Time since creation"),
    col("VERSION", "string", 0, "Kubelet version"),
    col("INTERNAL-IP", "string", 1, "Internal IP address"),
    col("OS-IMAGE", "string", 1, "Operating system image"),
    col(
        "CONTAINER-RUNTIME",
        "string",
        1,
        "Container runtime version",
    ),
];
const DEPLOY_COLS: &[ColDef] = &[
    col("NAME", "string", 0, "Name of the deployment"),
    col("READY", "string", 0, "Ready replicas over desired"),
    col("UP-TO-DATE", "integer", 0, "Updated replicas"),
    col("AVAILABLE", "integer", 0, "Available replicas"),
    col("AGE", "string", 0, "Time since creation"),
    col("CONTAINERS", "string", 1, "Container names"),
    col("IMAGES", "string", 1, "Container images"),
];
const RS_COLS: &[ColDef] = &[
    col("NAME", "string", 0, "Name of the replicaset"),
    col("DESIRED", "integer", 0, "Desired replicas"),
    col("CURRENT", "integer", 0, "Current replicas"),
    col("READY", "integer", 0, "Ready replicas"),
    col("AGE", "string", 0, "Time since creation"),
    col("CONTAINERS", "string", 1, "Container names"),
    col("IMAGES", "string", 1, "Container images"),
];
const DS_COLS: &[ColDef] = &[
    col("NAME", "string", 0, "Name of the daemonset"),
    col("DESIRED", "integer", 0, "Desired scheduled pods"),
    col("CURRENT", "integer", 0, "Current scheduled pods"),
    col("READY", "integer", 0, "Ready pods"),
    col("UP-TO-DATE", "integer", 0, "Updated scheduled pods"),
    col("AVAILABLE", "integer", 0, "Available pods"),
    col("NODE SELECTOR", "string", 0, "Node selector labels"),
    col("AGE", "string", 0, "Time since creation"),
    col("CONTAINERS", "string", 1, "Container names"),
    col("IMAGES", "string", 1, "Container images"),
    col("SELECTOR", "string", 1, "Pod label selector"),
];
const STS_COLS: &[ColDef] = &[
    col("NAME", "string", 0, "Name of the statefulset"),
    col("READY", "string", 0, "Ready replicas over desired"),
    col("AGE", "string", 0, "Time since creation"),
    col("CONTAINERS", "string", 1, "Container names"),
    col("IMAGES", "string", 1, "Container images"),
];
const JOB_COLS: &[ColDef] = &[
    col("NAME", "string", 0, "Name of the job"),
    col("STATUS", "string", 0, "Job execution state"),
    col(
        "COMPLETIONS",
        "string",
        0,
        "Succeeded over target completions",
    ),
    col("DURATION", "string", 0, "Elapsed run duration"),
    col("AGE", "string", 0, "Time since creation"),
    col("CONTAINERS", "string", 1, "Container names"),
    col("IMAGES", "string", 1, "Container images"),
    col("SELECTOR", "string", 1, "Pod label selector"),
];
const CRONJOB_COLS: &[ColDef] = &[
    col("NAME", "string", 0, "Name of the cronjob"),
    col("SCHEDULE", "string", 0, "Cron schedule expression"),
    col("TIMEZONE", "string", 0, "Schedule timezone"),
    col("SUSPEND", "boolean", 0, "Whether scheduling is suspended"),
    col("ACTIVE", "integer", 0, "Active job count"),
    col("LAST SCHEDULE", "string", 0, "Age since last schedule"),
    col("AGE", "string", 0, "Time since creation"),
    col("CONTAINERS", "string", 1, "Container names"),
    col("IMAGES", "string", 1, "Container images"),
    col("SELECTOR", "string", 1, "Pod label selector"),
];
const NETPOL_COLS: &[ColDef] = &[
    col("NAME", "string", 0, "Name of the networkpolicy"),
    col("POD-SELECTOR", "string", 0, "Target pod label selector"),
    col("AGE", "string", 0, "Time since creation"),
];
const SVC_COLS: &[ColDef] = &[
    col("NAME", "string", 0, "Name of the service"),
    col("TYPE", "string", 0, "Service type"),
    col("CLUSTER-IP", "string", 0, "Cluster IP address"),
    col("EXTERNAL-IP", "string", 0, "External IP addresses"),
    col("PORT(S)", "string", 0, "Published ports"),
    col("AGE", "string", 0, "Time since creation"),
    col("SELECTOR", "string", 1, "Pod label selector"),
];
const EPS_COLS: &[ColDef] = &[
    col("NAME", "string", 0, "Name of the endpointslice"),
    col("ADDRESSTYPE", "string", 0, "IP address family"),
    col("PORTS", "string", 0, "Endpoint ports"),
    col("ENDPOINTS", "string", 0, "Endpoint addresses"),
    col("AGE", "string", 0, "Time since creation"),
];
const NS_COLS: &[ColDef] = &[
    col("NAME", "string", 0, "Name of the namespace"),
    col("STATUS", "string", 0, "Namespace phase"),
    col("AGE", "string", 0, "Time since creation"),
];
const CM_COLS: &[ColDef] = &[
    col("NAME", "string", 0, "Name of the configmap"),
    col("DATA", "integer", 0, "Number of data entries"),
    col("AGE", "string", 0, "Time since creation"),
];
const SECRET_COLS: &[ColDef] = &[
    col("NAME", "string", 0, "Name of the secret"),
    col("TYPE", "string", 0, "Secret type"),
    col("DATA", "integer", 0, "Number of data entries"),
    col("AGE", "string", 0, "Time since creation"),
];
const SA_COLS: &[ColDef] = &[
    col("NAME", "string", 0, "Name of the serviceaccount"),
    col("SECRETS", "integer", 0, "Number of referenced secrets"),
    col("AGE", "string", 0, "Time since creation"),
];
const IC_COLS: &[ColDef] = &[
    col("NAME", "string", 0, "Name of the ingressclass"),
    col(
        "CONTROLLER",
        "string",
        0,
        "Controller that handles this class",
    ),
    col("PARAMETERS", "string", 0, "Additional parameters reference"),
    col("AGE", "string", 0, "Time since creation"),
];
const ING_COLS: &[ColDef] = &[
    col("NAME", "string", 0, "Name of the ingress"),
    col("CLASS", "string", 0, "Ingress class name"),
    col("HOSTS", "string", 0, "Configured rule hosts"),
    col("ADDRESS", "string", 0, "Load balancer addresses"),
    col("PORTS", "string", 0, "Served ports"),
    col("AGE", "string", 0, "Time since creation"),
];
const PV_COLS: &[ColDef] = &[
    col("NAME", "string", 0, "Name of the persistentvolume"),
    col("CAPACITY", "string", 0, "Storage capacity"),
    col("ACCESS MODES", "string", 0, "Access modes"),
    col("RECLAIM POLICY", "string", 0, "Reclaim policy"),
    col("STATUS", "string", 0, "Volume phase"),
    col("CLAIM", "string", 0, "Bound claim reference"),
    col("STORAGECLASS", "string", 0, "Storage class name"),
    col("AGE", "string", 0, "Time since creation"),
];
const PVC_COLS: &[ColDef] = &[
    col("NAME", "string", 0, "Name of the persistentvolumeclaim"),
    col("STATUS", "string", 0, "Claim phase"),
    col("VOLUME", "string", 0, "Bound volume name"),
    col("CAPACITY", "string", 0, "Allocated capacity"),
    col("ACCESS MODES", "string", 0, "Access modes"),
    col("STORAGECLASS", "string", 0, "Storage class name"),
    col("AGE", "string", 0, "Time since creation"),
];
const SC_COLS: &[ColDef] = &[
    col("NAME", "string", 0, "Name of the storageclass"),
    col("PROVISIONER", "string", 0, "Volume provisioner"),
    col("RECLAIMPOLICY", "string", 0, "Reclaim policy"),
    col("VOLUMEBINDINGMODE", "string", 0, "Binding mode"),
    col(
        "ALLOWVOLUMEEXPANSION",
        "boolean",
        0,
        "Whether expansion is allowed",
    ),
    col("AGE", "string", 0, "Time since creation"),
];
const RC_COLS: &[ColDef] = &[
    col("NAME", "string", 0, "Name of the runtimeclass"),
    col("HANDLER", "string", 0, "Runtime handler"),
    col("AGE", "string", 0, "Time since creation"),
];
const LEASE_COLS: &[ColDef] = &[
    col("NAME", "string", 0, "Name of the lease"),
    col("HOLDER", "string", 0, "Current lease holder identity"),
    col("AGE", "string", 0, "Time since creation"),
];
const EVENT_COLS: &[ColDef] = &[
    col(
        "LAST SEEN",
        "string",
        0,
        "Time since the event was last observed",
    ),
    col("TYPE", "string", 0, "Event type"),
    col("REASON", "string", 0, "Short reason for the event"),
    col("OBJECT", "string", 0, "Involved object kind and name"),
    col("MESSAGE", "string", 0, "Event message"),
];
const CSR_COLS: &[ColDef] = &[
    col("NAME", "string", 0, "Name of the certificatesigningrequest"),
    col("AGE", "string", 0, "Time since creation"),
    col("SIGNERNAME", "string", 0, "Requested signer name"),
    col("REQUESTOR", "string", 0, "User that created the request"),
    col(
        "REQUESTEDDURATION",
        "string",
        0,
        "Requested certificate duration",
    ),
    col("CONDITION", "string", 0, "Approval or issuance condition"),
];
const PDB_COLS: &[ColDef] = &[
    col("NAME", "string", 0, "Name of the poddisruptionbudget"),
    col(
        "MIN AVAILABLE",
        "string",
        0,
        "Minimum number of pods that must be available",
    ),
    col(
        "MAX UNAVAILABLE",
        "string",
        0,
        "Maximum number of pods that may be unavailable",
    ),
    col(
        "ALLOWED DISRUPTIONS",
        "integer",
        0,
        "Number of disruptions allowed",
    ),
    col("AGE", "string", 0, "Time since creation"),
];
const GENERIC_COLS: &[ColDef] = &[
    col("NAME", "string", 0, "Name of the object"),
    col("AGE", "string", 0, "Time since creation"),
];

const KIND_COLUMNS: &[(&str, &[ColDef])] = &[
    ("Pod", POD_COLS),
    ("PodTemplate", PODTEMPLATE_COLS),
    ("Node", NODE_COLS),
    ("Deployment", DEPLOY_COLS),
    ("ReplicaSet", RS_COLS),
    ("DaemonSet", DS_COLS),
    ("StatefulSet", STS_COLS),
    ("Job", JOB_COLS),
    ("CronJob", CRONJOB_COLS),
    ("NetworkPolicy", NETPOL_COLS),
    ("Service", SVC_COLS),
    ("EndpointSlice", EPS_COLS),
    ("Namespace", NS_COLS),
    ("ConfigMap", CM_COLS),
    ("Secret", SECRET_COLS),
    ("ServiceAccount", SA_COLS),
    ("Ingress", ING_COLS),
    ("IngressClass", IC_COLS),
    ("PersistentVolume", PV_COLS),
    ("PersistentVolumeClaim", PVC_COLS),
    ("StorageClass", SC_COLS),
    ("RuntimeClass", RC_COLS),
    ("Lease", LEASE_COLS),
    ("Event", EVENT_COLS),
    ("CertificateSigningRequest", CSR_COLS),
    ("PodDisruptionBudget", PDB_COLS),
];

fn columns_for(kind: &str) -> &'static [ColDef] {
    KIND_COLUMNS
        .iter()
        .find(|(k, _)| *k == kind)
        .map_or(GENERIC_COLS, |(_, cols)| *cols)
}

/// Negotiates server-side `Table` output from the HTTP `Accept` header and query params.
///
/// # Errors
/// Returns 406 NotAcceptable when a request asks for Table output or an unsupported Table version.
pub(crate) fn reject_table(accept: Option<&HeaderValue>) -> Result<()> {
    if negotiate(accept, &BTreeMap::new())?.is_some() {
        return Err(Failure::new(
            406,
            "NotAcceptable",
            "requested Table output is not supported",
        ));
    }
    Ok(())
}

/// # Errors
/// Returns 405 unless the request is a POST and 406 when it asks for Table output.
pub(crate) fn ensure_post_json(
    request: &axum::http::Request<axum::body::Body>,
    method_message: &'static str,
) -> Result<()> {
    if request.method().as_str() != "POST" {
        return Err(Failure::new(405, "MethodNotAllowed", method_message));
    }
    reject_table(request.headers().get(axum::http::header::ACCEPT))
}

/// # Errors
/// Returns 406 NotAcceptable for an explicit unsupported Table request without fallback.
pub(crate) fn negotiate(
    accept: Option<&HeaderValue>,
    params: &BTreeMap<String, String>,
) -> Result<Option<TableRequest>> {
    let Some(header) = accept.and_then(|value| value.to_str().ok()) else {
        return Ok(None);
    };
    let include = parse_include(params.get("includeObject").map(String::as_str));
    if let Some(version) = negotiate_version(header) {
        return Ok(Some(TableRequest { version, include }));
    }
    if explicit_table_request(header) && !has_fallback(header) {
        return Err(Failure::new(
            406,
            "NotAcceptable",
            "requested Table output is not supported",
        ));
    }
    Ok(None)
}

fn explicit_table_request(header: &str) -> bool {
    header.split(',').any(|entry| {
        let mut parts = entry.split(';').map(str::trim);
        let Some(media) = parts.next() else {
            return false;
        };
        media.eq_ignore_ascii_case("application/json") && parse_media_params(parts).as_table
    })
}

fn has_fallback(header: &str) -> bool {
    const FALLBACK_MEDIA: &[&str] = &["application/vnd.kubernetes.protobuf", "*/*"];
    header.split(',').any(|entry| {
        let mut parts = entry.split(';').map(str::trim);
        let Some(media) = parts.next() else {
            return false;
        };
        let parsed = parse_media_params(parts);
        if parsed.q <= 0.0 {
            return false;
        }
        if media.eq_ignore_ascii_case("application/json") {
            return !parsed.as_table;
        }
        FALLBACK_MEDIA
            .iter()
            .any(|allowed| media.eq_ignore_ascii_case(allowed))
    })
}

fn parse_include(raw: Option<&str>) -> IncludeObject {
    match raw {
        Some("Metadata") => IncludeObject::Metadata,
        Some("None") => IncludeObject::None,
        _ => IncludeObject::Object,
    }
}

fn negotiate_version(header: &str) -> Option<TableVersion> {
    let mut best: Option<(f32, TableVersion)> = None;
    for entry in header.split(',') {
        let Some((q, version)) = parse_table_media(entry) else {
            continue;
        };
        if prefers((q, version), best) {
            best = Some((q, version));
        }
    }
    best.map(|(_, version)| version)
}

fn prefers(candidate: (f32, TableVersion), current: Option<(f32, TableVersion)>) -> bool {
    let Some((cq, cv)) = current else {
        return true;
    };
    candidate.0 > cq
        || (candidate.0 == cq && candidate.1 == TableVersion::V1 && cv == TableVersion::V1Beta1)
}

fn parse_table_media(entry: &str) -> Option<(f32, TableVersion)> {
    let mut parts = entry.split(';').map(str::trim);
    if !parts.next()?.eq_ignore_ascii_case("application/json") {
        return None;
    }
    let parsed = parse_media_params(parts);
    parsed
        .valid()
        .then_some(parsed.version)
        .flatten()
        .map(|v| (parsed.q, v))
}

struct MediaParams {
    as_table: bool,
    group_ok: bool,
    version: Option<TableVersion>,
    q: f32,
}

impl MediaParams {
    fn valid(&self) -> bool {
        self.as_table && self.group_ok && self.q > 0.0
    }
}

fn parse_media_params<'a>(parts: impl Iterator<Item = &'a str>) -> MediaParams {
    let mut out = MediaParams {
        as_table: false,
        group_ok: false,
        version: None,
        q: 1.0_f32,
    };
    for param in parts {
        if let Some((k, v)) = param.split_once('=') {
            apply_media_param(k.trim(), v.trim(), &mut out);
        }
    }
    out
}

fn set_table_param(key: &str, val: &str, out: &mut MediaParams) {
    match key.to_ascii_lowercase().as_str() {
        "as" => out.as_table = val.eq_ignore_ascii_case("table"),
        "g" => out.group_ok = val.eq_ignore_ascii_case("meta.k8s.io"),
        "v" => out.version = parse_table_version(val),
        _ => {}
    }
}

fn apply_media_param(key: &str, val: &str, out: &mut MediaParams) {
    if key.eq_ignore_ascii_case("q") {
        out.q = val.parse::<f32>().ok().unwrap_or(0.0);
    } else {
        set_table_param(key, val, out);
    }
}

fn parse_table_version(val: &str) -> Option<TableVersion> {
    if val.eq_ignore_ascii_case("v1") {
        Some(TableVersion::V1)
    } else if val.eq_ignore_ascii_case("v1beta1") {
        Some(TableVersion::V1Beta1)
    } else {
        None
    }
}

/// Renders a single Kubernetes object as a `Table`.
pub(crate) fn render_single(req: TableRequest, kind: &str, item: Value) -> Value {
    let rv = json_at(&item, &["metadata", "resourceVersion"])
        .as_str()
        .unwrap_or("")
        .to_owned();
    render_list(req, kind, &rv, "", vec![item])
}

/// Renders a list of Kubernetes objects as a `Table`.
pub(crate) fn render_list(
    req: TableRequest,
    kind: &str,
    resource_version: &str,
    continue_token: &str,
    items: Vec<Value>,
) -> Value {
    let cols: Vec<Value> = columns_for(kind).iter().map(column_json).collect();
    let rows: Vec<Value> = items
        .into_iter()
        .map(|item| row_json(req.include, kind, item))
        .collect();
    let mut metadata = json!({ "resourceVersion": resource_version });
    if !continue_token.is_empty() {
        if let Some(map) = metadata.as_object_mut() {
            map.insert("continue".to_owned(), json!(continue_token));
        }
    }
    json!({
        "kind": "Table",
        "apiVersion": req.version.api_version(),
        "metadata": metadata,
        "columnDefinitions": cols,
        "rows": rows,
    })
}

fn column_json(c: &ColDef) -> Value {
    json!({
        "name": c.name,
        "type": c.kind,
        "format": if c.name == "NAME" { "name" } else { "" },
        "description": c.description,
        "priority": c.priority,
    })
}

fn row_json(include: IncludeObject, kind: &str, item: Value) -> Value {
    let cells = row_cells(kind, &item);
    let mut row = json!({ "cells": cells });
    if let Some(obj) = row_object(include, item) {
        if let Some(map) = row.as_object_mut() {
            map.insert("object".to_owned(), obj);
        }
    }
    row
}

fn row_object(include: IncludeObject, item: Value) -> Option<Value> {
    match include {
        IncludeObject::Object => Some(item),
        IncludeObject::Metadata => Some(json!({
            "apiVersion": item.get("apiVersion").cloned().unwrap_or(Value::Null),
            "kind": item.get("kind").cloned().unwrap_or(Value::Null),
            "metadata": item.get("metadata").cloned().unwrap_or(Value::Null),
        })),
        IncludeObject::None => None,
    }
}

fn str_or(v: &Value, path: &[&str], fallback: &str) -> Value {
    json!(json_at(v, path)
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback))
}

fn int_at(v: &Value, path: &[&str]) -> Value {
    json!(json_at(v, path).as_i64().unwrap_or(0))
}

fn map_len(v: &Value, path: &[&str]) -> Value {
    json!(json_at(v, path).as_object().map_or(0, serde_json::Map::len))
}

fn array_len(v: &Value, path: &[&str]) -> Value {
    json!(json_at(v, path).as_array().map_or(0, Vec::len))
}

fn now_secs() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn age_cell(item: &Value) -> Value {
    let raw = json_at(item, &["metadata", "creationTimestamp"]).as_str();
    json!(format_age(raw, now_secs()))
}

fn format_age(timestamp: Option<&str>, now_secs: i64) -> String {
    let Some(created) = timestamp.and_then(parse_rfc3339_secs) else {
        return "<unknown>".to_owned();
    };
    let secs = (now_secs - created).max(0);
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m", secs / 60)
    } else if secs < 86_400 {
        format!("{}h", secs / 3600)
    } else {
        format!("{}d", secs / 86_400)
    }
}

fn parse_num<T: std::str::FromStr>(raw: &str, start: usize, end: usize) -> Option<T> {
    raw.get(start..end).and_then(|s| s.parse().ok())
}

fn parse_date_part(raw: &str) -> Option<time::Date> {
    let year = parse_num::<i32>(raw, 0, 4)?;
    let month = parse_num::<u8>(raw, 5, 7).and_then(|m| time::Month::try_from(m).ok())?;
    let day = parse_num::<u8>(raw, 8, 10)?;
    time::Date::from_calendar_date(year, month, day).ok()
}

fn parse_time_part(raw: &str) -> Option<time::Time> {
    let hour = parse_num::<u8>(raw, 11, 13)?;
    let min = parse_num::<u8>(raw, 14, 16)?;
    let sec = parse_num::<u8>(raw, 17, 19)?;
    time::Time::from_hms(hour, min, sec).ok()
}

fn parse_rfc3339_secs(raw: &str) -> Option<i64> {
    let date = parse_date_part(raw)?;
    let time = parse_time_part(raw)?;
    Some(
        time::PrimitiveDateTime::new(date, time)
            .assume_utc()
            .unix_timestamp(),
    )
}

fn namespace_cells(item: &Value) -> Vec<Value> {
    vec![
        str_or(item, &["metadata", "name"], ""),
        str_or(item, &["status", "phase"], "Active"),
        age_cell(item),
    ]
}
fn configmap_cells(item: &Value) -> Vec<Value> {
    vec![
        str_or(item, &["metadata", "name"], ""),
        map_len(item, &["data"]),
        age_cell(item),
    ]
}
fn secret_cells(item: &Value) -> Vec<Value> {
    vec![
        str_or(item, &["metadata", "name"], ""),
        str_or(item, &["type"], "Opaque"),
        map_len(item, &["data"]),
        age_cell(item),
    ]
}
fn serviceaccount_cells(item: &Value) -> Vec<Value> {
    vec![
        str_or(item, &["metadata", "name"], ""),
        array_len(item, &["secrets"]),
        age_cell(item),
    ]
}
fn runtimeclass_cells(item: &Value) -> Vec<Value> {
    vec![
        str_or(item, &["metadata", "name"], ""),
        str_or(item, &["handler"], ""),
        age_cell(item),
    ]
}
fn lease_cells(item: &Value) -> Vec<Value> {
    vec![
        str_or(item, &["metadata", "name"], ""),
        str_or(item, &["spec", "holderIdentity"], ""),
        age_cell(item),
    ]
}
fn event_last_seen(item: &Value) -> Value {
    let timestamp = json_at(item, &["lastTimestamp"])
        .as_str()
        .or_else(|| json_at(item, &["eventTime"]).as_str())
        .or_else(|| json_at(item, &["metadata", "creationTimestamp"]).as_str());
    json!(format_age(timestamp, now_secs()))
}
fn event_object_text(item: &Value) -> String {
    let kind = json_at(item, &["involvedObject", "kind"])
        .as_str()
        .unwrap_or("");
    let name = json_at(item, &["involvedObject", "name"])
        .as_str()
        .unwrap_or("");
    if kind.is_empty() {
        name.to_owned()
    } else {
        format!("{kind}/{name}")
    }
}
fn event_cells(item: &Value) -> Vec<Value> {
    let message = ["message", "note"]
        .iter()
        .find_map(|field| item.get(field).and_then(Value::as_str))
        .unwrap_or("");
    let object = if item.get("involvedObject").is_some() {
        event_object_text(item)
    } else {
        let regarding = item.get("regarding");
        let kind = regarding
            .and_then(|value| value.get("kind"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let name = regarding
            .and_then(|value| value.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if kind.is_empty() {
            name.to_owned()
        } else {
            format!("{kind}/{name}")
        }
    };
    vec![
        event_last_seen(item),
        str_or(item, &["type"], "Normal"),
        str_or(item, &["reason"], ""),
        json!(object),
        json!(message),
    ]
}
fn csr_cells(item: &Value) -> Vec<Value> {
    let condition = json_at(item, &["status", "conditions"])
        .as_array()
        .and_then(|conditions| {
            conditions.iter().find_map(|condition| {
                let kind = condition.get("type").and_then(Value::as_str)?;
                matches!(kind, "Approved" | "Denied" | "Failed").then(|| kind.to_owned())
            })
        })
        .unwrap_or_else(|| "Pending".to_owned());
    let duration = json_at(item, &["spec", "expirationSeconds"])
        .as_i64()
        .filter(|seconds| *seconds != 0)
        .map_or_else(|| "<none>".to_owned(), |seconds| format!("{seconds}s"));
    vec![
        str_or(item, &["metadata", "name"], ""),
        age_cell(item),
        str_or(item, &["spec", "signerName"], ""),
        str_or(item, &["spec", "username"], ""),
        json!(duration),
        json!(condition),
    ]
}
fn pdb_amount_cell(item: &Value, field: &str) -> Value {
    let value = json_at(item, &["spec", field]);
    if let Some(text) = value.as_str() {
        return json!(text);
    }
    if let Some(number) = value.as_i64() {
        return json!(number.to_string());
    }
    json!("<none>")
}
fn pdb_cells(item: &Value) -> Vec<Value> {
    vec![
        str_or(item, &["metadata", "name"], ""),
        pdb_amount_cell(item, "minAvailable"),
        pdb_amount_cell(item, "maxUnavailable"),
        int_at(item, &["status", "disruptionsAllowed"]),
        age_cell(item),
    ]
}
fn generic_cells(item: &Value) -> Vec<Value> {
    vec![str_or(item, &["metadata", "name"], ""), age_cell(item)]
}
type CellFn = fn(&Value) -> Vec<Value>;
const KIND_CELLS: &[(&str, CellFn)] = &[
    ("Pod", pod_cells),
    ("PodTemplate", podtemplate_cells),
    ("Node", node_cells),
    ("Deployment", deployment_cells),
    ("ReplicaSet", replicaset_cells),
    ("DaemonSet", daemonset_cells),
    ("StatefulSet", statefulset_cells),
    ("Job", job_cells),
    ("CronJob", cronjob_cells),
    ("NetworkPolicy", netpol_cells),
    ("Service", service_cells),
    ("EndpointSlice", endpointslice_cells),
    ("Ingress", ingress_cells),
    ("IngressClass", ingressclass_cells),
    ("PersistentVolume", pv_cells),
    ("PersistentVolumeClaim", pvc_cells),
    ("StorageClass", sc_cells),
    ("Namespace", namespace_cells),
    ("ConfigMap", configmap_cells),
    ("Secret", secret_cells),
    ("ServiceAccount", serviceaccount_cells),
    ("RuntimeClass", runtimeclass_cells),
    ("Lease", lease_cells),
    ("Event", event_cells),
    ("CertificateSigningRequest", csr_cells),
    ("PodDisruptionBudget", pdb_cells),
];
fn row_cells(kind: &str, item: &Value) -> Vec<Value> {
    let renderer = KIND_CELLS
        .iter()
        .find(|(k, _)| *k == kind)
        .map_or(generic_cells as CellFn, |(_, f)| *f);
    renderer(item)
}
fn pod_cells(item: &Value) -> Vec<Value> {
    let statuses = json_at(item, &["status", "containerStatuses"]).as_array();
    let total = json_at(item, &["spec", "containers"])
        .as_array()
        .map_or(0, Vec::len);
    let ready = statuses.map_or(0, |list| {
        list.iter()
            .filter(|s| s.get("ready").and_then(Value::as_bool) == Some(true))
            .count()
    });
    let restarts: i64 = statuses.map_or(0, |list| {
        list.iter()
            .filter_map(|s| s.get("restartCount").and_then(Value::as_i64))
            .sum()
    });
    let status = if json_at(item, &["metadata", "deletionTimestamp"]).is_string() {
        json!("Terminating")
    } else {
        str_or(item, &["status", "phase"], "Pending")
    };
    vec![
        str_or(item, &["metadata", "name"], ""),
        json!(format!("{ready}/{total}")),
        status,
        json!(restarts),
        age_cell(item),
        str_or(item, &["status", "podIP"], "<none>"),
        str_or(item, &["spec", "nodeName"], "<none>"),
    ]
}

fn podtemplate_cells(item: &Value) -> Vec<Value> {
    let containers =
        template_container_field_csv(item, &["template", "spec", "containers"], "name");
    let images = template_container_field_csv(item, &["template", "spec", "containers"], "image");
    let labels = map_kv_csv(item, &["template", "metadata", "labels"], "<none>");
    vec![
        str_or(item, &["metadata", "name"], ""),
        json!(containers),
        json!(images),
        json!(labels),
    ]
}

fn node_status_text(item: &Value) -> String {
    let ready = json_at(item, &["status", "conditions"])
        .as_array()
        .is_some_and(|list| {
            list.iter().any(|c| {
                c.get("type").and_then(Value::as_str) == Some("Ready")
                    && c.get("status").and_then(Value::as_str) == Some("True")
            })
        });
    let base = if ready { "Ready" } else { "NotReady" };
    if json_at(item, &["spec", "unschedulable"]).as_bool() == Some(true) {
        format!("{base},SchedulingDisabled")
    } else {
        base.to_owned()
    }
}

fn node_roles_text(item: &Value) -> String {
    let Some(labels) = json_at(item, &["metadata", "labels"]).as_object() else {
        return "<none>".to_owned();
    };
    let mut roles: Vec<&str> = labels
        .keys()
        .filter_map(|k| k.strip_prefix("node-role.kubernetes.io/"))
        .filter(|r| !r.is_empty())
        .collect();
    roles.sort_unstable();
    if roles.is_empty() {
        "<none>".to_owned()
    } else {
        roles.join(",")
    }
}

fn node_internal_ip(item: &Value) -> Value {
    let ip = json_at(item, &["status", "addresses"])
        .as_array()
        .and_then(|list| {
            list.iter()
                .find(|a| a.get("type").and_then(Value::as_str) == Some("InternalIP"))
                .and_then(|a| a.get("address").and_then(Value::as_str))
        })
        .unwrap_or("<none>");
    json!(ip)
}

fn node_cells(item: &Value) -> Vec<Value> {
    vec![
        str_or(item, &["metadata", "name"], ""),
        json!(node_status_text(item)),
        json!(node_roles_text(item)),
        age_cell(item),
        str_or(item, &["status", "nodeInfo", "kubeletVersion"], "<unknown>"),
        node_internal_ip(item),
        str_or(item, &["status", "nodeInfo", "osImage"], "<unknown>"),
        str_or(
            item,
            &["status", "nodeInfo", "containerRuntimeVersion"],
            "<unknown>",
        ),
    ]
}

fn template_container_field_csv(item: &Value, path: &[&str], field: &str) -> String {
    let values: Vec<&str> = json_at(item, path)
        .as_array()
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .filter_map(|c| c.get(field).and_then(Value::as_str))
        .collect();
    if values.is_empty() {
        "<none>".to_owned()
    } else {
        values.join(",")
    }
}

fn container_field_csv(item: &Value, field: &str) -> String {
    template_container_field_csv(item, &["spec", "template", "spec", "containers"], field)
}

fn daemonset_cells(item: &Value) -> Vec<Value> {
    vec![
        str_or(item, &["metadata", "name"], ""),
        int_at(item, &["status", "desiredNumberScheduled"]),
        int_at(item, &["status", "currentNumberScheduled"]),
        int_at(item, &["status", "numberReady"]),
        int_at(item, &["status", "updatedNumberScheduled"]),
        int_at(item, &["status", "numberAvailable"]),
        json!(map_kv_csv(
            item,
            &["spec", "template", "spec", "nodeSelector"],
            "<none>"
        )),
        age_cell(item),
        json!(container_field_csv(item, "name")),
        json!(container_field_csv(item, "image")),
        json!(map_kv_csv(
            item,
            &["spec", "selector", "matchLabels"],
            "<none>"
        )),
    ]
}

fn statefulset_cells(item: &Value) -> Vec<Value> {
    let desired = json_at(item, &["spec", "replicas"]).as_i64().unwrap_or(1);
    let ready = json_at(item, &["status", "readyReplicas"])
        .as_i64()
        .unwrap_or(0);
    vec![
        str_or(item, &["metadata", "name"], ""),
        json!(format!("{ready}/{desired}")),
        age_cell(item),
        json!(container_field_csv(item, "name")),
        json!(container_field_csv(item, "image")),
    ]
}

fn job_condition_true(item: &Value, cond_type: &str) -> bool {
    json_at(item, &["status", "conditions"])
        .as_array()
        .is_some_and(|list| {
            list.iter().any(|c| {
                c.get("type").and_then(Value::as_str) == Some(cond_type)
                    && c.get("status").and_then(Value::as_str) == Some("True")
            })
        })
}

fn job_status_text(item: &Value) -> &'static str {
    if json_at(item, &["spec", "suspend"]).as_bool() == Some(true) {
        "Suspended"
    } else if job_condition_true(item, "Complete") {
        "Complete"
    } else if job_condition_true(item, "Failed") {
        "Failed"
    } else {
        "Running"
    }
}

fn job_duration_text(item: &Value, now: i64) -> String {
    let Some(start) = json_at(item, &["status", "startTime"]).as_str() else {
        return "<none>".to_owned();
    };
    let end = json_at(item, &["status", "completionTime"])
        .as_str()
        .and_then(parse_rfc3339_secs)
        .unwrap_or(now);
    format_age(Some(start), end)
}

fn job_cells(item: &Value) -> Vec<Value> {
    let completions = json_at(item, &["spec", "completions"])
        .as_i64()
        .unwrap_or(1);
    let succeeded = json_at(item, &["status", "succeeded"])
        .as_i64()
        .unwrap_or(0);
    vec![
        str_or(item, &["metadata", "name"], ""),
        json!(job_status_text(item)),
        json!(format!("{succeeded}/{completions}")),
        json!(job_duration_text(item, now_secs())),
        age_cell(item),
        json!(container_field_csv(item, "name")),
        json!(container_field_csv(item, "image")),
        json!(map_kv_csv(
            item,
            &["spec", "selector", "matchLabels"],
            "<none>"
        )),
    ]
}

fn cronjob_last_schedule(item: &Value, now: i64) -> String {
    match json_at(item, &["status", "lastScheduleTime"]).as_str() {
        Some(ts) => format_age(Some(ts), now),
        None => "<none>".to_owned(),
    }
}

fn cronjob_cells(item: &Value) -> Vec<Value> {
    let tpl = &[
        "spec",
        "jobTemplate",
        "spec",
        "template",
        "spec",
        "containers",
    ];
    let suspend = json_at(item, &["spec", "suspend"])
        .as_bool()
        .unwrap_or(false);
    vec![
        str_or(item, &["metadata", "name"], ""),
        str_or(item, &["spec", "schedule"], ""),
        str_or(item, &["spec", "timeZone"], "<none>"),
        json!(suspend),
        array_len(item, &["status", "active"]),
        json!(cronjob_last_schedule(item, now_secs())),
        age_cell(item),
        json!(template_container_field_csv(item, tpl, "name")),
        json!(template_container_field_csv(item, tpl, "image")),
        json!(map_kv_csv(
            item,
            &["spec", "jobTemplate", "spec", "selector", "matchLabels"],
            "<none>"
        )),
    ]
}

fn netpol_cells(item: &Value) -> Vec<Value> {
    vec![
        str_or(item, &["metadata", "name"], ""),
        json!(map_kv_csv(
            item,
            &["spec", "podSelector", "matchLabels"],
            "<none>"
        )),
        age_cell(item),
    ]
}

fn deployment_cells(item: &Value) -> Vec<Value> {
    let desired = json_at(item, &["spec", "replicas"]).as_i64().unwrap_or(1);
    let ready = json_at(item, &["status", "readyReplicas"])
        .as_i64()
        .unwrap_or(0);
    vec![
        str_or(item, &["metadata", "name"], ""),
        json!(format!("{ready}/{desired}")),
        int_at(item, &["status", "updatedReplicas"]),
        int_at(item, &["status", "availableReplicas"]),
        age_cell(item),
        json!(container_field_csv(item, "name")),
        json!(container_field_csv(item, "image")),
    ]
}

fn replicaset_cells(item: &Value) -> Vec<Value> {
    vec![
        str_or(item, &["metadata", "name"], ""),
        int_at(item, &["spec", "replicas"]),
        int_at(item, &["status", "replicas"]),
        int_at(item, &["status", "readyReplicas"]),
        age_cell(item),
        json!(container_field_csv(item, "name")),
        json!(container_field_csv(item, "image")),
    ]
}

fn join_strings(values: Option<&Vec<Value>>, fallback: &str) -> String {
    let items: Vec<&str> = values
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if items.is_empty() {
        fallback.to_owned()
    } else {
        items.join(",")
    }
}

fn map_kv_csv(value: &Value, path: &[&str], fallback: &str) -> String {
    let Some(map) = json_at(value, path).as_object() else {
        return fallback.to_owned();
    };
    let pairs: Vec<String> = map
        .iter()
        .filter_map(|(k, v)| v.as_str().map(|s| format!("{k}={s}")))
        .collect();
    if pairs.is_empty() {
        fallback.to_owned()
    } else {
        pairs.join(",")
    }
}

fn service_ports_csv(item: &Value) -> String {
    let ports: Vec<String> = json_at(item, &["spec", "ports"])
        .as_array()
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .filter_map(|p| {
            let port = p.get("port")?.as_i64()?;
            let proto = p.get("protocol").and_then(Value::as_str).unwrap_or("TCP");
            Some(match p.get("nodePort").and_then(Value::as_i64) {
                Some(np) => format!("{port}:{np}/{proto}"),
                None => format!("{port}/{proto}"),
            })
        })
        .collect();
    if ports.is_empty() {
        "<none>".to_owned()
    } else {
        ports.join(",")
    }
}

fn service_cells(item: &Value) -> Vec<Value> {
    let external = join_strings(json_at(item, &["spec", "externalIPs"]).as_array(), "<none>");
    vec![
        str_or(item, &["metadata", "name"], ""),
        str_or(item, &["spec", "type"], "ClusterIP"),
        str_or(item, &["spec", "clusterIP"], "<none>"),
        json!(external),
        json!(service_ports_csv(item)),
        age_cell(item),
        json!(map_kv_csv(item, &["spec", "selector"], "<none>")),
    ]
}

fn endpointslice_cells(item: &Value) -> Vec<Value> {
    let ports: Vec<String> = json_at(item, &["ports"])
        .as_array()
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .filter_map(|p| p.get("port").and_then(Value::as_i64).map(|n| n.to_string()))
        .collect();
    let addrs: Vec<&str> = json_at(item, &["endpoints"])
        .as_array()
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .filter_map(|e| e.get("addresses").and_then(Value::as_array))
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    vec![
        str_or(item, &["metadata", "name"], ""),
        str_or(item, &["addressType"], "IPv4"),
        json!(if ports.is_empty() {
            "<unset>".to_owned()
        } else {
            ports.join(",")
        }),
        json!(if addrs.is_empty() {
            "<none>".to_owned()
        } else {
            addrs.join(",")
        }),
        age_cell(item),
    ]
}

fn ingress_cells(item: &Value) -> Vec<Value> {
    let hosts: Vec<&str> = json_at(item, &["spec", "rules"])
        .as_array()
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .filter_map(|r| r.get("host").and_then(Value::as_str))
        .collect();
    let addrs: Vec<&str> = json_at(item, &["status", "loadBalancer", "ingress"])
        .as_array()
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .filter_map(|i| {
            i.get("ip")
                .or_else(|| i.get("hostname"))
                .and_then(Value::as_str)
        })
        .collect();
    let ports = if json_at(item, &["spec", "tls"])
        .as_array()
        .is_some_and(|a| !a.is_empty())
    {
        "80, 443"
    } else {
        "80"
    };
    vec![
        str_or(item, &["metadata", "name"], ""),
        str_or(item, &["spec", "ingressClassName"], "<none>"),
        json!(if hosts.is_empty() {
            "*".to_owned()
        } else {
            hosts.join(",")
        }),
        json!(addrs.join(",")),
        json!(ports),
        age_cell(item),
    ]
}

fn ingressclass_parameters(item: &Value) -> String {
    let parameters = json_at(item, &["spec", "parameters"]);
    let Some(parameters) = parameters.as_object() else {
        return "<none>".to_owned();
    };
    let kind = parameters.get("kind").and_then(Value::as_str).unwrap_or("");
    let name = parameters.get("name").and_then(Value::as_str).unwrap_or("");
    match parameters.get("apiGroup").and_then(Value::as_str) {
        Some(group) => format!("{kind}.{group}/{name}"),
        None => format!("{kind}/{name}"),
    }
}
fn ingressclass_cells(item: &Value) -> Vec<Value> {
    vec![
        str_or(item, &["metadata", "name"], ""),
        str_or(item, &["spec", "controller"], ""),
        json!(ingressclass_parameters(item)),
        age_cell(item),
    ]
}

fn pv_claim_text(item: &Value) -> String {
    let ns = json_at(item, &["spec", "claimRef", "namespace"]).as_str();
    let name = json_at(item, &["spec", "claimRef", "name"]).as_str();
    match (ns, name) {
        (Some(ns), Some(name)) => format!("{ns}/{name}"),
        _ => String::new(),
    }
}

fn pv_cells(item: &Value) -> Vec<Value> {
    vec![
        str_or(item, &["metadata", "name"], ""),
        str_or(item, &["spec", "capacity", "storage"], ""),
        json!(join_strings(
            json_at(item, &["spec", "accessModes"]).as_array(),
            ""
        )),
        str_or(item, &["spec", "persistentVolumeReclaimPolicy"], ""),
        str_or(item, &["status", "phase"], ""),
        json!(pv_claim_text(item)),
        str_or(item, &["spec", "storageClassName"], ""),
        age_cell(item),
    ]
}

fn pvc_cells(item: &Value) -> Vec<Value> {
    vec![
        str_or(item, &["metadata", "name"], ""),
        str_or(item, &["status", "phase"], "Pending"),
        str_or(item, &["spec", "volumeName"], ""),
        str_or(item, &["status", "capacity", "storage"], ""),
        json!(join_strings(
            json_at(item, &["spec", "accessModes"]).as_array(),
            ""
        )),
        str_or(item, &["spec", "storageClassName"], ""),
        age_cell(item),
    ]
}

fn sc_cells(item: &Value) -> Vec<Value> {
    vec![
        str_or(item, &["metadata", "name"], ""),
        str_or(item, &["provisioner"], ""),
        str_or(item, &["reclaimPolicy"], "Delete"),
        str_or(item, &["volumeBindingMode"], "Immediate"),
        json!(json_at(item, &["allowVolumeExpansion"])
            .as_bool()
            .unwrap_or(false)),
        age_cell(item),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics when kubectl v1/v1beta1 negotiation or includeObject fails.
    #[test]
    fn negotiate_accepts_v1_and_v1beta1_with_include_object() {
        let kubectl = HeaderValue::from_static(
            "application/json;as=Table;v=v1;g=meta.k8s.io,application/json;as=Table;g=meta.k8s.io;v=v1beta1,application/json",
        );
        let got = negotiate(Some(&kubectl), &BTreeMap::new()).ok().flatten();
        assert_eq!(
            got,
            Some(TableRequest {
                version: TableVersion::V1,
                include: IncludeObject::Object
            }),
            "v1"
        );
        let beta = HeaderValue::from_static(
            "application/json;as=Table;g=meta.k8s.io;v=v1;q=0,application/json;as=Table;g=meta.k8s.io;v=v1beta1;q=0.5",
        );
        let mut params = BTreeMap::new();
        params.insert("includeObject".into(), "Metadata".into());
        assert_eq!(
            negotiate(Some(&beta), &params).ok().flatten(),
            Some(TableRequest {
                version: TableVersion::V1Beta1,
                include: IncludeObject::Metadata
            }),
            "beta"
        );
        params.insert("includeObject".into(), "None".into());
        assert_eq!(
            negotiate(Some(&kubectl), &params)
                .ok()
                .flatten()
                .map(|r| r.include),
            Some(IncludeObject::None),
            "none"
        );
    }

    /// # Panics
    /// Panics when invalid Accept headers are mistakenly accepted.
    #[test]
    fn negotiate_rejects_invalid_or_plain_headers() {
        let bad_q = HeaderValue::from_static("application/json;as=Table;g=meta.k8s.io;v=v1;q=bad");
        let text = HeaderValue::from_static("text/plain;as=Table;g=meta.k8s.io;v=v1");
        let plain = HeaderValue::from_static("application/json");
        assert_eq!(
            negotiate(Some(&bad_q), &BTreeMap::new())
                .err()
                .map(|failure| failure.code),
            Some(406),
            "bad q"
        );
        assert!(
            matches!(negotiate(Some(&text), &BTreeMap::new()), Ok(None)),
            "non-json"
        );
        assert!(
            matches!(negotiate(Some(&plain), &BTreeMap::new()), Ok(None)),
            "plain"
        );
        assert!(
            matches!(negotiate(None, &BTreeMap::new()), Ok(None)),
            "absent"
        );
        assert_eq!(parse_table_version("v2"), None, "unknown v");
    }

    /// # Panics
    /// Panics when version preference ordering drifts.
    #[test]
    fn table_version_and_prefers_rules_hold() {
        assert_eq!(TableVersion::V1.api_version(), "meta.k8s.io/v1", "v1");
        assert_eq!(
            TableVersion::V1Beta1.api_version(),
            "meta.k8s.io/v1beta1",
            "beta"
        );
        assert!(prefers((0.5, TableVersion::V1), None), "first");
        assert!(
            prefers((0.9, TableVersion::V1Beta1), Some((0.5, TableVersion::V1))),
            "hi q"
        );
        assert!(
            !prefers((0.5, TableVersion::V1), Some((0.9, TableVersion::V1Beta1))),
            "lo q"
        );
        assert!(
            prefers((1.0, TableVersion::V1), Some((1.0, TableVersion::V1Beta1))),
            "tie v1"
        );
        assert!(
            !prefers((1.0, TableVersion::V1Beta1), Some((1.0, TableVersion::V1))),
            "tie beta"
        );
        assert!(
            !prefers((1.0, TableVersion::V1), Some((1.0, TableVersion::V1))),
            "same v1"
        );
    }

    /// # Panics
    /// Panics when MediaParams::valid accepts incomplete parameters.
    #[test]
    fn media_params_valid_requires_as_group_and_positive_q() {
        let ok = MediaParams {
            as_table: true,
            group_ok: true,
            version: Some(TableVersion::V1),
            q: 0.1,
        };
        let no_as = MediaParams {
            as_table: false,
            ..ok
        };
        let no_g = MediaParams {
            group_ok: false,
            ..ok
        };
        let zero_q = MediaParams { q: 0.0, ..ok };
        assert!(ok.valid(), "valid");
        assert!(!no_as.valid(), "no as");
        assert!(!no_g.valid(), "no g");
        assert!(!zero_q.valid(), "zero q");
    }

    /// # Panics
    /// Panics when age formatting or timestamp parsing boundaries drift.
    #[test]
    fn format_age_handles_all_units_and_invalid_input() {
        let base = 1_700_000_000;
        let ts = Some("2023-11-14T22:13:20Z");
        assert_eq!(format_age(ts, base - 5), "0s", "neg");
        assert_eq!(format_age(ts, base + 59), "59s", "59s");
        assert_eq!(format_age(ts, base + 60), "1m", "1m");
        assert_eq!(format_age(ts, base + 3599), "59m", "59m");
        assert_eq!(format_age(ts, base + 3600), "1h", "1h");
        assert_eq!(format_age(ts, base + 86_399), "23h", "23h");
        assert_eq!(format_age(ts, base + 86_400), "1d", "1d");
        assert_eq!(format_age(None, base), "<unknown>", "none");
        assert_eq!(format_age(Some("bad"), base), "<unknown>", "bad");
        assert_eq!(
            format_age(Some("2023-13-01T00:00:00Z"), base),
            "<unknown>",
            "month"
        );
        assert_eq!(
            format_age(Some("2023-11-14T25:00:00Z"), base),
            "<unknown>",
            "hour"
        );
    }

    /// # Panics
    /// Panics when Table metadata or column formats drift.
    #[test]
    fn render_list_metadata_and_column_formats_match_contract() {
        let item = json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm1","resourceVersion":"7"},"data":{"a":"1"}});
        let req = TableRequest {
            version: TableVersion::V1,
            include: IncludeObject::Metadata,
        };
        let tbl = render_list(req, "ConfigMap", "7", "tok123", vec![item]);
        assert_eq!(
            tbl.get("metadata"),
            Some(&json!({"resourceVersion":"7","continue":"tok123"})),
            "meta"
        );
        let cols = tbl.get("columnDefinitions").and_then(Value::as_array);
        assert_eq!(
            cols.and_then(|c| c.first())
                .and_then(|c| c.get("format"))
                .and_then(Value::as_str),
            Some("name"),
            "name"
        );
        assert_eq!(
            cols.and_then(|c| c.get(1))
                .and_then(|c| c.get("format"))
                .and_then(Value::as_str),
            Some(""),
            "other"
        );
    }

    /// # Panics
    /// Panics when row_object or empty continue handling drifts.
    #[test]
    fn row_object_and_empty_continue_match_contract() {
        let item = json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm1"},"data":{"a":"1"}});
        assert_eq!(
            row_object(IncludeObject::Object, item.clone()),
            Some(item.clone()),
            "obj"
        );
        assert_eq!(row_object(IncludeObject::None, item), None, "none");
        let req = TableRequest {
            version: TableVersion::V1Beta1,
            include: IncludeObject::None,
        };
        let single = render_single(req, "Role", json!({"metadata":{"name":"r"}}));
        assert!(
            single
                .get("metadata")
                .and_then(|m| m.get("continue"))
                .is_none(),
            "no cont"
        );
    }

    /// # Panics
    /// Panics when pod cell formatting drifts.
    #[test]
    fn pod_cells_format_ready_restarts_phase_and_terminating() {
        let pod = json!({"metadata":{"name":"p"},"spec":{"nodeName":"n1","containers":[{"name":"a"},{"name":"b"}]},"status":{"phase":"Running","podIP":"10.0.0.2","containerStatuses":[{"ready":true,"restartCount":2},{"ready":false,"restartCount":3}]}});
        let pc = pod_cells(&pod);
        assert_eq!(
            (pc.get(1), pc.get(2), pc.get(3)),
            (
                Some(&json!("1/2")),
                Some(&json!("Running")),
                Some(&json!(5))
            ),
            "pod"
        );
        assert_eq!(
            (pc.get(5), pc.get(6)),
            (Some(&json!("10.0.0.2")), Some(&json!("n1"))),
            "wide"
        );
        let term = json!({"metadata":{"name":"p","deletionTimestamp":"2026-01-01T00:00:00Z"}});
        assert_eq!(pod_cells(&term).get(2), Some(&json!("Terminating")), "term");
    }

    /// # Panics
    /// Panics when node cell formatting drifts.
    #[test]
    fn node_cells_format_status_roles_and_ip() {
        let node = json!({"metadata":{"name":"n","labels":{"node-role.kubernetes.io/worker":"","node-role.kubernetes.io/control-plane":"","node-role.kubernetes.io/":""}},"spec":{"unschedulable":true},"status":{"conditions":[{"type":"Ready","status":"True"}],"addresses":[{"type":"InternalIP","address":"10.0.0.9"}],"nodeInfo":{"kubeletVersion":"v1.34","osImage":"Linux","containerRuntimeVersion":"youki"}}});
        let nc = node_cells(&node);
        assert_eq!(
            nc.get(1),
            Some(&json!("Ready,SchedulingDisabled")),
            "status"
        );
        assert_eq!(nc.get(2), Some(&json!("control-plane,worker")), "roles");
        assert_eq!(
            (nc.get(4), nc.get(5)),
            (Some(&json!("v1.34")), Some(&json!("10.0.0.9"))),
            "ip"
        );
        assert_eq!(node_status_text(&json!({})), "NotReady", "notready");
        assert_eq!(node_roles_text(&json!({})), "<none>", "no labels");
        assert_eq!(
            node_roles_text(&json!({"metadata":{"labels":{"app":"x"}}})),
            "<none>",
            "no roles"
        );
        assert_eq!(node_internal_ip(&json!({})), json!("<none>"), "no ip");
    }

    /// # Panics
    /// Panics when deployment or replicaset cell formatting drifts.
    #[test]
    fn workload_cells_format_replicas_and_containers() {
        let dep = json!({"metadata":{"name":"d"},"spec":{"replicas":3,"template":{"spec":{"containers":[{"name":"a","image":"i:1"},{"name":"b","image":"i:2"}]}}},"status":{"readyReplicas":2,"updatedReplicas":3,"availableReplicas":1}});
        let dc = deployment_cells(&dep);
        assert_eq!(
            (dc.get(1), dc.get(2), dc.get(3)),
            (Some(&json!("2/3")), Some(&json!(3)), Some(&json!(1))),
            "dep"
        );
        assert_eq!(
            (dc.get(5), dc.get(6)),
            (Some(&json!("a,b")), Some(&json!("i:1,i:2"))),
            "wide"
        );
        assert_eq!(container_field_csv(&json!({}), "name"), "<none>", "empty");
        let rs = json!({"metadata":{"name":"r"},"spec":{"replicas":2},"status":{"replicas":2,"readyReplicas":1}});
        assert_eq!(
            (replicaset_cells(&rs).get(1), replicaset_cells(&rs).get(3)),
            (Some(&json!(2)), Some(&json!(1))),
            "rs"
        );
    }

    /// # Panics
    /// Panics when service cell formatting drifts.
    #[test]
    fn service_cells_format_ports_and_selectors() {
        let svc = json!({"metadata":{"name":"s"},"spec":{"type":"NodePort","clusterIP":"10.96.0.1","externalIPs":["1.2.3.4"],"ports":[{"port":80,"nodePort":30080,"protocol":"TCP"},{"port":443}],"selector":{"app":"w"}}});
        let sc = service_cells(&svc);
        assert_eq!(sc.get(1), Some(&json!("NodePort")), "type");
        assert_eq!(sc.get(3), Some(&json!("1.2.3.4")), "ext");
        assert_eq!(sc.get(4), Some(&json!("80:30080/TCP,443/TCP")), "ports");
        assert_eq!(sc.get(6), Some(&json!("app=w")), "sel");
        assert_eq!(service_ports_csv(&json!({})), "<none>", "no ports");
        assert_eq!(
            map_kv_csv(&json!({"m":{}}), &["m"], "<none>"),
            "<none>",
            "empty"
        );
    }

    /// # Panics
    /// Panics when endpointslice or ingress cell formatting drifts.
    #[test]
    fn endpointslice_and_ingress_cells_format_fields() {
        let es = json!({"metadata":{"name":"e"},"addressType":"IPv6","ports":[{"port":53}],"endpoints":[{"addresses":["::1"]}]});
        let ec = endpointslice_cells(&es);
        assert_eq!(
            (ec.get(1), ec.get(2), ec.get(3)),
            (
                Some(&json!("IPv6")),
                Some(&json!("53")),
                Some(&json!("::1"))
            ),
            "eps"
        );
        assert_eq!(
            endpointslice_cells(&json!({})).get(2),
            Some(&json!("<unset>")),
            "unset"
        );
        let ing = json!({"metadata":{"name":"i"},"spec":{"ingressClassName":"c","rules":[{"host":"h"}],"tls":[{}]},"status":{"loadBalancer":{"ingress":[{"hostname":"lb"}]}}});
        let ic = ingress_cells(&ing);
        assert_eq!(
            (ic.get(2), ic.get(3), ic.get(4)),
            (
                Some(&json!("h")),
                Some(&json!("lb")),
                Some(&json!("80, 443"))
            ),
            "tls"
        );
        assert_eq!(
            (
                ingress_cells(&json!({})).get(2),
                ingress_cells(&json!({})).get(4)
            ),
            (Some(&json!("*")), Some(&json!("80"))),
            "plain"
        );
    }

    /// # Panics
    /// Panics when storage cell formatting drifts.
    #[test]
    fn storage_cells_format_pv_pvc_and_storageclass() {
        assert_eq!(
            pv_claim_text(&json!({"spec":{"claimRef":{"namespace":"d","name":"c"}}})),
            "d/c",
            "claim"
        );
        assert_eq!(pv_claim_text(&json!({})), "", "no claim");
        let pv = pv_cells(
            &json!({"metadata":{"name":"pv"},"spec":{"capacity":{"storage":"1Gi"},"accessModes":["RWO"],"persistentVolumeReclaimPolicy":"Retain","storageClassName":"s"},"status":{"phase":"Bound"}}),
        );
        assert_eq!(
            (pv.get(1), pv.get(2), pv.get(3), pv.get(4)),
            (
                Some(&json!("1Gi")),
                Some(&json!("RWO")),
                Some(&json!("Retain")),
                Some(&json!("Bound"))
            ),
            "pv"
        );
        let pvc = pvc_cells(
            &json!({"metadata":{"name":"pvc"},"spec":{"volumeName":"pv","accessModes":["RWX"],"storageClassName":"s"},"status":{"phase":"Bound","capacity":{"storage":"2Gi"}}}),
        );
        assert_eq!(
            (pvc.get(1), pvc.get(2), pvc.get(3), pvc.get(4)),
            (
                Some(&json!("Bound")),
                Some(&json!("pv")),
                Some(&json!("2Gi")),
                Some(&json!("RWX"))
            ),
            "pvc"
        );
        let sc = sc_cells(
            &json!({"metadata":{"name":"sc"},"provisioner":"p","reclaimPolicy":"Retain","volumeBindingMode":"WaitForFirstConsumer","allowVolumeExpansion":true}),
        );
        assert_eq!(
            (sc.get(1), sc.get(4)),
            (Some(&json!("p")), Some(&json!(true))),
            "sc"
        );
    }

    /// # Panics
    /// Panics when PodDisruptionBudget table cells or columns drift.
    #[test]
    fn pod_disruption_budget_cells_render_amounts_and_disruptions() {
        let min = json!({
            "metadata": {"name": "pdb-min"},
            "spec": {"minAvailable": 2},
            "status": {"disruptionsAllowed": 1}
        });
        let cells = pdb_cells(&min);
        assert_eq!(cells.get(1), Some(&json!("2")), "integer minAvailable");
        assert_eq!(cells.get(2), Some(&json!("<none>")), "missing max");
        assert_eq!(cells.get(3), Some(&json!(1)), "allowed disruptions");
        assert_eq!(
            columns_for("PodDisruptionBudget").len(),
            PDB_COLS.len(),
            "pdb columns"
        );
        let max = json!({
            "metadata": {"name": "pdb-max"},
            "spec": {"maxUnavailable": "25%"},
            "status": {"disruptionsAllowed": 0}
        });
        assert_eq!(
            pdb_cells(&max).get(2),
            Some(&json!("25%")),
            "percent maxUnavailable"
        );
    }

    /// # Panics
    /// Panics when core cell formatting drifts.
    #[test]
    fn core_cells_match_expected_values() {
        let ns = json!({"metadata":{"name":"ns"},"status":{"phase":"Terminating"}});
        assert_eq!(
            namespace_cells(&ns).get(1),
            Some(&json!("Terminating")),
            "ns"
        );
        let cm = json!({"metadata":{"name":"cm"},"data":{"a":"1"}});
        assert_eq!(configmap_cells(&cm).get(1), Some(&json!(1)), "cm");
        let sec = json!({"metadata":{"name":"s"},"type":"TLS","data":{"k":"v"}});
        assert_eq!(secret_cells(&sec).get(1), Some(&json!("TLS")), "sec");
        let sa = json!({"metadata":{"name":"sa"},"secrets":[{},{}]});
        assert_eq!(serviceaccount_cells(&sa).get(1), Some(&json!(2)), "sa");
    }

    /// # Panics
    /// Panics when runtimeclass, lease, or fallback cell formatting drifts.
    #[test]
    fn runtimeclass_lease_and_generic_cells_match_expected_values() {
        let rc = json!({"metadata":{"name":"rc"},"handler":"h"});
        assert_eq!(runtimeclass_cells(&rc).get(1), Some(&json!("h")), "rc");
        let lease = json!({"metadata":{"name":"l"},"spec":{"holderIdentity":"n"}});
        assert_eq!(lease_cells(&lease).get(1), Some(&json!("n")), "lease");
        assert_eq!(
            generic_cells(&json!({"metadata":{"name":"g"}})).len(),
            2,
            "gen"
        );
        assert_eq!(columns_for("Unknown").len(), 2, "cols");
        assert_eq!(
            row_cells("Unknown", &json!({"metadata":{"name":"g"}})).len(),
            2,
            "cells"
        );
    }

    /// # Panics
    /// Panics when `age_cell` returns null or drops formatted age units.
    #[test]
    fn age_cell_returns_formatted_age_or_unknown() {
        assert_eq!(age_cell(&json!({})), json!("<unknown>"), "missing ts");
        let ts = json!({"metadata":{"creationTimestamp":"2023-11-14T22:13:20Z"}});
        let cell = age_cell(&ts);
        let text = cell.as_str().unwrap_or("");
        assert!(
            text.ends_with('d') && text != "0d",
            "age={cell} should reflect elapsed days since 2023"
        );
    }

    /// # Panics
    /// Panics when `pod_cells` ready count or `node_status_text` Ready=False drifts.
    #[test]
    fn pod_ready_count_and_node_not_ready_status() {
        let pod = json!({
            "metadata": {"name": "web"},
            "spec": {"containers": [{"name": "c"}]},
            "status": {"containerStatuses": [{"ready": true}]}
        });
        assert_eq!(pod_cells(&pod).get(1), Some(&json!("1/1")), "ready pod");

        let not_ready = json!({
            "status": {"conditions": [{"type": "Ready", "status": "False"}]}
        });
        assert_eq!(node_status_text(&not_ready), "NotReady");
        let ready = json!({
            "status": {"conditions": [{"type": "Ready", "status": "True"}]}
        });
        assert_eq!(node_status_text(&ready), "Ready");
    }

    /// # Panics
    /// Panics when DaemonSet or StatefulSet table cells or column widths drift.
    #[test]
    fn daemonset_and_statefulset_cells_match_columns() {
        let ds = json!({
            "metadata": {"name": "agent"},
            "spec": {
                "selector": {"matchLabels": {"app": "agent"}},
                "template": {"spec": {"nodeSelector": {"role": "worker"}, "containers": [{"name": "c", "image": "img:1"}]}}
            },
            "status": {"desiredNumberScheduled": 2, "currentNumberScheduled": 2, "numberReady": 1, "updatedNumberScheduled": 2, "numberAvailable": 1}
        });
        let ds_row = row_cells("DaemonSet", &ds);
        assert_eq!(ds_row.len(), columns_for("DaemonSet").len(), "ds cols");
        assert_eq!(ds_row.get(1), Some(&json!(2)), "ds desired");
        assert_eq!(
            ds_row.get(6),
            Some(&json!("role=worker")),
            "ds nodeSelector"
        );
        assert_eq!(ds_row.get(10), Some(&json!("app=agent")), "ds selector");

        let sts = json!({
            "metadata": {"name": "db"},
            "spec": {"replicas": 3, "template": {"spec": {"containers": [{"name": "pg", "image": "pg:18"}]}}},
            "status": {"readyReplicas": 2}
        });
        let sts_row = row_cells("StatefulSet", &sts);
        assert_eq!(sts_row.len(), columns_for("StatefulSet").len(), "sts cols");
        assert_eq!(sts_row.get(1), Some(&json!("2/3")), "sts ready");
        assert_eq!(sts_row.get(3), Some(&json!("pg")), "sts containers");
    }

    /// # Panics
    /// Panics when Job status, duration, or cells drift.
    #[test]
    fn job_status_duration_and_cells_cover_states() {
        assert_eq!(
            job_status_text(&json!({"spec": {"suspend": true}})),
            "Suspended"
        );
        let complete = json!({
            "metadata": {"name": "done"},
            "spec": {"completions": 2, "selector": {"matchLabels": {"job": "done"}}, "template": {"spec": {"containers": [{"name": "w", "image": "w:1"}]}}},
            "status": {"succeeded": 2, "startTime": "2025-01-01T00:00:00Z", "completionTime": "2025-01-01T00:01:30Z", "conditions": [{"type": "Complete", "status": "True"}]}
        });
        let row = row_cells("Job", &complete);
        assert_eq!(row.len(), columns_for("Job").len(), "job cols");
        assert_eq!(row.get(1), Some(&json!("Complete")), "job status");
        assert_eq!(row.get(2), Some(&json!("2/2")), "job completions");
        assert_eq!(row.get(3), Some(&json!("1m")), "job duration");
        assert_eq!(
            job_status_text(
                &json!({"status": {"conditions": [{"type": "Failed", "status": "True"}]}})
            ),
            "Failed"
        );
        assert_eq!(job_status_text(&json!({})), "Running");
        assert_eq!(
            job_status_text(&json!({"spec": {"suspend": false}})),
            "Running"
        );
        assert_eq!(
            job_status_text(
                &json!({"status": {"conditions": [{"type": "Complete", "status": "False"}]}})
            ),
            "Running"
        );
        assert_eq!(
            job_status_text(
                &json!({"status": {"conditions": [{"type": "Other", "status": "True"}]}})
            ),
            "Running"
        );
        assert_eq!(job_duration_text(&json!({}), 100), "<none>");
    }

    /// # Panics
    /// Panics when CronJob or NetworkPolicy cells drift.
    #[test]
    fn cronjob_and_netpol_cells_match_columns() {
        let cj = json!({
            "metadata": {"name": "nightly"},
            "spec": {
                "schedule": "0 2 * * *",
                "timeZone": "UTC",
                "suspend": true,
                "jobTemplate": {"spec": {"selector": {"matchLabels": {"j": "n"}}, "template": {"spec": {"containers": [{"name": "t", "image": "t:1"}]}}}}
            },
            "status": {"active": [{}], "lastScheduleTime": "2025-01-01T02:00:00Z"}
        });
        let cj_row = row_cells("CronJob", &cj);
        assert_eq!(cj_row.len(), columns_for("CronJob").len(), "cj cols");
        assert_eq!(cj_row.get(2), Some(&json!("UTC")), "cj tz");
        assert_eq!(cj_row.get(3), Some(&json!(true)), "cj suspend");
        assert_eq!(cj_row.get(4), Some(&json!(1)), "cj active");
        assert_eq!(cronjob_last_schedule(&json!({}), 100), "<none>");
        assert_eq!(cronjob_last_schedule(&cj, 1_735_696_810), "10s");

        let np = json!({"metadata": {"name": "deny"}, "spec": {"podSelector": {"matchLabels": {"app": "api"}}}});
        let np_row = row_cells("NetworkPolicy", &np);
        assert_eq!(np_row.len(), columns_for("NetworkPolicy").len(), "np cols");
        assert_eq!(np_row.get(1), Some(&json!("app=api")), "np selector");
        assert_eq!(
            row_cells("NetworkPolicy", &json!({"metadata": {"name": "all"}})).get(1),
            Some(&json!("<none>"))
        );
    }
    /// # Panics
    /// Panics when event table columns or cells drift from the event schema.
    #[test]
    fn event_cells_format_last_seen_type_reason_object_and_message() {
        let event = json!({
            "metadata": {"name": "ev", "creationTimestamp": "2023-11-14T22:13:20Z"},
            "involvedObject": {"kind": "Pod", "name": "web"},
            "type": "Warning",
            "reason": "FailedScheduling",
            "message": "no nodes match",
            "lastTimestamp": "2023-11-14T22:13:20Z"
        });
        let cells = event_cells(&event);
        assert_eq!(cells.get(1), Some(&json!("Warning")), "type");
        assert_eq!(cells.get(2), Some(&json!("FailedScheduling")), "reason");
        assert_eq!(cells.get(3), Some(&json!("Pod/web")), "object");
        assert_eq!(cells.get(4), Some(&json!("no nodes match")), "message");
        assert!(cells.first().and_then(Value::as_str).is_some(), "last seen");
        let fallback = json!({
            "metadata": {"creationTimestamp": "2023-11-14T22:13:20Z"},
            "involvedObject": {"name": "node-a"}
        });
        let cells = event_cells(&fallback);
        assert_eq!(cells.get(1), Some(&json!("Normal")), "default type");
        assert_eq!(cells.get(2), Some(&json!("")), "empty reason");
        assert_eq!(cells.get(3), Some(&json!("node-a")), "name-only object");
        assert_eq!(cells.get(4), Some(&json!("")), "empty message");
        let event_time = json!({"involvedObject": {}, "eventTime": "2023-11-14T22:13:20Z"});
        assert_eq!(event_object_text(&event_time), "");
        assert!(event_cells(&event_time)
            .first()
            .and_then(Value::as_str)
            .is_some());
        assert_eq!(
            columns_for("Event").len(),
            EVENT_COLS.len(),
            "event columns"
        );
    }
    /// # Panics
    /// Panics when IngressClass table cells drift from column format.
    #[test]
    fn ingressclass_cells_format_controller_parameters_and_age() {
        let with_group = json!({
            "metadata": {"name": "nginx", "creationTimestamp": "2023-11-14T22:13:20Z"},
            "spec": {
                "controller": "k8s.io/ingress-nginx",
                "parameters": {
                    "apiGroup": "k8s.example.com",
                    "kind": "IngressParameters",
                    "name": "external-lb"
                }
            }
        });
        let cells = ingressclass_cells(&with_group);
        assert_eq!(cells.first(), Some(&json!("nginx")), "name");
        assert_eq!(
            cells.get(1),
            Some(&json!("k8s.io/ingress-nginx")),
            "controller"
        );
        assert_eq!(
            cells.get(2),
            Some(&json!("IngressParameters.k8s.example.com/external-lb")),
            "qualified parameters"
        );
        assert!(cells.get(3).and_then(Value::as_str).is_some(), "age");
        assert_eq!(columns_for("IngressClass").len(), IC_COLS.len(), "columns");
    }

    /// # Panics
    /// Panics when IngressClass parameters formatting drifts.
    #[test]
    fn ingressclass_parameters_format_core_missing_and_absent() {
        let core = json!({
            "spec": {"parameters": {"kind": "IngressParameters", "name": "local"}}
        });
        assert_eq!(
            ingressclass_parameters(&core),
            "IngressParameters/local",
            "core parameters"
        );
        assert_eq!(
            ingressclass_parameters(&json!({"spec": {"parameters": {"name": "local"}}})),
            "/local",
            "missing kind"
        );
        assert_eq!(
            ingressclass_parameters(&json!({"spec": {}})),
            "<none>",
            "no parameters"
        );
    }
    /// # Panics
    /// Panics when PodTemplate table cells drift from upstream columns.
    #[test]
    fn podtemplate_cells_format_containers_images_and_labels() {
        let item = json!({
            "metadata": {"name": "tmpl"},
            "template": {
                "metadata": {"labels": {"app": "web", "tier": "api"}},
                "spec": {"containers": [
                    {"name": "web", "image": "example.invalid/web:v1"},
                    {"name": "sidecar", "image": "example.invalid/sidecar:v1"}
                ]}
            }
        });
        let cells = podtemplate_cells(&item);
        assert_eq!(cells.first(), Some(&json!("tmpl")), "name");
        assert_eq!(cells.get(1), Some(&json!("web,sidecar")), "containers");
        assert_eq!(
            cells.get(2),
            Some(&json!("example.invalid/web:v1,example.invalid/sidecar:v1")),
            "images"
        );
        assert_eq!(cells.get(3), Some(&json!("app=web,tier=api")), "labels");
        let empty = json!({"metadata": {"name": "empty"}, "template": {"spec": {}}});
        let cells = podtemplate_cells(&empty);
        assert_eq!(cells.get(1), Some(&json!("<none>")), "empty containers");
        assert_eq!(cells.get(2), Some(&json!("<none>")), "empty images");
        assert_eq!(cells.get(3), Some(&json!("<none>")), "empty labels");
        assert_eq!(
            columns_for("PodTemplate").len(),
            PODTEMPLATE_COLS.len(),
            "columns"
        );
    }
    /// # Panics
    /// Panics when unsupported Table Accept negotiation or fallback classification drifts.
    #[test]
    fn negotiate_distinguishes_table_fallbacks_and_not_acceptable() {
        let unsupported = HeaderValue::from_static("application/json;as=Table;v=v9;g=meta.k8s.io");
        let wrong_group = HeaderValue::from_static("application/json;as=Table;v=v1;g=other.io");
        let zero_q = HeaderValue::from_static("application/json;as=Table;v=v1;g=meta.k8s.io;q=0");
        let json_fallback = HeaderValue::from_static(
            "application/json;as=Table;v=v9;g=meta.k8s.io,application/json",
        );
        let wildcard = HeaderValue::from_static("application/json;as=Table;v=v9;g=meta.k8s.io,*/*");
        for header in [&unsupported, &wrong_group, &zero_q] {
            let failure = negotiate(Some(header), &BTreeMap::new()).unwrap_err();
            assert_eq!(failure.code, 406, "unsupported Table header");
            assert_eq!(failure.reason, "NotAcceptable", "reason");
        }
        for header in [&json_fallback, &wildcard] {
            assert!(
                negotiate(Some(header), &BTreeMap::new())
                    .ok()
                    .flatten()
                    .is_none(),
                "fallback returns plain response"
            );
        }
    }

    /// # Panics
    /// Panics when CertificateSigningRequest cells or conditions drift.
    #[test]
    fn csr_cells_render_signer_requestor_duration_and_condition() {
        let pending = json!({
            "metadata": {"name": "pending-csr"},
            "spec": {"signerName": "kubernetes.io/kube-apiserver-client", "username": "alice"}
        });
        let cells = csr_cells(&pending);
        assert_eq!(cells.first(), Some(&json!("pending-csr")), "name");
        assert_eq!(
            cells.get(2),
            Some(&json!("kubernetes.io/kube-apiserver-client")),
            "signer"
        );
        assert_eq!(cells.get(3), Some(&json!("alice")), "requestor");
        assert_eq!(cells.get(4), Some(&json!("<none>")), "duration");
        assert_eq!(cells.get(5), Some(&json!("Pending")), "pending");
        for kind in ["Approved", "Denied", "Failed"] {
            let item = json!({
                "metadata": {"name": "csr"},
                "spec": {"expirationSeconds": 3600},
                "status": {"conditions": [
                    {"type": "Other", "status": "False"},
                    {"type": kind, "status": "True"}
                ]}
            });
            let cells = csr_cells(&item);
            assert_eq!(cells.get(4), Some(&json!("3600s")), "duration seconds");
            assert_eq!(cells.get(5), Some(&json!(kind)), "condition {kind}");
        }
        let zero = json!({"spec": {"expirationSeconds": 0}});
        assert_eq!(csr_cells(&zero).get(4), Some(&json!("<none>")), "zero");
        assert_eq!(
            columns_for("CertificateSigningRequest").len(),
            CSR_COLS.len(),
            "columns"
        );
    }

    /// # Panics
    /// Panics when auth-review Table rejection accepts Table or rejects JSON fallback.
    #[test]
    fn reject_table_accepts_json_and_rejects_table_requests() {
        for header in [
            "application/json;as=Table;v=v1;g=meta.k8s.io",
            "application/json;as=Table;v=v9;g=meta.k8s.io",
        ] {
            let value = HeaderValue::from_str(header).unwrap();
            let failure = reject_table(Some(&value)).unwrap_err();
            assert_eq!(failure.code, 406, "{header}");
            assert_eq!(failure.reason, "NotAcceptable", "{header}");
        }
        for header in [
            "application/json",
            "application/vnd.kubernetes.protobuf",
            "application/json;as=Table;v=v9;g=meta.k8s.io,application/json",
        ] {
            let value = HeaderValue::from_str(header).unwrap();
            assert!(reject_table(Some(&value)).is_ok(), "{header}");
        }
        assert!(reject_table(None).is_ok(), "no Accept header");
    }

    /// # Panics
    /// Panics when auth-review POST gating misclassifies methods or Table Accept headers.
    #[test]
    fn ensure_post_json_enforces_post_and_json_only() {
        let request = |method: &str, accept: &str| {
            axum::http::Request::builder()
                .method(method)
                .header("accept", accept)
                .body(axum::body::Body::empty())
                .unwrap()
        };
        assert!(
            ensure_post_json(&request("POST", "application/json"), "reviews POST only").is_ok()
        );
        let get =
            ensure_post_json(&request("GET", "application/json"), "reviews POST only").unwrap_err();
        assert_eq!(
            (get.code, get.reason, get.message.as_str()),
            (405, "MethodNotAllowed", "reviews POST only")
        );
        let table = ensure_post_json(
            &request("POST", "application/json;as=Table;v=v1;g=meta.k8s.io"),
            "reviews POST only",
        )
        .unwrap_err();
        assert_eq!((table.code, table.reason), (406, "NotAcceptable"));
    }

    /// # Panics
    /// Panics when events.k8s.io Event Table cells miss regarding or note.
    #[test]
    fn event_cells_fall_back_to_regarding_and_note() {
        let event = json!({
            "metadata": {"name": "ev-1", "creationTimestamp": "2023-11-14T22:13:20Z"},
            "regarding": {"kind": "Pod", "name": "web"},
            "type": "Normal",
            "reason": "Scheduled",
            "note": "regarding fallback",
            "eventTime": "2023-11-14T22:13:20Z"
        });
        let cells = event_cells(&event);
        assert!(
            cells.first().and_then(Value::as_str).is_some(),
            "last seen cell"
        );
        assert_eq!(cells.get(1), Some(&json!("Normal")), "event type cell");
        assert_eq!(cells.get(2), Some(&json!("Scheduled")), "reason cell");
        assert_eq!(
            cells.get(3),
            Some(&json!("Pod/web")),
            "regarding object cell"
        );
        assert_eq!(
            cells.get(4),
            Some(&json!("regarding fallback")),
            "note cell"
        );
        let named = json!({"regarding": {"name": "web"}});
        assert_eq!(
            event_cells(&named).get(3),
            Some(&json!("web")),
            "name-only regarding cell"
        );
        let empty = json!({});
        assert_eq!(
            event_cells(&empty).get(3),
            Some(&json!("")),
            "empty object cell"
        );
    }
}
