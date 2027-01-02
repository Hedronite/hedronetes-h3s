#![expect(
    clippy::expect_used,
    reason = "API object lookups are validated by the request path before this module unwraps them"
)]
//! Kubernetes Protobuf envelope decoding from pinned upstream descriptors.
//! Kubernetes JSON differs from protobuf JSON for Time, Quantity, IntOrString,
//! raw JSON fields, and 64-bit integers; translate those before typed validation.
use super::{bad, Failure, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use prost_reflect::{DescriptorPool, DynamicMessage, MapKey, ReflectMessage, Value as Pb};
use serde_json::{json, Map, Value};
use std::sync::LazyLock;

static POOL: LazyLock<DescriptorPool> = LazyLock::new(|| {
    DescriptorPool::decode(include_bytes!("../proto/kubernetes-v1.34.bin").as_ref())
        .expect("checked-in Kubernetes descriptor")
});
/// # Panics
/// Panics when a precondition or fixture check fails.
fn field(m: &DynamicMessage, name: &str) -> Pb {
    m.get_field_by_name(name)
        .expect("pinned descriptor field")
        .into_owned()
}
/// # Errors
/// Returns an error when the operation or validation fails.
fn string(m: &DynamicMessage, name: &str) -> Result<String> {
    match field(m, name) {
        Pb::String(s) => Ok(s),
        _ => Err(bad("invalid protobuf string")),
    }
}
/// # Errors
/// Returns an error when the operation or validation fails.
fn bytes(m: &DynamicMessage, name: &str) -> Result<prost::bytes::Bytes> {
    match field(m, name) {
        Pb::Bytes(b) => Ok(b),
        _ => Err(bad("invalid protobuf bytes")),
    }
}
/// # Errors
/// Returns an error when the operation or validation fails.
fn decode_message(name: &str, raw: &[u8]) -> Result<DynamicMessage> {
    let descriptor = POOL
        .get_message_by_name(name)
        .ok_or_else(|| bad("unsupported protobuf kind"))?;
    DynamicMessage::decode(descriptor, raw).map_err(|_| bad("invalid protobuf message"))
}
fn group_for_version(version: &str) -> Option<&'static str> {
    match version {
        "v1" => Some("core"),
        "rbac.authorization.k8s.io/v1" => Some("rbac"),
        "apps/v1" => Some("apps"),
        "events.k8s.io/v1" => Some("events"),
        _ => group_for_version_extended(version),
    }
}
const EXTENDED_PROTOBUF_GROUPS: &[(&str, &str)] = &[
    ("coordination.k8s.io/v1", "coordination"),
    // `kubectl create token` speaks its request type in protobuf; it is a
    // request object, not a registry kind.
    ("authentication.k8s.io/v1", "authentication"),
    ("authorization.k8s.io/v1", "authorization"),
    ("node.k8s.io/v1", "node"),
    ("discovery.k8s.io/v1", "discovery"),
    ("batch/v1", "batch"),
    ("storage.k8s.io/v1", "storage"),
    ("networking.k8s.io/v1", "networking"),
    ("certificates.k8s.io/v1", "certificates"),
    ("policy/v1", "policy"),
];
fn group_for_version_extended(version: &str) -> Option<&'static str> {
    EXTENDED_PROTOBUF_GROUPS
        .iter()
        .find_map(|(api_version, group)| (*api_version == version).then_some(*group))
}
fn media_type(content_type: &str) -> &str {
    content_type.split(';').next().unwrap_or("").trim()
}

/// # Errors
/// Returns an error when the operation or validation fails.
pub(crate) fn decode(raw: &[u8], content_type: &str) -> Result<Value> {
    if raw.is_empty() {
        return Ok(json!({}));
    }
    match media_type(content_type) {
        "" | "application/json" => Ok(serde_json::from_slice(raw)?),
        "application/vnd.kubernetes.protobuf" => decode_protobuf(raw),
        _ => Err(Failure::new(
            415,
            "UnsupportedMediaType",
            "supported request types are JSON and Kubernetes Protobuf",
        )),
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn ensure_unencoded(envelope: &DynamicMessage) -> Result<()> {
    if !string(envelope, "contentEncoding")?.is_empty() {
        return Err(bad("encoded protobuf envelope is unsupported"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn decode_envelope(raw: &[u8]) -> Result<DynamicMessage> {
    let raw = raw
        .strip_prefix(b"k8s\0")
        .ok_or_else(|| bad("missing Kubernetes protobuf prefix"))?;
    let envelope = decode_message("k8s.io.apimachinery.pkg.runtime.Unknown", raw)?;
    ensure_unencoded(&envelope)?;
    Ok(envelope)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn type_and_message(envelope: &DynamicMessage) -> Result<(String, String, String)> {
    let (version, kind) = type_meta(envelope)?;
    let message = message_name(&kind, &version)?;
    Ok((version, kind, message))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn ensure_object(value: &Value) -> Result<()> {
    if !value.is_object() {
        return Err(bad("protobuf resource must be an object"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn decode_inner(envelope: &DynamicMessage) -> Result<(String, String, Value)> {
    let (version, kind, message) = type_and_message(envelope)?;
    let raw = bytes(envelope, "raw")?;
    let content_type = string(envelope, "contentType")?;
    let value = decode_payload(&content_type, &message, &raw)?;
    ensure_object(&value)?;
    Ok((version, kind, value))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn decode_protobuf(raw: &[u8]) -> Result<Value> {
    let envelope = decode_envelope(raw)?;
    let (version, kind, mut value) = decode_inner(&envelope)?;
    crate::json_set(&mut value, &["apiVersion"], version.into());
    crate::json_set(&mut value, &["kind"], kind.into());
    Ok(value)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn type_meta(envelope: &DynamicMessage) -> Result<(String, String)> {
    let meta = match field(envelope, "typeMeta") {
        Pb::Message(meta) => meta,
        _ => return Err(bad("missing protobuf type metadata")),
    };
    Ok((string(&meta, "apiVersion")?, string(&meta, "kind")?))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn message_name(kind: &str, version: &str) -> Result<String> {
    if matches!(kind, "DeleteOptions") {
        if matches!(version, "" | "meta.k8s.io/v1") {
            return Ok("k8s.io.apimachinery.pkg.apis.meta.v1.DeleteOptions".to_owned());
        }
        if group_for_version(version).is_some() {
            return Ok("k8s.io.apimachinery.pkg.apis.meta.v1.DeleteOptions".to_owned());
        }
    }
    let group =
        group_for_version(version).ok_or_else(|| bad("unsupported protobuf API version"))?;
    if !supported_message(kind, version) {
        return Err(bad("unsupported protobuf kind"));
    }
    Ok(format!("k8s.io.api.{group}.v1.{kind}"))
}

fn supported_message(kind: &str, version: &str) -> bool {
    matches!(
        (kind, version),
        ("Binding", "v1")
            | ("Eviction", "policy/v1")
            | ("TokenRequest" | "TokenReview", "authentication.k8s.io/v1")
            | (
                "SubjectAccessReview" | "SelfSubjectAccessReview" | "LocalSubjectAccessReview",
                "authorization.k8s.io/v1"
            )
    ) || super::resources::RESOURCES
        .iter()
        .any(|resource| resource.kind == kind && resource.api_version() == version)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn protobuf_payload(message: &str, raw: &[u8]) -> Result<Value> {
    to_json(&Pb::Message(decode_message(message, raw)?), 0, &mut 100_000)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn decode_payload(content_type: &str, message: &str, raw: &[u8]) -> Result<Value> {
    match content_type {
        "" | "application/vnd.kubernetes.protobuf" => protobuf_payload(message, raw),
        "application/json" => Ok(serde_json::from_slice(raw)?),
        _ => Err(bad("unsupported embedded protobuf content type")),
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_budget(depth: usize, budget: &mut usize) -> Result<()> {
    if depth > 64 || *budget == 0 {
        return Err(bad("protobuf object exceeds conversion limits"));
    }
    *budget -= 1;
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn to_json(value: &Pb, depth: usize, budget: &mut usize) -> Result<Value> {
    check_budget(depth, budget)?;
    match value {
        Pb::List(items) => list_json(items, depth, budget),
        Pb::Map(items) => map_json(items, depth, budget),
        Pb::Message(message) => message_json(message, depth, budget),
        scalar => Ok(scalar_json(scalar)),
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn list_json(items: &[Pb], depth: usize, budget: &mut usize) -> Result<Value> {
    let mut values = Vec::with_capacity(items.len());
    for item in items {
        values.push(to_json(item, depth + 1, budget)?);
    }
    Ok(Value::Array(values))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn map_json(
    items: &std::collections::HashMap<MapKey, Pb>,
    depth: usize,
    budget: &mut usize,
) -> Result<Value> {
    let mut entries: Vec<(String, &Pb)> = items
        .iter()
        .map(|(key, value)| (map_key(key), value))
        .collect();
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    let mut map = Map::new();
    for (key, value) in entries {
        map.insert(key, to_json(value, depth + 1, budget)?);
    }
    Ok(Value::Object(map))
}

fn map_key(key: &MapKey) -> String {
    match key {
        MapKey::String(value) => value.clone(),
        MapKey::Bool(value) => value.to_string(),
        other => numeric_map_key(other),
    }
}

fn numeric_map_key(key: &MapKey) -> String {
    if let MapKey::I32(value) = key {
        return value.to_string();
    }
    if let MapKey::I64(value) = key {
        return value.to_string();
    }
    if let MapKey::U32(value) = key {
        return value.to_string();
    }
    if let MapKey::U64(value) = key {
        return value.to_string();
    }
    String::new()
}

fn small_integer_json(value: &Pb) -> Option<Value> {
    match value {
        Pb::Bool(value) => Some(json!(value)),
        Pb::I32(value) => Some(json!(value)),
        Pb::EnumNumber(value) => Some(json!(value)),
        _ => None,
    }
}

fn big_integer_json(value: &Pb) -> Option<Value> {
    match value {
        Pb::I64(value) => Some(json!(value)),
        Pb::U32(value) => Some(json!(value)),
        Pb::U64(value) => Some(json!(value)),
        _ => None,
    }
}

fn text_json(value: &Pb) -> Option<Value> {
    match value {
        Pb::String(value) => Some(json!(value)),
        Pb::Bytes(value) => Some(json!(STANDARD.encode(value))),
        _ => None,
    }
}

fn float_json(value: &Pb) -> Value {
    match value {
        Pb::F32(value) => json!(value),
        Pb::F64(value) => json!(value),
        _ => Value::Null,
    }
}

fn scalar_json(value: &Pb) -> Value {
    small_integer_json(value)
        .or_else(|| big_integer_json(value))
        .or_else(|| text_json(value))
        .unwrap_or_else(|| float_json(value))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn quantity_json(message: &DynamicMessage) -> Result<Value> {
    Ok(json!(string(message, "string")?))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn fields_json(message: &DynamicMessage) -> Result<Value> {
    Ok(serde_json::from_slice(&bytes(message, "Raw")?)?)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn raw_extension_json(message: &DynamicMessage) -> Result<Value> {
    Ok(serde_json::from_slice(&bytes(message, "raw")?)?)
}

fn time_message(name: &str, message: &DynamicMessage) -> Option<Result<Value>> {
    matches!(
        name,
        "k8s.io.apimachinery.pkg.apis.meta.v1.Time"
            | "k8s.io.apimachinery.pkg.apis.meta.v1.MicroTime"
    )
    .then(|| time_json(message))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn extension_json(name: &str, message: &DynamicMessage) -> Result<Value> {
    if name == "k8s.io.apimachinery.pkg.apis.meta.v1.FieldsV1" {
        return fields_json(message);
    }
    raw_extension_json(message)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn other_message_json(
    name: &str,
    message: &DynamicMessage,
    depth: usize,
    budget: &mut usize,
) -> Result<Value> {
    if name == "k8s.io.apimachinery.pkg.api.resource.Quantity" {
        return quantity_json(message);
    }
    if name == "k8s.io.apimachinery.pkg.util.intstr.IntOrString" {
        return int_or_string_json(message, depth, budget);
    }
    if matches!(
        name,
        "k8s.io/apimachinery.pkg.apis.meta.v1.FieldsV1"
            | "k8s.io/apimachinery.pkg.runtime.RawExtension"
    ) {
        return extension_json(name, message);
    }
    object_json(message, depth, budget)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn message_json(message: &DynamicMessage, depth: usize, budget: &mut usize) -> Result<Value> {
    let descriptor = message.descriptor();
    let name = descriptor.full_name();
    if let Some(result) = time_message(name, message) {
        return result;
    }
    other_message_json(name, message, depth, budget)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn timestamp_seconds(message: &DynamicMessage) -> Result<i64> {
    match field(message, "seconds") {
        Pb::I64(seconds) => Ok(seconds),
        _ => Err(bad("invalid timestamp")),
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn timestamp_nanos(message: &DynamicMessage) -> Result<i32> {
    match field(message, "nanos") {
        Pb::I32(nanos) if (0..1_000_000_000).contains(&nanos) => Ok(nanos),
        _ => Err(bad("invalid timestamp")),
    }
}

/// # Errors
/// Returns an error when the stored timestamp fields are invalid.
fn time_parts(message: &DynamicMessage) -> Result<(i64, i32)> {
    Ok((timestamp_seconds(message)?, timestamp_nanos(message)?))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn time_json(message: &DynamicMessage) -> Result<Value> {
    // Empty protobuf Time is Go's zero time, rendered as JSON null.
    if !message.has_field_by_name("seconds") && !message.has_field_by_name("nanos") {
        return Ok(Value::Null);
    }
    let (seconds, nanos) = time_parts(message)?;
    let time = time::OffsetDateTime::from_unix_timestamp(seconds)
        .map_err(|error| bad(format!("timestamp out of range: {error}")))?
        + time::Duration::nanoseconds(nanos.into());
    let formatted = time
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|error| bad(format!("invalid timestamp: {error}")))?;
    Ok(json!(formatted))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn int_or_string_json(message: &DynamicMessage, depth: usize, budget: &mut usize) -> Result<Value> {
    match field(message, "type") {
        Pb::I64(0) => to_json(&field(message, "intVal"), depth + 1, budget),
        Pb::I64(1) => Ok(json!(string(message, "strVal")?)),
        _ => Err(bad("invalid IntOrString type")),
    }
}

fn omit_proto_zero_field(name: &str, value: &Pb) -> bool {
    match value {
        Pb::String(value) => value.is_empty(),
        Pb::Bool(false) => matches!(
            name,
            "hostNetwork" | "hostPID" | "hostIPC" | "stdin" | "stdinOnce" | "tty"
        ),
        _ => false,
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn object_json(message: &DynamicMessage, depth: usize, budget: &mut usize) -> Result<Value> {
    let mut map = Map::new();
    for (field, value) in message.fields() {
        if omit_proto_zero_field(field.name(), value) {
            continue;
        }
        map.insert(field.name().into(), to_json(value, depth + 1, budget)?);
    }
    Ok(Value::Object(map))
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;
    /// # Panics
    /// Panics when a precondition or fixture check fails.
    #[test]
    fn upstream_envelope_decodes_namespace_and_empty_timestamp() {
        let mut metadata = DynamicMessage::new(
            POOL.get_message_by_name("k8s.io.apimachinery.pkg.apis.meta.v1.ObjectMeta")
                .unwrap(),
        );
        metadata.set_field_by_name("name", Pb::String("protobuf-test".into()));
        metadata.set_field_by_name(
            "creationTimestamp",
            Pb::Message(DynamicMessage::new(
                POOL.get_message_by_name("k8s.io.apimachinery.pkg.apis.meta.v1.Time")
                    .unwrap(),
            )),
        );
        let mut namespace = DynamicMessage::new(
            POOL.get_message_by_name("k8s.io.api.core.v1.Namespace")
                .unwrap(),
        );
        namespace.set_field_by_name("metadata", Pb::Message(metadata));
        let mut meta = DynamicMessage::new(
            POOL.get_message_by_name("k8s.io.apimachinery.pkg.runtime.TypeMeta")
                .unwrap(),
        );
        meta.set_field_by_name("apiVersion", Pb::String("v1".into()));
        meta.set_field_by_name("kind", Pb::String("Namespace".into()));
        let mut envelope = DynamicMessage::new(
            POOL.get_message_by_name("k8s.io.apimachinery.pkg.runtime.Unknown")
                .unwrap(),
        );
        envelope.set_field_by_name("typeMeta", Pb::Message(meta));
        envelope.set_field_by_name("raw", Pb::Bytes(namespace.encode_to_vec().into()));
        let mut wire = b"k8s\0".to_vec();
        wire.extend(envelope.encode_to_vec());
        let v = decode(&wire, "application/vnd.kubernetes.protobuf").unwrap();
        assert_eq!(v["metadata"]["name"], "protobuf-test");
        assert!(v["metadata"]["creationTimestamp"].is_null());
        assert_eq!(v["kind"], "Namespace");
        assert!(decode(&wire[4..], "application/vnd.kubernetes.protobuf").is_err());
        assert!(decode(b"payload", "text/plain").is_err());
    }
    /// # Panics
    /// Panics when a precondition or fixture check fails.
    /// `kubectl create token` speaks its request type in protobuf. It is a
    /// request object, not a registry kind, so it needs its own envelope case.
    #[test]
    fn protobuf_token_requests_decode() {
        let mut spec = DynamicMessage::new(
            POOL.get_message_by_name("k8s.io.api.authentication.v1.TokenRequestSpec")
                .unwrap(),
        );
        spec.set_field_by_name("expirationSeconds", Pb::I64(600));
        let mut request = DynamicMessage::new(
            POOL.get_message_by_name("k8s.io.api.authentication.v1.TokenRequest")
                .unwrap(),
        );
        request.set_field_by_name("spec", Pb::Message(spec));
        let mut meta = DynamicMessage::new(
            POOL.get_message_by_name("k8s.io.apimachinery.pkg.runtime.TypeMeta")
                .unwrap(),
        );
        meta.set_field_by_name("apiVersion", Pb::String("authentication.k8s.io/v1".into()));
        meta.set_field_by_name("kind", Pb::String("TokenRequest".into()));
        let mut envelope = DynamicMessage::new(
            POOL.get_message_by_name("k8s.io.apimachinery.pkg.runtime.Unknown")
                .unwrap(),
        );
        envelope.set_field_by_name("typeMeta", Pb::Message(meta));
        envelope.set_field_by_name("raw", Pb::Bytes(request.encode_to_vec().into()));
        let mut wire = b"k8s\0".to_vec();
        wire.extend(envelope.encode_to_vec());
        let value = decode(&wire, "application/vnd.kubernetes.protobuf").unwrap();
        assert_eq!(value["kind"], "TokenRequest");
        assert_eq!(value["apiVersion"], "authentication.k8s.io/v1");
        assert_eq!(value["spec"]["expirationSeconds"], 600);
    }
    fn dynamic(name: &str) -> Option<DynamicMessage> {
        POOL.get_message_by_name(name).map(DynamicMessage::new)
    }
    #[test]
    /// # Panics
    /// Panics when a protobuf API version maps to the wrong descriptor group.
    fn protobuf_api_version_groups_include_node() {
        for (version, group) in [
            ("v1", Some("core")),
            ("rbac.authorization.k8s.io/v1", Some("rbac")),
            ("apps/v1", Some("apps")),
            ("discovery.k8s.io/v1", Some("discovery")),
            ("coordination.k8s.io/v1", Some("coordination")),
            ("authentication.k8s.io/v1", Some("authentication")),
            ("node.k8s.io/v1", Some("node")),
            ("batch/v1", Some("batch")),
            ("storage.k8s.io/v1", Some("storage")),
            ("networking.k8s.io/v1", Some("networking")),
            ("certificates.k8s.io/v1", Some("certificates")),
            ("policy/v1", Some("policy")),
            ("example.com/v1", None),
        ] {
            assert_eq!(group_for_version(version), group, "{version}");
        }
    }
    /// # Panics
    /// Panics when the pinned runtime protobuf descriptor is unavailable.
    fn envelope(api_version: &str, kind: &str, object: &DynamicMessage) -> Vec<u8> {
        let mut meta = dynamic("k8s.io.apimachinery.pkg.runtime.TypeMeta").expect("type meta");
        meta.set_field_by_name("apiVersion", Pb::String(api_version.into()));
        meta.set_field_by_name("kind", Pb::String(kind.into()));
        let mut envelope =
            dynamic("k8s.io.apimachinery.pkg.runtime.Unknown").expect("runtime envelope");
        envelope.set_field_by_name("typeMeta", Pb::Message(meta));
        envelope.set_field_by_name("raw", Pb::Bytes(object.encode_to_vec().into()));
        let mut wire = b"k8s\0".to_vec();
        wire.extend(envelope.encode_to_vec());
        wire
    }

    /// # Panics
    /// Panics when a grouped protobuf resource cannot be decoded.
    fn decode_grouped(api_version: &str, kind: &str, object: &DynamicMessage) -> Value {
        decode(
            &envelope(api_version, kind, object),
            "application/vnd.kubernetes.protobuf",
        )
        .expect("grouped resource decode")
    }

    #[test]
    /// # Panics
    /// Panics when batch or storage protobuf resources fail to round-trip.
    fn protobuf_batch_and_storage_resources_round_trip() {
        let mut job_spec = dynamic("k8s.io.api.batch.v1.JobSpec").expect("JobSpec descriptor");
        job_spec.set_field_by_name("parallelism", Pb::I32(2));
        let mut job = dynamic("k8s.io.api.batch.v1.Job").expect("Job descriptor");
        job.set_field_by_name("spec", Pb::Message(job_spec));
        let job = decode_grouped("batch/v1", "Job", &job);
        assert_eq!(job.pointer("/apiVersion"), Some(&json!("batch/v1")));
        assert_eq!(job.pointer("/kind"), Some(&json!("Job")));
        assert_eq!(job.pointer("/spec/parallelism"), Some(&json!(2)));

        let mut cron_spec = dynamic("k8s.io.api.batch.v1.CronJobSpec").expect("CronJobSpec");
        cron_spec.set_field_by_name("schedule", Pb::String("*/5 * * * *".into()));
        let mut cron = dynamic("k8s.io.api.batch.v1.CronJob").expect("CronJob descriptor");
        cron.set_field_by_name("spec", Pb::Message(cron_spec));
        let cron = decode_grouped("batch/v1", "CronJob", &cron);
        assert_eq!(cron.pointer("/apiVersion"), Some(&json!("batch/v1")));
        assert_eq!(cron.pointer("/kind"), Some(&json!("CronJob")));
        assert_eq!(cron.pointer("/spec/schedule"), Some(&json!("*/5 * * * *")));

        let mut class =
            dynamic("k8s.io.api.storage.v1.StorageClass").expect("StorageClass descriptor");
        class.set_field_by_name("provisioner", Pb::String("h3s.io/local-path".into()));
        let class = decode_grouped("storage.k8s.io/v1", "StorageClass", &class);
        assert_eq!(
            class.pointer("/apiVersion"),
            Some(&json!("storage.k8s.io/v1"))
        );
        assert_eq!(class.pointer("/kind"), Some(&json!("StorageClass")));
        assert_eq!(
            class.pointer("/provisioner"),
            Some(&json!("h3s.io/local-path"))
        );
    }

    /// # Panics
    /// Panics when the pinned PDB descriptor is unavailable.
    fn web_pdb_message() -> DynamicMessage {
        let mut amount = dynamic("k8s.io.apimachinery.pkg.util.intstr.IntOrString")
            .expect("IntOrString descriptor");
        amount.set_field_by_name("type", Pb::I64(1));
        amount.set_field_by_name("strVal", Pb::String("25%".into()));
        let mut spec =
            dynamic("k8s.io.api.policy.v1.PodDisruptionBudgetSpec").expect("PDB spec descriptor");
        spec.set_field_by_name("minAvailable", Pb::Message(amount));
        let mut metadata =
            dynamic("k8s.io.apimachinery.pkg.apis.meta.v1.ObjectMeta").expect("metadata");
        metadata.set_field_by_name("name", Pb::String("web-pdb".into()));
        let mut pdb = dynamic("k8s.io.api.policy.v1.PodDisruptionBudget").expect("PDB descriptor");
        pdb.set_field_by_name("metadata", Pb::Message(metadata));
        pdb.set_field_by_name("spec", Pb::Message(spec));
        pdb
    }

    #[test]
    /// # Panics
    /// Panics when a policy/v1 PodDisruptionBudget envelope fails to round-trip.
    fn protobuf_pod_disruption_budget_round_trip() {
        assert!(
            supported_message("PodDisruptionBudget", "policy/v1"),
            "policy/v1 PDB supported"
        );
        let value = decode_grouped("policy/v1", "PodDisruptionBudget", &web_pdb_message());
        assert_eq!(
            value.pointer("/apiVersion"),
            Some(&json!("policy/v1")),
            "apiVersion"
        );
        assert_eq!(
            value.pointer("/kind"),
            Some(&json!("PodDisruptionBudget")),
            "kind"
        );
        assert_eq!(
            value.pointer("/spec/minAvailable"),
            Some(&json!("25%")),
            "minAvailable"
        );
    }

    #[test]
    /// # Panics
    /// Panics when a policy/v1 PodDisruptionBudgetList fails to round-trip.
    fn protobuf_pod_disruption_budget_list_round_trip() {
        let mut list = dynamic("k8s.io.api.policy.v1.PodDisruptionBudgetList").expect("PDB list");
        list.set_field_by_name("items", Pb::List(vec![Pb::Message(web_pdb_message())]));
        let decoded = protobuf_payload(
            "k8s.io.api.policy.v1.PodDisruptionBudgetList",
            &list.encode_to_vec(),
        )
        .expect("PDB list decode");
        assert_eq!(
            decoded.pointer("/items/0/metadata/name"),
            Some(&json!("web-pdb")),
            "list item"
        );
        assert_eq!(
            decoded.pointer("/items/0/spec/minAvailable"),
            Some(&json!("25%")),
            "list item spec"
        );
    }

    #[test]
    /// # Panics
    /// Panics when a policy/v1 Eviction envelope fails to round-trip.
    fn protobuf_eviction_round_trip() {
        assert!(
            supported_message("Eviction", "policy/v1"),
            "policy/v1 Eviction supported"
        );
        let mut metadata =
            dynamic("k8s.io.apimachinery.pkg.apis.meta.v1.ObjectMeta").expect("metadata");
        metadata.set_field_by_name("name", Pb::String("web-0".into()));
        metadata.set_field_by_name("namespace", Pb::String("team-a".into()));
        let mut options =
            dynamic("k8s.io.apimachinery.pkg.apis.meta.v1.DeleteOptions").expect("options");
        options.set_field_by_name("gracePeriodSeconds", Pb::I64(30));
        let mut eviction = dynamic("k8s.io.api.policy.v1.Eviction").expect("Eviction descriptor");
        eviction.set_field_by_name("metadata", Pb::Message(metadata));
        eviction.set_field_by_name("deleteOptions", Pb::Message(options));
        let value = decode_grouped("policy/v1", "Eviction", &eviction);
        assert_eq!(
            value.pointer("/apiVersion"),
            Some(&json!("policy/v1")),
            "apiVersion"
        );
        assert_eq!(value.pointer("/kind"), Some(&json!("Eviction")), "kind");
        assert_eq!(
            value.pointer("/metadata/name"),
            Some(&json!("web-0")),
            "pod name"
        );
        assert_eq!(
            value.pointer("/deleteOptions/gracePeriodSeconds"),
            Some(&json!(30)),
            "grace period"
        );
    }

    #[test]
    /// # Panics
    /// Panics when a core/v1 Event protobuf envelope fails to round-trip.
    fn protobuf_event_round_trip() {
        let mut involved =
            dynamic("k8s.io.api.core.v1.ObjectReference").expect("ObjectReference descriptor");
        involved.set_field_by_name("kind", Pb::String("Pod".into()));
        involved.set_field_by_name("name", Pb::String("web".into()));
        involved.set_field_by_name("namespace", Pb::String("team-a".into()));
        involved.set_field_by_name("uid", Pb::String("uid-1".into()));
        let mut event = dynamic("k8s.io.api.core.v1.Event").expect("Event descriptor");
        event.set_field_by_name("involvedObject", Pb::Message(involved));
        event.set_field_by_name("reason", Pb::String("Scheduled".into()));
        event.set_field_by_name("type", Pb::String("Normal".into()));
        event.set_field_by_name("message", Pb::String("assigned".into()));
        let value = decode_grouped("v1", "Event", &event);
        assert_eq!(value.pointer("/apiVersion"), Some(&json!("v1")));
        assert_eq!(value.pointer("/kind"), Some(&json!("Event")));
        assert_eq!(value.pointer("/involvedObject/kind"), Some(&json!("Pod")));
        assert_eq!(value.pointer("/involvedObject/name"), Some(&json!("web")));
        assert_eq!(
            value.pointer("/involvedObject/namespace"),
            Some(&json!("team-a"))
        );
        assert_eq!(value.pointer("/involvedObject/uid"), Some(&json!("uid-1")));
        assert_eq!(value.pointer("/reason"), Some(&json!("Scheduled")));
        assert_eq!(value.pointer("/type"), Some(&json!("Normal")));
        assert_eq!(value.pointer("/message"), Some(&json!("assigned")));
    }

    #[test]
    /// # Panics
    /// Panics when a networking/v1 IngressClass envelope fails to round-trip.
    fn protobuf_ingressclass_round_trip() {
        let mut parameters = dynamic("k8s.io.api.networking.v1.IngressClassParametersReference")
            .expect("IngressClassParametersReference descriptor");
        parameters.set_field_by_name("kind", Pb::String("IngressParameters".into()));
        parameters.set_field_by_name("name", Pb::String("external-lb".into()));
        let mut spec = dynamic("k8s.io.api.networking.v1.IngressClassSpec")
            .expect("IngressClassSpec descriptor");
        spec.set_field_by_name("controller", Pb::String("k8s.io/ingress-nginx".into()));
        spec.set_field_by_name("parameters", Pb::Message(parameters));
        let mut class =
            dynamic("k8s.io.api.networking.v1.IngressClass").expect("IngressClass descriptor");
        class.set_field_by_name("spec", Pb::Message(spec));
        let value = decode_grouped("networking.k8s.io/v1", "IngressClass", &class);
        assert_eq!(
            value.pointer("/apiVersion"),
            Some(&json!("networking.k8s.io/v1")),
            "apiVersion"
        );
        assert_eq!(value.pointer("/kind"), Some(&json!("IngressClass")), "kind");
        assert_eq!(
            value.pointer("/spec/controller"),
            Some(&json!("k8s.io/ingress-nginx")),
            "controller"
        );
        assert_eq!(
            value.pointer("/spec/parameters/kind"),
            Some(&json!("IngressParameters")),
            "parameters kind"
        );
        assert_eq!(
            value.pointer("/spec/parameters/name"),
            Some(&json!("external-lb")),
            "parameters name"
        );
    }

    #[test]
    /// # Panics
    /// Panics when networking or certificate protobuf descriptors fail to round-trip.
    fn protobuf_networking_and_certificate_resources_round_trip() {
        let mut ingress_spec =
            dynamic("k8s.io.api.networking.v1.IngressSpec").expect("IngressSpec descriptor");
        ingress_spec.set_field_by_name("ingressClassName", Pb::String("traefik".into()));
        let mut ingress = dynamic("k8s.io.api.networking.v1.Ingress").expect("Ingress descriptor");
        ingress.set_field_by_name("spec", Pb::Message(ingress_spec));
        let ingress = decode_grouped("networking.k8s.io/v1", "Ingress", &ingress);
        assert_eq!(
            ingress.pointer("/apiVersion"),
            Some(&json!("networking.k8s.io/v1"))
        );
        assert_eq!(ingress.pointer("/kind"), Some(&json!("Ingress")));
        assert_eq!(
            ingress.pointer("/spec/ingressClassName"),
            Some(&json!("traefik"))
        );

        let mut policy =
            dynamic("k8s.io.api.networking.v1.NetworkPolicy").expect("NetworkPolicy descriptor");
        let policy_spec =
            dynamic("k8s.io.api.networking.v1.NetworkPolicySpec").expect("NetworkPolicySpec");
        policy.set_field_by_name("spec", Pb::Message(policy_spec));
        let policy = decode_grouped("networking.k8s.io/v1", "NetworkPolicy", &policy);
        assert_eq!(
            policy.pointer("/apiVersion"),
            Some(&json!("networking.k8s.io/v1"))
        );
        assert_eq!(policy.pointer("/kind"), Some(&json!("NetworkPolicy")));

        assert!(POOL
            .get_message_by_name("k8s.io.api.certificates.v1.CertificateSigningRequest")
            .is_some());
        assert_eq!(
            group_for_version("certificates.k8s.io/v1"),
            Some("certificates")
        );
        assert!(supported_message(
            "CertificateSigningRequest",
            "certificates.k8s.io/v1"
        ));
    }

    #[test]
    /// # Panics
    /// Panics when a core/v1 PodTemplate protobuf envelope fails to round-trip.
    fn protobuf_podtemplate_round_trip() {
        let mut labels = DynamicMessage::new(
            POOL.get_message_by_name("k8s.io.apimachinery.pkg.apis.meta.v1.ObjectMeta")
                .expect("ObjectMeta descriptor"),
        );
        labels.set_field_by_name("name", Pb::String("tmpl".into()));
        let mut template =
            dynamic("k8s.io.api.core.v1.PodTemplateSpec").expect("PodTemplateSpec descriptor");
        template.set_field_by_name("metadata", Pb::Message(labels));
        let mut podtemplate =
            dynamic("k8s.io.api.core.v1.PodTemplate").expect("PodTemplate descriptor");
        podtemplate.set_field_by_name("template", Pb::Message(template));
        let value = decode_grouped("v1", "PodTemplate", &podtemplate);
        assert_eq!(
            value.pointer("/apiVersion"),
            Some(&json!("v1")),
            "apiVersion"
        );
        assert_eq!(value.pointer("/kind"), Some(&json!("PodTemplate")), "kind");
        assert_eq!(
            value.pointer("/template/metadata/name"),
            Some(&json!("tmpl")),
            "template name"
        );
    }

    #[test]
    /// # Panics
    /// Panics when unsupported protobuf groups or unregistered kinds are accepted.
    fn protobuf_rejects_unsupported_groups_and_unregistered_kinds() {
        let object = dynamic("k8s.io.api.core.v1.ConfigMap").expect("ConfigMap descriptor");
        let unsupported_group = decode(
            &envelope("example.com/v1", "ConfigMap", &object),
            "application/vnd.kubernetes.protobuf",
        )
        .expect_err("unsupported group rejected");
        assert_eq!(unsupported_group.code, 400);
        assert_eq!(
            unsupported_group.message,
            "unsupported protobuf API version"
        );
        let range = dynamic("k8s.io.api.core.v1.LimitRange").expect("LimitRange descriptor");
        let unregistered = decode(
            &envelope("v1", "LimitRange", &range),
            "application/vnd.kubernetes.protobuf",
        )
        .expect_err("unregistered LimitRange kind rejected");
        assert_eq!(unregistered.code, 400);
        assert_eq!(unregistered.message, "unsupported protobuf kind");
    }

    #[test]
    /// # Panics
    /// Panics when a RuntimeClass protobuf envelope does not decode via node/v1.
    fn protobuf_runtimeclass_decodes_through_node_group() {
        let mut metadata = dynamic("k8s.io.apimachinery.pkg.apis.meta.v1.ObjectMeta").unwrap();
        metadata.set_field_by_name("name", Pb::String("kata-clh".into()));
        let mut object = dynamic("k8s.io.api.node.v1.RuntimeClass").unwrap();
        object.set_field_by_name("handler", Pb::String("kata-clh".into()));
        object.set_field_by_name("metadata", Pb::Message(metadata));
        let mut meta = dynamic("k8s.io.apimachinery.pkg.runtime.TypeMeta").unwrap();
        meta.set_field_by_name("apiVersion", Pb::String("node.k8s.io/v1".into()));
        meta.set_field_by_name("kind", Pb::String("RuntimeClass".into()));
        let mut envelope = dynamic("k8s.io.apimachinery.pkg.runtime.Unknown").unwrap();
        envelope.set_field_by_name("typeMeta", Pb::Message(meta));
        envelope.set_field_by_name("raw", Pb::Bytes(object.encode_to_vec().into()));
        let mut wire = b"k8s\0".to_vec();
        wire.extend(envelope.encode_to_vec());
        let value = decode(&wire, "application/vnd.kubernetes.protobuf").unwrap();
        assert_eq!(
            value.get("apiVersion").and_then(Value::as_str),
            Some("node.k8s.io/v1")
        );
        assert_eq!(
            value.get("kind").and_then(Value::as_str),
            Some("RuntimeClass")
        );
        assert_eq!(
            value.get("handler").and_then(Value::as_str),
            Some("kata-clh")
        );
        assert_eq!(
            value
                .get("metadata")
                .and_then(|v| v.get("name"))
                .and_then(Value::as_str),
            Some("kata-clh")
        );
    }
    /// # Panics
    /// Panics when scalar/list/map protobuf values do not convert deterministically.
    #[test]
    fn protobuf_scalars_lists_and_sorted_maps_convert() {
        let mut map = std::collections::HashMap::new();
        map.insert(MapKey::String("b".into()), Pb::I64(2));
        map.insert(MapKey::String("a".into()), Pb::Bool(true));
        assert_eq!(
            to_json(&Pb::Map(map), 0, &mut 100).unwrap(),
            json!({"a":true,"b":2})
        );
        let mut numeric = std::collections::HashMap::new();
        numeric.insert(MapKey::Bool(true), Pb::F32(1.5));
        numeric.insert(MapKey::I32(-2), Pb::String("x".into()));
        numeric.insert(
            MapKey::I64(3),
            Pb::Bytes(
                base64::engine::general_purpose::STANDARD
                    .encode(b"y")
                    .into(),
            ),
        );
        numeric.insert(MapKey::U32(4), Pb::EnumNumber(7));
        numeric.insert(MapKey::U64(5), Pb::F64(2.5));
        assert_eq!(numeric_map_key(&MapKey::I32(-2)), "-2");
        assert_eq!(numeric_map_key(&MapKey::I64(3)), "3");
        assert_eq!(numeric_map_key(&MapKey::U32(4)), "4");
        assert_eq!(numeric_map_key(&MapKey::U64(5)), "5");
        assert_eq!(numeric_map_key(&MapKey::Bool(false)), "");
        assert!(to_json(&Pb::Map(numeric), 0, &mut 100).is_ok());
        assert_eq!(
            to_json(&Pb::Bool(false), 0, &mut 100).unwrap(),
            json!(false)
        );
        assert_eq!(to_json(&Pb::I32(-1), 0, &mut 100).unwrap(), json!(-1));
        assert_eq!(to_json(&Pb::U32(2), 0, &mut 100).unwrap(), json!(2));
        assert_eq!(to_json(&Pb::U64(3), 0, &mut 100).unwrap(), json!(3));
        assert_eq!(to_json(&Pb::F64(2.5), 0, &mut 100).unwrap(), json!(2.5));
        assert_eq!(
            to_json(&Pb::String("s".into()), 0, &mut 100).unwrap(),
            json!("s")
        );
        assert_eq!(
            to_json(&Pb::Bytes(b"y".to_vec().into()), 0, &mut 100).unwrap(),
            json!("eQ==")
        );
        assert_eq!(
            to_json(
                &Pb::List(vec![Pb::Bool(true), Pb::String("x".into())]),
                0,
                &mut 100
            )
            .unwrap(),
            json!([true, "x"])
        );
        assert!(check_budget(65, &mut 10).is_err());
        let mut zero = 0;
        assert!(check_budget(0, &mut zero).is_err());
        assert!(check_budget(0, &mut 1).is_ok());
        assert_eq!(float_json(&Pb::Bool(false)), Value::Null);
        assert_eq!(small_integer_json(&Pb::I64(1)), None);
        assert_eq!(big_integer_json(&Pb::Bool(false)), None);
        assert_eq!(text_json(&Pb::Bool(false)), None);
    }

    /// # Panics
    /// Panics when special protobuf message kinds are mistranslated.
    #[test]
    fn protobuf_special_messages_and_payload_errors_cover_boundaries() {
        let time_desc = dynamic("k8s.io.apimachinery.pkg.apis.meta.v1.Time").unwrap();
        assert_eq!(time_json(&time_desc).unwrap(), Value::Null);
        let mut time = time_desc;
        time.set_field_by_name("seconds", Pb::I64(1));
        time.set_field_by_name("nanos", Pb::I32(500));
        assert_eq!(
            time_json(&time).unwrap(),
            json!("1970-01-01T00:00:01.0000005Z")
        );
        assert_eq!(timestamp_seconds(&time).unwrap(), 1);
        assert_eq!(timestamp_nanos(&time).unwrap(), 500);
        let mut bad_time = time.clone();
        bad_time.set_field_by_name("nanos", Pb::I32(-1));
        assert!(time_json(&bad_time).is_err());
        let mut quantity = dynamic("k8s.io.apimachinery.pkg.api.resource.Quantity").unwrap();
        quantity.set_field_by_name("string", Pb::String("1Gi".into()));
        assert_eq!(message_json(&quantity, 0, &mut 100).unwrap(), json!("1Gi"));
        let mut intstr = dynamic("k8s.io.apimachinery.pkg.util.intstr.IntOrString").unwrap();
        intstr.set_field_by_name("type", Pb::I64(0));
        intstr.set_field_by_name("intVal", Pb::I32(3));
        assert_eq!(message_json(&intstr, 0, &mut 100).unwrap(), json!(3));
        intstr.set_field_by_name("type", Pb::I64(1));
        intstr.set_field_by_name("strVal", Pb::String("seven".into()));
        assert_eq!(message_json(&intstr, 0, &mut 100).unwrap(), json!("seven"));
        intstr.set_field_by_name("type", Pb::I64(2));
        assert!(message_json(&intstr, 0, &mut 100).is_err());
        let mut fields = dynamic("k8s.io.apimachinery.pkg.apis.meta.v1.FieldsV1").unwrap();
        fields.set_field_by_name("Raw", Pb::Bytes(b"{\"f:data\":{}}".to_vec().into()));
        assert_eq!(fields_json(&fields).unwrap(), json!({"f:data":{}}));
        assert!(message_json(&fields, 0, &mut 100).is_ok());
        let mut raw = dynamic("k8s.io.apimachinery.pkg.runtime.RawExtension").unwrap();
        raw.set_field_by_name("raw", Pb::Bytes(b"{\"x\":1}".to_vec().into()));
        assert_eq!(raw_extension_json(&raw).unwrap(), json!({"x":1}));
        assert!(message_json(&raw, 0, &mut 100).is_ok());
        let mut namespace = dynamic("k8s.io.api.core.v1.Namespace").unwrap();
        namespace.set_field_by_name(
            "metadata",
            Pb::Message(dynamic("k8s.io.apimachinery.pkg.apis.meta.v1.ObjectMeta").unwrap()),
        );
        assert!(to_json(&Pb::Message(namespace.clone()), 0, &mut 100).is_ok());
        assert!(decode_payload("text/plain", "k8s.io.api.core.v1.Namespace", b"").is_err());
        assert!(decode_payload("application/json", "k8s.io.api.core.v1.Namespace", b"{}").is_ok());
        assert!(decode_payload("", "k8s.io.api.core.v1.Namespace", b"bad").is_err());
        assert!(decode(b"", "application/json").unwrap().is_object());
        assert!(decode(b"{}", "application/json").is_ok());
        assert!(decode(b"{}", "text/plain").is_err());
        assert!(decode(b"bad", "application/vnd.kubernetes.protobuf").is_err());
        let mut meta = dynamic("k8s.io.apimachinery.pkg.runtime.TypeMeta").unwrap();
        meta.set_field_by_name("apiVersion", Pb::String("example.com/v1".into()));
        meta.set_field_by_name("kind", Pb::String("Thing".into()));
        let mut envelope = dynamic("k8s.io.apimachinery.pkg.runtime.Unknown").unwrap();
        envelope.set_field_by_name("typeMeta", Pb::Message(meta.clone()));
        envelope.set_field_by_name("raw", Pb::Bytes(Vec::new().into()));
        let mut framed = b"k8s\0".to_vec();
        framed.extend(envelope.encode_to_vec());
        assert!(decode(&framed, "application/vnd.kubernetes.protobuf").is_err());
        meta.set_field_by_name("apiVersion", Pb::String("v1".into()));
        envelope.set_field_by_name("typeMeta", Pb::Message(meta));
        envelope.set_field_by_name("raw", Pb::Bytes(namespace.encode_to_vec().into()));
        envelope.set_field_by_name("contentEncoding", Pb::String("gzip".into()));
        let mut encoded = b"k8s\0".to_vec();
        encoded.extend(envelope.encode_to_vec());
        assert!(decode(&encoded, "application/vnd.kubernetes.protobuf").is_err());
        let mut no_meta = dynamic("k8s.io.apimachinery.pkg.runtime.Unknown").unwrap();
        no_meta.set_field_by_name("raw", Pb::Bytes(Vec::new().into()));
        let mut missing = b"k8s\0".to_vec();
        missing.extend(no_meta.encode_to_vec());
        assert!(decode(&missing, "application/vnd.kubernetes.protobuf").is_err());
    }
    /// # Panics
    /// Panics when extension dispatch or protobuf metadata validation accepts bad input.
    #[test]
    fn protobuf_extensions_and_metadata_errors_cover_boundaries() {
        let mut fields = dynamic("k8s.io.apimachinery.pkg.apis.meta.v1.FieldsV1").unwrap();
        fields.set_field_by_name("Raw", Pb::Bytes(b"{\"f:x\":{}}".to_vec().into()));
        assert_eq!(
            extension_json("k8s.io.apimachinery.pkg.apis.meta.v1.FieldsV1", &fields).unwrap(),
            json!({"f:x":{}})
        );
        let mut raw = dynamic("k8s.io.apimachinery.pkg.runtime.RawExtension").unwrap();
        raw.set_field_by_name("raw", Pb::Bytes(b"{\"y\":2}".to_vec().into()));
        assert_eq!(
            extension_json("k8s.io.apimachinery.pkg.runtime.RawExtension", &raw).unwrap(),
            json!({"y":2})
        );
        let mut time = dynamic("k8s.io.apimachinery.pkg.apis.meta.v1.Time").unwrap();
        time.set_field_by_name("seconds", Pb::I64(5));
        assert_eq!(timestamp_seconds(&time).unwrap(), 5);
        assert!(ensure_object(&json!([])).is_err());
        assert!(ensure_object(&json!({})).is_ok());
        assert!(message_name("Thing", "v1").is_err());
        assert!(message_name("Thing", "example.com/v1").is_err());
        assert!(message_name("DeleteOptions", "v1")
            .unwrap()
            .ends_with("DeleteOptions"));
        let namespace = dynamic("k8s.io.api.core.v1.Namespace").unwrap();
        assert!(
            other_message_json("k8s.io.api.core.v1.Namespace", &namespace, 0, &mut 100).is_ok()
        );
    }
    /// # Panics
    /// Panics when DeleteOptions version gating rejects supported or accepts unsupported versions.
    #[test]
    fn delete_options_accepts_empty_meta_and_supported_api_versions() {
        for version in [
            "",
            "v1",
            "meta.k8s.io/v1",
            "batch/v1",
            "coordination.k8s.io/v1",
            "networking.k8s.io/v1",
        ] {
            assert_eq!(
                message_name("DeleteOptions", version).unwrap(),
                "k8s.io.apimachinery.pkg.apis.meta.v1.DeleteOptions",
                "supported DeleteOptions version {version:?}"
            );
        }
        for version in ["example.com/v1", "bogus/v1"] {
            assert!(
                message_name("DeleteOptions", version).is_err(),
                "unsupported DeleteOptions version {version:?}"
            );
        }
        assert!(
            message_name("Other", "v1").is_err(),
            "only DeleteOptions bypasses regular kind gating"
        );
    }

    /// # Panics
    /// Panics when budget accounting or depth guards allow over-limit nested values.
    #[test]
    fn protobuf_budget_depth_and_float_cover_limits() {
        let mut budget = 5;
        assert!(check_budget(2, &mut budget).is_ok());
        assert_eq!(budget, 4);
        let mut budget = 100;
        let nested = Pb::List(vec![Pb::List(vec![])]);
        assert!(to_json(&nested, 64, &mut budget).is_err());
        let mut budget = 100;
        let mut entries = std::collections::HashMap::new();
        entries.insert(MapKey::String("a".into()), Pb::List(vec![]));
        assert!(to_json(&Pb::Map(entries), 64, &mut budget).is_err());
        assert_eq!(float_json(&Pb::F32(1.5)), json!(1.5));
        let mut intstr = dynamic("k8s.io.apimachinery.pkg.util.intstr.IntOrString").unwrap();
        intstr.set_field_by_name("type", Pb::I64(0));
        intstr.set_field_by_name("intVal", Pb::I32(1));
        assert!(int_or_string_json(&intstr, 64, &mut 100).is_err());
        let mut namespace = dynamic("k8s.io.api.core.v1.Namespace").unwrap();
        namespace.set_field_by_name(
            "metadata",
            Pb::Message(dynamic("k8s.io.apimachinery.pkg.apis.meta.v1.ObjectMeta").unwrap()),
        );
        assert!(object_json(&namespace, 64, &mut 100).is_err());
    }

    /// # Panics
    /// Panics when encoded envelopes or timestamps with one field are misread.
    #[test]
    fn protobuf_envelope_and_timestamp_presence_cover_edges() {
        let mut envelope = dynamic("k8s.io.apimachinery.pkg.runtime.Unknown").unwrap();
        envelope.set_field_by_name("contentEncoding", Pb::String("gzip".into()));
        assert!(ensure_unencoded(&envelope).is_err());
        envelope.set_field_by_name("contentEncoding", Pb::String(String::new()));
        assert!(ensure_unencoded(&envelope).is_ok());
        let mut seconds = dynamic("k8s.io.apimachinery.pkg.apis.meta.v1.Time").unwrap();
        seconds.set_field_by_name("seconds", Pb::I64(2));
        assert!(time_json(&seconds).unwrap().is_string());
        let mut nanos = dynamic("k8s.io.apimachinery.pkg.apis.meta.v1.Time").unwrap();
        nanos.set_field_by_name("nanos", Pb::I32(500));
        assert!(time_json(&nanos).unwrap().is_string());
    }
    /// # Panics
    /// Panics when protobuf enum numbers are not converted as small integers.
    #[test]
    fn protobuf_enum_numbers_convert_as_small_integers() {
        assert_eq!(small_integer_json(&Pb::EnumNumber(7)), Some(json!(7)));
        assert_eq!(
            to_json(&Pb::EnumNumber(-2), 0, &mut 100).unwrap(),
            json!(-2)
        );
    }

    /// # Panics
    /// Panics when the pinned probe message descriptors are missing.
    fn probe_container() -> DynamicMessage {
        let mut context = dynamic("k8s.io.api.core.v1.SecurityContext").unwrap();
        context.set_field_by_name("allowPrivilegeEscalation", Pb::Bool(false));
        context.set_field_by_name("readOnlyRootFilesystem", Pb::Bool(true));
        context.set_field_by_name("runAsNonRoot", Pb::Bool(true));
        let mut container = dynamic("k8s.io.api.core.v1.Container").unwrap();
        container.set_field_by_name("name", Pb::String("web".into()));
        container.set_field_by_name("image", Pb::String("example.invalid/web:v1".into()));
        container.set_field_by_name("stdin", Pb::Bool(false));
        container.set_field_by_name("stdinOnce", Pb::Bool(false));
        container.set_field_by_name("tty", Pb::Bool(false));
        container.set_field_by_name("securityContext", Pb::Message(context));
        container
    }

    /// # Panics
    /// Panics when the pinned probe volume descriptors are missing.
    fn probe_volume() -> DynamicMessage {
        let mut volume_source = dynamic("k8s.io.api.core.v1.VolumeSource").unwrap();
        volume_source.set_field_by_name(
            "emptyDir",
            Pb::Message(dynamic("k8s.io.api.core.v1.EmptyDirVolumeSource").unwrap()),
        );
        let mut volume = dynamic("k8s.io.api.core.v1.Volume").unwrap();
        volume.set_field_by_name("name", Pb::String("scratch".into()));
        volume.set_field_by_name("volumeSource", Pb::Message(volume_source));
        volume
    }

    /// # Panics
    /// Panics when the pinned probe PodSpec descriptor is missing.
    fn probe_spec() -> DynamicMessage {
        let mut spec = dynamic("k8s.io.api.core.v1.PodSpec").unwrap();
        spec.set_field_by_name("subdomain", Pb::String(String::new()));
        spec.set_field_by_name("hostNetwork", Pb::Bool(false));
        spec.set_field_by_name("hostPID", Pb::Bool(false));
        spec.set_field_by_name("hostIPC", Pb::Bool(false));
        spec.set_field_by_name("automountServiceAccountToken", Pb::Bool(false));
        spec.set_field_by_name("containers", Pb::List(vec![Pb::Message(probe_container())]));
        spec.set_field_by_name("volumes", Pb::List(vec![Pb::Message(probe_volume())]));
        spec
    }

    /// # Panics
    /// Panics when zero-default omission predicates differ from the contract.
    #[test]
    fn protobuf_zero_default_predicate_omits_expected_fields() {
        assert!(omit_proto_zero_field(
            "subdomain",
            &Pb::String(String::new())
        ));
        assert!(!omit_proto_zero_field(
            "subdomain",
            &Pb::String("web".into())
        ));
        for name in [
            "hostNetwork",
            "hostPID",
            "hostIPC",
            "stdin",
            "stdinOnce",
            "tty",
        ] {
            assert!(
                omit_proto_zero_field(name, &Pb::Bool(false)),
                "{name} false omitted"
            );
            assert!(
                !omit_proto_zero_field(name, &Pb::Bool(true)),
                "{name} true preserved"
            );
        }
        assert!(!omit_proto_zero_field(
            "allowPrivilegeEscalation",
            &Pb::Bool(false)
        ));
        assert!(!omit_proto_zero_field("hostNetwork", &Pb::I64(0)));
    }

    /// # Panics
    /// Panics when pinned protobuf descriptor lookups or JSON assertions fail.
    #[test]
    fn protobuf_zero_default_pod_preserves_pointer_and_message_fields() {
        let mut pod = dynamic("k8s.io.api.core.v1.Pod").unwrap();
        pod.set_field_by_name("spec", Pb::Message(probe_spec()));
        let value = message_json(&pod, 0, &mut 1_000).unwrap();
        for pointer in [
            "/spec/subdomain",
            "/spec/hostNetwork",
            "/spec/hostPID",
            "/spec/hostIPC",
            "/spec/containers/0/stdin",
            "/spec/containers/0/stdinOnce",
            "/spec/containers/0/tty",
        ] {
            assert!(value.pointer(pointer).is_none(), "{pointer} omitted");
        }
        for (pointer, expected) in [
            ("/spec/automountServiceAccountToken", json!(false)),
            (
                "/spec/containers/0/securityContext/allowPrivilegeEscalation",
                json!(false),
            ),
            (
                "/spec/containers/0/securityContext/readOnlyRootFilesystem",
                json!(true),
            ),
            (
                "/spec/containers/0/securityContext/runAsNonRoot",
                json!(true),
            ),
            ("/spec/volumes/0/volumeSource/emptyDir", json!({})),
        ] {
            assert_eq!(
                value.pointer(pointer),
                Some(&expected),
                "{pointer} preserved"
            );
        }
    }

    /// # Panics
    /// Panics when non-pointer true booleans are not retained in Pod JSON.
    #[test]
    fn protobuf_non_pointer_bool_true_is_retained() {
        for field in ["hostNetwork", "hostPID", "hostIPC"] {
            let mut spec = probe_spec();
            spec.set_field_by_name(field, Pb::Bool(true));
            let mut pod = dynamic("k8s.io.api.core.v1.Pod").unwrap();
            pod.set_field_by_name("spec", Pb::Message(spec));
            let rendered = message_json(&pod, 0, &mut 1_000).unwrap();
            let pointer = format!("/spec/{field}");
            assert_eq!(
                rendered.pointer(&pointer),
                Some(&json!(true)),
                "{field} true retained"
            );
        }
    }

    /// # Panics
    /// Panics when ConfigMap protobuf map conversion or assertions fail.
    #[test]
    fn protobuf_configmap_empty_map_values_are_preserved() {
        let mut data = std::collections::HashMap::new();
        data.insert(MapKey::String("empty".into()), Pb::String(String::new()));
        data.insert(MapKey::String("set".into()), Pb::String("value".into()));
        let mut metadata = dynamic("k8s.io.apimachinery.pkg.apis.meta.v1.ObjectMeta").unwrap();
        metadata.set_field_by_name("name", Pb::String("cm".into()));
        let mut config_map = dynamic("k8s.io.api.core.v1.ConfigMap").unwrap();
        config_map.set_field_by_name("metadata", Pb::Message(metadata));
        config_map.set_field_by_name("data", Pb::Map(data));
        let value = message_json(&config_map, 0, &mut 1_000).unwrap();
        assert_eq!(
            value.pointer("/data/empty"),
            Some(&json!("")),
            "empty ConfigMap data value preserved"
        );
        assert_eq!(
            value.pointer("/data/set"),
            Some(&json!("value")),
            "non-empty ConfigMap data value preserved"
        );
    }

    #[test]
    /// # Panics
    /// Panics when LocalSubjectAccessReview is missing from protobuf decoding.
    fn protobuf_local_subject_access_review_is_supported() {
        assert!(supported_message(
            "LocalSubjectAccessReview",
            "authorization.k8s.io/v1"
        ));
        let message = dynamic("k8s.io.api.authorization.v1.LocalSubjectAccessReview")
            .expect("LocalSubjectAccessReview descriptor");
        let value = decode_grouped(
            "authorization.k8s.io/v1",
            "LocalSubjectAccessReview",
            &message,
        );
        assert_eq!(
            value.pointer("/kind"),
            Some(&json!("LocalSubjectAccessReview"))
        );
    }

    #[test]
    /// # Panics
    /// Panics when events.k8s.io/v1 Event protobuf support or mapping regresses.
    fn protobuf_events_v1_event_maps_and_round_trips() {
        assert_eq!(
            group_for_version("events.k8s.io/v1"),
            Some("events"),
            "events.k8s.io protobuf group"
        );
        assert!(
            supported_message("Event", "events.k8s.io/v1"),
            "events.k8s.io/v1 Event supported"
        );
        let mut event = dynamic("k8s.io.api.events.v1.Event").expect("events Event descriptor");
        event.set_field_by_name("note", Pb::String("observed".into()));
        let value = decode_grouped("events.k8s.io/v1", "Event", &event);
        assert_eq!(
            value.pointer("/apiVersion"),
            Some(&json!("events.k8s.io/v1")),
            "decoded apiVersion"
        );
        assert_eq!(
            value.pointer("/kind"),
            Some(&json!("Event")),
            "decoded kind"
        );
        assert_eq!(
            value.pointer("/note"),
            Some(&json!("observed")),
            "decoded note"
        );
    }
}
