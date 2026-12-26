//! Bounded RFC 6902 / RFC 7396 transformations before the ordinary write path.
use super::{resources::Resource, Failure, Result};
use serde_json::Value;
mod strategic;

const MAX_OBJECT_BYTES: usize = 2 * 1024 * 1024;
const MAX_JSON_PATCH_OPS: usize = 256;

/// # Errors
/// Returns an error when the patch body is invalid or exceeds size limits.
fn apply_strategic_patch(resource: Resource, object: Value, bytes: &[u8]) -> Result<Value> {
    let merged = strategic::apply(resource, object, serde_json::from_slice(bytes)?)?;
    check_size(&merged)?;
    Ok(merged)
}

/// # Errors
/// Returns an error when the merge patch JSON is invalid or exceeds size limits.
fn apply_merge_patch(mut object: Value, bytes: &[u8]) -> Result<Value> {
    let patch: Value = serde_json::from_slice(bytes)?;
    json_patch::merge(&mut object, &patch);
    check_size(&object)?;
    Ok(object)
}

/// # Errors
/// Returns 422 when an operation fails or 413 when the intermediate object exceeds 2 MiB.
fn apply_json_op(object: &mut Value, operation: &json_patch::PatchOperation) -> Result<()> {
    json_patch::patch(object, std::slice::from_ref(operation)).map_err(|error| {
        Failure::new(
            422,
            "Invalid",
            format!("JSON patch operation failed: {error}"),
        )
    })?;
    check_size(object)
}

/// # Errors
/// Returns an error when JSON patch decoding fails, exceeds 256 ops, fails to apply, or exceeds 2 MiB.
fn apply_json_patch(mut object: Value, bytes: &[u8]) -> Result<Value> {
    let patch: json_patch::Patch = serde_json::from_slice(bytes)?;
    if patch.0.len() > MAX_JSON_PATCH_OPS {
        return Err(Failure::new(
            413,
            "RequestEntityTooLarge",
            "JSON patch exceeds 256 operations",
        ));
    }
    // A series of copy operations can grow far beyond the input size.
    // Bound every intermediate value, not just the final object. Changes
    // remain local until all operations and API validation succeed.
    for operation in &patch.0 {
        apply_json_op(&mut object, operation)?;
    }
    Ok(object)
}

fn patch_media_type(content_type: &str) -> &str {
    content_type.split(';').next().unwrap_or("").trim()
}

/// # Errors
/// Returns an error when the operation or validation fails.
pub(crate) fn apply(
    resource: Resource,
    object: Value,
    bytes: &[u8],
    content_type: &str,
) -> Result<Value> {
    match patch_media_type(content_type) {
        "application/strategic-merge-patch+json" => apply_strategic_patch(resource, object, bytes),
        "application/merge-patch+json" => apply_merge_patch(object, bytes),
        "application/json-patch+json" => apply_json_patch(object, bytes),
        // Server-side apply is its own verb, handled before this codec table
        // (see `apply`), never a fourth merge patch.
        "application/apply-patch+json" | "application/apply-patch+yaml" => Err(Failure::new(
            400,
            "BadRequest",
            "server-side apply reaches the apply path, not this codec",
        )),
        _ => Err(Failure::new(
            415,
            "UnsupportedMediaType",
            "supported patch types: application/json-patch+json, application/merge-patch+json, application/strategic-merge-patch+json",
        )),
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
pub(crate) fn check_size(value: &Value) -> Result<()> {
    // The patched object can exceed the request-body limit even for small input.
    if serde_json::to_vec(value)?.len() > MAX_OBJECT_BYTES {
        return Err(Failure::new(
            413,
            "RequestEntityTooLarge",
            "resulting object exceeds 2 MiB",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resources::RESOURCES;
    use serde_json::json;

    fn test_pod() -> Option<Resource> {
        RESOURCES.iter().copied().find(|r| r.kind == "Pod")
    }

    /// # Panics
    /// Panics if oversized JSON patch or apply media types are accepted.
    #[test]
    fn patch_rejects_oversized_json_patch_and_apply_content_types() {
        let pod = test_pod();
        assert!(pod.is_some(), "Pod resource must exist");
        let Some(pod) = pod else { return };
        let base = json!({"metadata": {"name": "demo"}});
        let ops: Vec<_> = (0..257)
            .map(|i| json!({"op": "add", "path": format!("/metadata/labels/k{i}"), "value": "v"}))
            .collect();
        let body = serde_json::to_vec(&ops).unwrap_or_default();
        assert_eq!(
            apply(pod, base.clone(), &body, "application/json-patch+json")
                .err()
                .map(|f| f.code),
            Some(413),
            "257 ops rejected"
        );
        for ct in [
            "application/apply-patch+json",
            "application/apply-patch+yaml",
        ] {
            assert_eq!(
                apply(pod, base.clone(), b"{}", ct).err().map(|f| f.code),
                Some(400),
                "apply rejected for {ct}"
            );
        }
    }

    /// # Panics
    /// Panics if unsupported media type or size limit differs.
    #[test]
    fn patch_checks_media_type_and_size() {
        let pod = test_pod();
        assert!(pod.is_some(), "Pod resource must exist");
        let Some(pod) = pod else { return };
        let base = json!({"metadata": {"name": "demo"}});
        assert_eq!(
            apply(pod, base, b"{}", "text/plain").err().map(|f| f.code),
            Some(415),
            "text/plain rejected"
        );
        let huge = json!({"data": "x".repeat(MAX_OBJECT_BYTES + 1)});
        assert_eq!(
            check_size(&huge).err().map(|f| f.code),
            Some(413),
            "size > 2 MiB rejected"
        );
    }

    /// # Panics
    /// Panics if merge, strategic, or JSON patch codecs fail to apply.
    #[test]
    fn patch_applies_merge_strategic_and_json_codecs() {
        let pod = test_pod();
        assert!(pod.is_some(), "Pod resource must exist");
        let Some(pod) = pod else { return };
        let base = json!({"metadata": {"name": "demo"}});
        let label = |v: Result<Value>, k: &str| {
            v.ok().and_then(|o| {
                o.get("metadata")
                    .and_then(|m| m.get("labels"))
                    .and_then(|l| l.get(k))
                    .cloned()
            })
        };
        let mp = apply(
            pod,
            base.clone(),
            br#"{"metadata":{"labels":{"a":"b"}}}"#,
            "application/merge-patch+json; charset=utf-8",
        );
        assert_eq!(label(mp, "a"), Some(json!("b")), "merge patch sets label");
        let smp = apply(
            pod,
            base.clone(),
            br#"{"metadata":{"labels":{"s":"v"}}}"#,
            "application/strategic-merge-patch+json",
        );
        assert_eq!(
            label(smp, "s"),
            Some(json!("v")),
            "strategic merge sets label"
        );
        let jp = apply(
            pod,
            base,
            br#"[{"op":"add","path":"/metadata/labels","value":{"j":"1"}}]"#,
            "application/json-patch+json",
        );
        assert_eq!(label(jp, "j"), Some(json!("1")), "json patch sets label");
    }

    /// # Panics
    /// Panics if exactly 256 JSON patch ops are rejected.
    #[test]
    fn json_patch_accepts_exact_256_ops() {
        let pod = test_pod();
        assert!(pod.is_some(), "Pod resource must exist");
        let Some(pod) = pod else { return };
        let base = json!({"metadata": {"name": "demo", "labels": {}}});
        let ops: Vec<_> = (0..256)
            .map(|i| json!({"op": "add", "path": format!("/metadata/labels/k{i}"), "value": "v"}))
            .collect();
        let body = serde_json::to_vec(&ops).unwrap_or_default();
        let out = apply(pod, base, &body, "application/json-patch+json");
        assert_eq!(
            out.ok().and_then(|v| v
                .get("metadata")
                .and_then(|m| m.get("labels"))
                .and_then(|l| l.get("k255"))
                .cloned()),
            Some(json!("v")),
            "256 ops accepted"
        );
    }
}
