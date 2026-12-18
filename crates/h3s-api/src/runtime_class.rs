//! Optional `spec.runtimeClassName` validation shared by Pod admission and the
//! native runtime profile.
use crate::pod_profile::{Result, Unsupported};
use serde_json::Value;

/// Returns the optional RuntimeClass name when it is a non-empty DNS-1123
/// subdomain; absent and null values mean the legacy default runtime.
///
/// # Errors
/// Rejects non-string, empty, or invalid DNS-1123 subdomain values.
pub fn name(spec: &Value) -> Result<Option<&str>> {
    let value = &spec["runtimeClassName"];
    if value.is_null() {
        return Ok(None);
    }
    let name = value
        .as_str()
        .filter(|name| crate::valid_node_name(name))
        .ok_or(Unsupported(
            "runtimeClassName must be a non-empty DNS-1123 subdomain",
        ))?;
    Ok(Some(name))
}

/// Removes `runtimeClassName` from a probe spec the generated profile reads.
pub fn strip(probe: &mut Value) {
    if let Some(map) = probe.as_object_mut() {
        map.remove("runtimeClassName");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    /// # Panics
    /// Panics when optional runtimeClassName acceptance or rejection is wrong.
    fn runtime_class_name_requires_non_empty_dns_subdomain() {
        assert_eq!(name(&json!({})).unwrap(), None);
        assert_eq!(name(&json!({"runtimeClassName": null})).unwrap(), None);
        assert_eq!(
            name(&json!({"runtimeClassName": "kata-clh"})).unwrap(),
            Some("kata-clh")
        );
        assert_eq!(
            name(&json!({"runtimeClassName": "a.b-c"})).unwrap(),
            Some("a.b-c")
        );
        for invalid in [
            json!(""),
            json!(1),
            json!(null),
            json!(["kata-clh"]),
            json!({"name": "kata-clh"}),
            json!("Upper"),
            json!("bad_name"),
            json!("-leading"),
            json!("trailing-"),
            json!("a..b"),
            json!("a".repeat(254)),
        ] {
            if invalid.is_null() {
                continue;
            }
            assert!(
                name(&json!({"runtimeClassName": invalid})).is_err(),
                "{invalid}"
            );
        }
    }

    #[test]
    /// # Panics
    /// Panics when strip removes the wrong key or fails to remove the field.
    fn strip_removes_only_runtime_class_name() {
        let mut spec = json!({"runtimeClassName": "kata-clh", "nodeName": "worker"});
        strip(&mut spec);
        assert!(spec.get("runtimeClassName").is_none());
        assert_eq!(spec.get("nodeName").and_then(Value::as_str), Some("worker"));
        let mut scalar = json!("not a spec");
        strip(&mut scalar);
        assert_eq!(scalar, "not a spec");
    }
}
