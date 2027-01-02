//! Downward API field resolution shared by environment `fieldRef` and projected volumes.
use crate::{invalid, pod, Result};
use serde_json::Value;

/// Runtime identity values resolved outside the Pod spec.
pub(crate) struct FieldContext<'a> {
    namespace: &'a str,
    node: &'a str,
    pod_ip: &'a str,
    host_ip: &'a str,
}

impl<'a> FieldContext<'a> {
    pub(crate) const fn new(
        namespace: &'a str,
        node: &'a str,
        pod_ip: &'a str,
        host_ip: &'a str,
    ) -> Self {
        Self {
            namespace,
            node,
            pod_ip,
            host_ip,
        }
    }
}

/// # Errors
/// Returns an error when `fieldRef` has unsupported fields or no `fieldPath`.
pub(crate) fn field_path(source: &Value) -> Result<&str> {
    let field_ref = source.get("fieldRef").unwrap_or(&Value::Null);
    pod::fields(field_ref, &["fieldPath", "apiVersion"])?;
    Ok(pod::text(field_ref, "fieldPath")?)
}

/// # Errors
/// Returns an error for malformed selectors or unsupported field paths.
pub(crate) fn field_value(field: &str, pod: &Value, ctx: &FieldContext<'_>) -> Result<String> {
    if let Some((kind, key)) = metadata_selector(field)? {
        return Ok(metadata_selected(pod, kind, key));
    }
    if let Some(value) = metadata_field(field, pod, ctx) {
        return value;
    }
    if let Some(value) = spec_field(field, pod, ctx) {
        return value;
    }
    status_field(field, pod, ctx).unwrap_or_else(|| Err(invalid("unsupported downward API field")))
}

/// # Errors
/// Returns an error when a metadata label or annotation selector is malformed.
fn metadata_selector(field: &str) -> Result<Option<(&'static str, &str)>> {
    let (kind, rest) = if let Some(rest) = field.strip_prefix("metadata.labels") {
        ("labels", rest)
    } else if let Some(rest) = field.strip_prefix("metadata.annotations") {
        ("annotations", rest)
    } else {
        return Ok(None);
    };
    let key = rest
        .strip_prefix("['")
        .and_then(|value| value.strip_suffix("']"))
        .filter(|key| valid_selector_key(key))
        .ok_or_else(|| invalid("malformed downward API selector"))?;
    Ok(Some((kind, key)))
}

fn valid_selector_key(key: &str) -> bool {
    !key.is_empty() && !key.contains(['\'', '[', ']', '\0'])
}

fn metadata_selected(pod: &Value, kind: &str, key: &str) -> String {
    pod.get("metadata")
        .and_then(|metadata| metadata.get(kind))
        .and_then(|values| values.get(key))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned()
}

/// # Errors
/// Returns an error when the required Pod field is missing or empty.
fn pod_text(pod: &Value, section: &str, key: &str) -> Result<String> {
    let value = pod.get(section).unwrap_or(&Value::Null);
    Ok(pod::text(value, key)?.to_owned())
}

fn metadata_field(field: &str, pod: &Value, ctx: &FieldContext<'_>) -> Option<Result<String>> {
    match field {
        "metadata.name" => Some(pod_text(pod, "metadata", "name")),
        "metadata.uid" => Some(pod_text(pod, "metadata", "uid")),
        "metadata.namespace" => Some(Ok(ctx.namespace.to_owned())),
        _ => None,
    }
}

fn service_account_name(pod: &Value) -> String {
    pod.get("spec")
        .and_then(|spec| spec.get("serviceAccountName"))
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .unwrap_or("default")
        .to_owned()
}

fn spec_field(field: &str, pod: &Value, ctx: &FieldContext<'_>) -> Option<Result<String>> {
    match field {
        "spec.nodeName" => Some(Ok(ctx.node.to_owned())),
        "spec.serviceAccountName" => Some(Ok(service_account_name(pod))),
        _ => None,
    }
}

fn status_value(ip: &str, pod: &Value, key: &str) -> String {
    if !ip.is_empty() {
        return ip.to_owned();
    }
    pod.get("status")
        .and_then(|status| status.get(key))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned()
}

fn status_field(field: &str, pod: &Value, ctx: &FieldContext<'_>) -> Option<Result<String>> {
    match field {
        "status.podIP" | "status.podIPs" => Some(Ok(status_value(ctx.pod_ip, pod, "podIP"))),
        "status.hostIP" | "status.hostIPs" => Some(Ok(status_value(ctx.host_ip, pod, "hostIP"))),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_pod() -> Value {
        json!({
            "metadata": {
                "name": "pod-a",
                "namespace": "team-a",
                "uid": "uid-1",
                "labels": {"app": "web"},
                "annotations": {"example.io/k": "annotation"}
            },
            "spec": {"serviceAccountName": "runner"},
            "status": {"podIP": "10.0.0.9", "hostIP": "192.0.2.9"}
        })
    }

    /// # Panics
    /// Panics when any supported downward field resolves incorrectly.
    #[test]
    fn resolves_metadata_spec_and_status_fields() {
        let pod = sample_pod();
        let ctx = FieldContext::new("team-a", "worker-1", "10.42.0.10", "192.0.2.2");
        let expect = [
            ("metadata.name", "pod-a"),
            ("metadata.namespace", "team-a"),
            ("metadata.uid", "uid-1"),
            ("spec.nodeName", "worker-1"),
            ("spec.serviceAccountName", "runner"),
            ("metadata.labels['app']", "web"),
            ("metadata.labels['missing']", ""),
            ("metadata.annotations['example.io/k']", "annotation"),
            ("metadata.annotations['missing']", ""),
            ("status.podIP", "10.42.0.10"),
            ("status.podIPs", "10.42.0.10"),
            ("status.hostIP", "192.0.2.2"),
            ("status.hostIPs", "192.0.2.2"),
        ];
        for (field, expected) in expect {
            assert_eq!(field_value(field, &pod, &ctx).unwrap(), expected, "{field}");
        }
    }

    /// # Panics
    /// Panics when defaults, status fallbacks, or selector validation drift.
    #[test]
    fn defaults_fallbacks_and_malformed_selectors() {
        let mut pod = sample_pod();
        if let Some(spec) = pod.get_mut("spec").and_then(Value::as_object_mut) {
            spec.clear();
        }
        let empty = FieldContext::new("team-a", "worker-1", "", "");
        assert_eq!(
            field_value("spec.serviceAccountName", &pod, &empty).unwrap(),
            "default"
        );
        assert_eq!(
            field_value("status.podIP", &pod, &empty).unwrap(),
            "10.0.0.9"
        );
        assert_eq!(
            field_value("status.hostIPs", &pod, &empty).unwrap(),
            "192.0.2.9"
        );
        let ctx = FieldContext::new("team-a", "worker-1", "", "");
        for bad in [
            "metadata.labels",
            "metadata.labels[app]",
            "metadata.labels[\"app\"]",
            "metadata.labels['app'",
            "metadata.labels['']",
            "metadata.labels['a][b']",
            "metadata.annotations['k']tail",
            "metadata.labelsX['k']",
        ] {
            assert!(field_value(bad, &pod, &ctx).is_err(), "{bad}");
        }
        assert!(field_value("unknown.field", &pod, &ctx).is_err());
    }

    /// # Panics
    /// Panics when field_path validation is not strict.
    #[test]
    fn validates_field_ref_objects() {
        let ok = json!({"fieldRef": {"fieldPath": "metadata.name", "apiVersion": "v1"}});
        assert_eq!(field_path(&ok).unwrap(), "metadata.name");
        assert!(field_path(&json!({"fieldRef": {"fieldPath": "x", "extra": true}})).is_err());
        assert!(field_path(&json!({})).is_err());
    }
}
