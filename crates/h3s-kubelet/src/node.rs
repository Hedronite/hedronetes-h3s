//! Node metadata, kubelet-allowed labels and portable nodeInfo reporting.
use crate::{invalid, Result};
use h3s_auth::node_label_allowed;
use serde_json::{json, Map, Value};
use std::{collections::BTreeMap, fs, path::Path};

/// Parse repeated/comma-separated `key=value` labels and enforce the kubelet
/// label allowlist before any Node object is created.
///
/// # Errors
/// Returns a configuration error for malformed, duplicate, invalid or
/// restricted labels.
pub fn parse_node_labels(values: &[String]) -> Result<BTreeMap<String, String>> {
    let mut labels = BTreeMap::new();
    for raw in values {
        let (key, value) = parse_label(raw)?;
        if labels.insert(key, value).is_some() {
            return Err(invalid("duplicate node label"));
        }
    }
    Ok(labels)
}

/// Parse one `key=value` label and validate it.
///
/// # Errors
/// Returns a configuration error when the separator is missing or the label is invalid.
fn parse_label(raw: &str) -> Result<(String, String)> {
    let (key, value) = raw
        .split_once('=')
        .ok_or_else(|| invalid("node label must be key=value"))?;
    validate_label(key, value)?;
    Ok((key.to_owned(), value.to_owned()))
}

fn valid_label_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 253
        && !key
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
}

fn valid_label_value(value: &str) -> bool {
    value.len() <= 63
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn kubelet_owned(key: &str) -> bool {
    matches!(
        key,
        "kubernetes.io/hostname" | "kubernetes.io/os" | "kubernetes.io/arch"
    )
}

/// Reject malformed, kubelet-managed or non-kubelet-allowed labels.
///
/// # Errors
/// Returns a configuration error for any invalid or restricted label.
fn validate_label(key: &str, value: &str) -> Result<()> {
    if !valid_label_key(key)
        || !valid_label_value(value)
        || kubelet_owned(key)
        || !node_label_allowed(key)
    {
        return Err(invalid("node label is invalid or not kubelet-allowed"));
    }
    Ok(())
}

/// Validate labels constructed directly on the kubelet configuration.
///
/// # Errors
/// Returns a configuration error for any invalid or restricted label.
pub(crate) fn validate_labels(labels: &BTreeMap<String, String>) -> Result<()> {
    for (key, value) in labels {
        validate_label(key, value)?;
    }
    Ok(())
}

fn architecture() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        other => other,
    }
}

fn labels_value(name: &str, custom: &BTreeMap<String, String>) -> Value {
    let mut labels = Map::new();
    labels.insert("kubernetes.io/hostname".into(), name.into());
    labels.insert("kubernetes.io/os".into(), std::env::consts::OS.into());
    labels.insert("kubernetes.io/arch".into(), architecture().into());
    for (key, value) in custom {
        labels.insert(key.clone(), Value::String(value.clone()));
    }
    Value::Object(labels)
}

fn read_trimmed(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

fn parse_os_release(text: &str) -> Option<String> {
    let mut name = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim().trim_matches('"');
        if value.is_empty() {
            continue;
        }
        let key = key.trim();
        if key == "PRETTY_NAME" {
            return Some(value.to_owned());
        }
        if key == "NAME" {
            name = Some(value.to_owned());
        }
    }
    name
}

fn kernel_version() -> String {
    read_trimmed(Path::new("/proc/sys/kernel/osrelease")).unwrap_or_else(|| "unknown".into())
}

fn os_image() -> String {
    read_trimmed(Path::new("/etc/os-release"))
        .and_then(|text| parse_os_release(&text))
        .unwrap_or_else(|| std::env::consts::OS.to_owned())
}

/// Standard `status.nodeInfo` fields for stock Kubernetes schedulers and tools.
pub(crate) fn node_info() -> Value {
    json!({
        "kubeletVersion": format!("v{}", env!("CARGO_PKG_VERSION")),
        "operatingSystem": std::env::consts::OS,
        "architecture": architecture(),
        "containerRuntimeVersion": format!("h3s-cri://{}", env!("CARGO_PKG_VERSION")),
        "kernelVersion": kernel_version(),
        "osImage": os_image(),
    })
}

/// Node creation body with built-in, custom kubelet-allowed labels and nodeInfo.
pub(crate) fn creation_body(name: &str, custom: &BTreeMap<String, String>) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": {
            "name": name,
            "labels": labels_value(name, custom),
        },
        "status": {
            "nodeInfo": node_info(),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics when label validation or parsing differs from the contract.
    #[test]
    fn node_labels_allow_custom_and_topology_but_reject_restricted_or_invalid() {
        let parsed = parse_node_labels(&[
            "example.com/team=blue".into(),
            "topology.kubernetes.io/zone=us-central1-a".into(),
            "node.kubernetes.io/instance-type=e2-standard-2".into(),
        ]);
        assert!(parsed.is_ok(), "allowed labels: {parsed:?}");
        let Ok(labels) = parsed else {
            return;
        };
        assert_eq!(labels.len(), 3);
        assert_eq!(
            labels.get("example.com/team").map(String::as_str),
            Some("blue")
        );
        for bad in [
            "missing-equals",
            "=value",
            "node-restriction.kubernetes.io/trusted=true",
            "k8s.io/private=x",
            "kubernetes.io/hostname=other",
            "example.com/team=bad value",
            "bad key=x",
            "bad\u{1}key=x",
            "example.com/team=blue",
        ] {
            let values = if bad == "example.com/team=blue" {
                vec!["example.com/team=blue".into(), bad.into()]
            } else {
                vec![bad.into()]
            };
            assert!(parse_node_labels(&values).is_err(), "rejected: {bad}");
        }
        let direct = BTreeMap::from([("k8s.io/private".into(), "x".into())]);
        assert!(validate_labels(&direct).is_err(), "direct map validation");
    }

    /// # Panics
    /// Panics when nodeInfo or platform source helpers differ from contract.
    #[test]
    fn node_info_and_platform_sources_are_populated() {
        let info = node_info();
        for field in [
            "kubeletVersion",
            "operatingSystem",
            "architecture",
            "containerRuntimeVersion",
            "kernelVersion",
            "osImage",
        ] {
            assert!(
                info.get(field)
                    .and_then(Value::as_str)
                    .is_some_and(|value| !value.is_empty()),
                "missing {field}: {info}"
            );
        }
        let expected_arch = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            "x86_64" => "amd64",
            other => other,
        };
        assert_eq!(architecture(), expected_arch, "architecture mapping");
        assert_eq!(
            kernel_version(),
            read_trimmed(Path::new("/proc/sys/kernel/osrelease"))
                .unwrap_or_else(|| "unknown".into()),
            "kernel version source"
        );
        assert_eq!(
            os_image(),
            read_trimmed(Path::new("/etc/os-release"))
                .and_then(|text| parse_os_release(&text))
                .unwrap_or_else(|| std::env::consts::OS.to_owned()),
            "os image source"
        );
    }

    /// # Panics
    /// Panics when Node creation labels or nodeInfo are missing.
    #[test]
    fn creation_body_has_labels_and_node_info() {
        let custom = BTreeMap::from([("example.com/team".into(), "blue".into())]);
        let body = creation_body("worker", &custom);
        assert_eq!(
            body.pointer("/metadata/name").and_then(Value::as_str),
            Some("worker")
        );
        assert_eq!(
            body.pointer("/metadata/labels/example.com~1team")
                .and_then(Value::as_str),
            Some("blue")
        );
        assert_eq!(
            body.pointer("/metadata/labels/kubernetes.io~1hostname")
                .and_then(Value::as_str),
            Some("worker")
        );
        assert!(body
            .pointer("/status/nodeInfo/operatingSystem")
            .and_then(Value::as_str)
            .is_some_and(|value| !value.is_empty()));
    }

    /// # Panics
    /// Panics when os-release or trimmed-file parsing differs from contract.
    #[test]
    fn os_release_and_read_trimmed_parsing() {
        let dir = tempfile::tempdir().unwrap();
        let os_release = dir.path().join("os-release");
        fs::write(
            &os_release,
            "NAME=\"Example Linux\"\nPRETTY_NAME=\"Example 1.0\"\n",
        )
        .unwrap();
        assert_eq!(
            parse_os_release(&fs::read_to_string(&os_release).unwrap()).as_deref(),
            Some("Example 1.0")
        );
        assert_eq!(parse_os_release("NAME=Fallback\n"), Some("Fallback".into()));
        assert_eq!(parse_os_release("PRETTY_NAME=\nNAME=\n"), None);
        assert_eq!(parse_os_release("malformed\n"), None);
        assert_eq!(
            read_trimmed(&os_release).as_deref(),
            Some("NAME=\"Example Linux\"\nPRETTY_NAME=\"Example 1.0\"")
        );
        assert_eq!(read_trimmed(&dir.path().join("missing")), None);
    }
}
