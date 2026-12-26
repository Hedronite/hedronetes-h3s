//! Pure CRI runtime-info formatting and default runtime-handler validation.
use h3s_cri::v1::{StatusResponse, VersionResponse};
use serde_json::{json, Value};

/// Validates a default runtime handler as a lowercase RFC 1123 DNS label.
///
/// # Errors
/// Rejects empty, overlong, uppercase, dotted, slashed or otherwise invalid labels.
pub(crate) fn parse_handler(value: &str) -> Result<String, String> {
    if h3s_kubelet::runtime_class::valid_handler(value) {
        Ok(value.to_owned())
    } else {
        Err(format!(
            "default-runtime-handler {value:?} must be a non-empty lowercase DNS label"
        ))
    }
}

fn handler_json(handler: h3s_cri::RuntimeHandlerInfo) -> Value {
    match handler.features {
        Some(features) => json!({
            "name": handler.name,
            "features": {
                "recursive_read_only_mounts": features.recursive_read_only_mounts,
                "user_namespaces": features.user_namespaces
            }
        }),
        None => json!({"name": handler.name}),
    }
}

/// Formats CRI version, conditions and runtime handlers as one JSON object.
///
/// # Errors
/// Rejects a status response that omits runtime conditions.
pub(crate) fn summary(
    version: &VersionResponse,
    status: &StatusResponse,
) -> Result<Value, &'static str> {
    let runtime_status = status
        .status
        .as_ref()
        .ok_or("CRI returned no runtime status")?;
    let conditions: Vec<_> = runtime_status
        .conditions
        .iter()
        .map(|condition| {
            json!({
                "type": condition.r#type,
                "status": condition.status,
                "reason": condition.reason,
                "message": condition.message
            })
        })
        .collect();
    let runtime_handlers: Vec<_> = h3s_cri::runtime_handlers(status)
        .into_iter()
        .map(handler_json)
        .collect();
    Ok(json!({
        "runtime_name": version.runtime_name,
        "runtime_version": version.runtime_version,
        "runtime_api_version": version.runtime_api_version,
        "conditions": conditions,
        "runtime_handlers": runtime_handlers
    }))
}

/// Connect to a CRI v1 runtime endpoint and print its human-readable summary.
///
/// # Errors
/// Returns CRI connect, status RPC, or summary formatting errors.
pub(crate) async fn runtime_info(endpoint: &str) -> crate::RunResult {
    let cri = h3s_cri::Cri::connect(endpoint).await?;
    let status = cri
        .runtime()
        .status(h3s_cri::v1::StatusRequest { verbose: false })
        .await
        .map_err(h3s_cri::Error::from)?
        .into_inner();
    println!("{}", summary(cri.version(), &status)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use h3s_cri::v1::{RuntimeCondition, RuntimeHandler, RuntimeHandlerFeatures, RuntimeStatus};

    fn version() -> VersionResponse {
        VersionResponse {
            version: "0.1.0".into(),
            runtime_name: "containerd".into(),
            runtime_version: "2.3.5".into(),
            runtime_api_version: "v1".into(),
        }
    }

    #[test]
    /// # Panics
    /// Panics when runtime handler label validation accepts or rejects wrong values.
    fn parse_handler_requires_lowercase_dns_label() {
        for valid in ["youki", "kata-clh", "a", "0", "a1-b2"] {
            assert_eq!(parse_handler(valid).unwrap(), valid);
        }
        for invalid in ["", "Youki", "kata_clh", "kata.clh", "kata/clh", "-a", "a-"] {
            assert!(parse_handler(invalid).is_err(), "{invalid:?}");
        }
        assert!(parse_handler(&"a".repeat(64)).is_err());
        assert!(parse_handler(&"a".repeat(63)).is_ok());
    }

    fn status_with_handlers() -> StatusResponse {
        StatusResponse {
            status: Some(RuntimeStatus {
                conditions: vec![RuntimeCondition {
                    r#type: "RuntimeReady".into(),
                    status: true,
                    reason: "ready".into(),
                    message: "runtime healthy".into(),
                }],
            }),
            runtime_handlers: vec![
                RuntimeHandler {
                    name: "kata-clh".into(),
                    features: Some(RuntimeHandlerFeatures {
                        recursive_read_only_mounts: true,
                        user_namespaces: false,
                    }),
                },
                RuntimeHandler {
                    name: "youki".into(),
                    features: None,
                },
            ],
            ..Default::default()
        }
    }

    #[test]
    /// # Panics
    /// Panics when runtime-info JSON drops conditions or runtime handler features.
    fn runtime_info_summary_includes_conditions_and_runtime_handlers() {
        let value = summary(&version(), &status_with_handlers()).unwrap();
        assert_eq!(
            value.get("runtime_name").and_then(Value::as_str),
            Some("containerd")
        );
        let conditions = value
            .get("conditions")
            .and_then(Value::as_array)
            .map(Vec::len);
        assert_eq!(conditions, Some(1));
        let handlers = value
            .get("runtime_handlers")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        assert_eq!(handlers.len(), 2);
        let kata = handlers.first().cloned().unwrap_or(Value::Null);
        assert_eq!(kata.get("name").and_then(Value::as_str), Some("kata-clh"));
        assert_eq!(
            kata.get("features")
                .and_then(|features| features.get("recursive_read_only_mounts"))
                .and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            kata.get("features")
                .and_then(|features| features.get("user_namespaces"))
                .and_then(Value::as_bool),
            Some(false)
        );
        let youki = handlers.get(1).cloned().unwrap_or(Value::Null);
        assert_eq!(youki.get("name").and_then(Value::as_str), Some("youki"));
        assert!(youki.get("features").is_none());
    }

    #[test]
    /// # Panics
    /// Panics when a status response without conditions is accepted.
    fn runtime_info_summary_rejects_missing_status() {
        assert!(summary(&version(), &StatusResponse::default()).is_err());
    }
}
