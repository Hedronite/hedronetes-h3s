//! Per-Pod CRI runtime handler selection from RuntimeClass and CRI status.
use crate::{Agent, Error, Result};
use h3s_cri::{
    v1::{PodSandbox, PodSandboxState, StatusRequest, StatusResponse},
    Cri,
};
use reqwest::Method;
use serde_json::Value;

/// CRI runtime handler used when a Pod does not select a RuntimeClass.
pub const DEFAULT_RUNTIME_HANDLER: &str = "youki";

fn label_boundary(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit()
}

fn label_byte(byte: u8) -> bool {
    label_boundary(byte) || byte == b'-'
}

/// Returns whether `handler` is a non-empty lowercase RFC 1123 DNS label.
#[must_use]
pub fn valid_handler(handler: &str) -> bool {
    let bytes = handler.as_bytes();
    let (Some(first), Some(last)) = (bytes.first().copied(), bytes.last().copied()) else {
        return false;
    };
    handler.len() <= 63
        && label_boundary(first)
        && label_boundary(last)
        && bytes.iter().all(|byte| label_byte(*byte))
}

fn handler_error(message: impl Into<String>) -> Error {
    Error::RuntimeHandler(message.into())
}

/// # Errors
/// Rejects a stored RuntimeClass with non-null overhead or an invalid handler.
fn class_handler(name: &str, class: &Value) -> Result<String> {
    if class.get("overhead").is_some_and(|value| !value.is_null()) {
        return Err(handler_error(format!(
            "RuntimeClass \"{name}\" overhead is not supported"
        )));
    }
    let handler = class
        .get("handler")
        .and_then(Value::as_str)
        .filter(|handler| valid_handler(handler))
        .ok_or_else(|| handler_error(format!("RuntimeClass \"{name}\" has an invalid handler")))?;
    Ok(handler.to_owned())
}

/// # Errors
/// Rejects unreadable, missing or invalid RuntimeClass responses.
async fn fetch_handler(agent: &Agent, name: &str) -> Result<String> {
    let path = format!("apis/node.k8s.io/v1/runtimeclasses/{name}");
    let (code, class) = agent.request(Method::GET, &path, None).await?;
    if code != 200 {
        return Err(handler_error(format!(
            "RuntimeClass \"{name}\" unavailable (status {code})"
        )));
    }
    class_handler(name, &class)
}

/// # Errors
/// Rejects invalid runtimeClassName values and unavailable RuntimeClass objects.
async fn selected_handler(agent: &Agent, spec: &Value, default_handler: &str) -> Result<String> {
    let Some(name) = h3s_api::runtime_class::name(spec)? else {
        return Ok(default_handler.to_owned());
    };
    fetch_handler(agent, name).await
}

/// # Errors
/// Rejects a resolved handler absent from reported CRI status handlers.
fn ensure_supported(status: &StatusResponse, handler: &str, default_handler: &str) -> Result<()> {
    if status.runtime_handlers.is_empty() {
        return if handler == default_handler {
            Ok(())
        } else {
            Err(unknown_handler(handler))
        };
    }
    if h3s_cri::has_runtime_handler(status, handler) {
        Ok(())
    } else {
        Err(unknown_handler(handler))
    }
}

fn unknown_handler(handler: &str) -> Error {
    handler_error(format!(
        "runtime handler \"{handler}\" is not reported by CRI status"
    ))
}

/// # Errors
/// Rejects a failed CRI status RPC.
async fn cri_status(cri: &Cri) -> Result<StatusResponse> {
    Ok(cri
        .runtime()
        .status(StatusRequest { verbose: false })
        .await
        .map_err(h3s_cri::Error::from)?
        .into_inner())
}

/// # Errors
/// Fails closed when RuntimeClass lookup, validation or CRI handler reporting fails.
pub(crate) async fn resolve_handler(
    agent: &Agent,
    cri: &Cri,
    pod: &Value,
    default_handler: &str,
) -> Result<String> {
    let spec = pod.get("spec").unwrap_or(&Value::Null);
    let handler = selected_handler(agent, spec, default_handler).await?;
    let status = cri_status(cri).await?;
    ensure_supported(&status, &handler, default_handler)?;
    Ok(handler)
}

/// Returns whether an existing sandbox is ready and uses `handler`.
#[must_use]
pub(crate) fn sandbox_reusable(sandbox: &PodSandbox, handler: &str) -> bool {
    sandbox.state == PodSandboxState::SandboxReady as i32 && sandbox.runtime_handler == handler
}

#[cfg(test)]
mod tests {
    use super::*;
    use h3s_cri::v1::RuntimeHandler;
    use serde_json::json;

    #[test]
    /// # Panics
    /// Panics when handler label validation accepts or rejects the wrong names.
    fn valid_handler_requires_a_nonempty_lowercase_dns_label() {
        for valid in ["youki", "runc", "kata-clh", "a", "0", "a1-b2", "0-a"] {
            assert!(valid_handler(valid), "{valid}");
        }
        let longest = "a".repeat(63);
        assert!(valid_handler(&longest));
        let too_long = "a".repeat(64);
        for invalid in [
            "",
            &too_long,
            "Youki",
            "kata_clh",
            "kata.clh",
            "kata/clh",
            "kata clh",
            "-youki",
            "youki-",
            "kata\nclh",
        ] {
            assert!(!valid_handler(invalid), "{invalid:?}");
        }
    }

    #[test]
    /// # Panics
    /// Panics when stored RuntimeClass overhead or handler validation is wrong.
    fn class_handler_accepts_valid_class_and_rejects_invalid_fields() {
        let valid = json!({"handler": "kata-clh", "overhead": null});
        assert_eq!(class_handler("kata-clh", &valid).unwrap(), "kata-clh");
        let overhead = json!({"handler": "kata-clh", "overhead": {"cpu": "1"}});
        let error = class_handler("kata-clh", &overhead).unwrap_err();
        assert!(format!("{error}").contains("overhead"), "{error}");
        for class in [
            json!({}),
            json!({"handler": ""}),
            json!({"handler": "Kata"}),
            json!({"handler": "kata.clh"}),
            json!({"handler": "kata/clh"}),
            json!({"handler": 7}),
        ] {
            assert!(class_handler("kata-clh", &class).is_err(), "{class}");
        }
    }

    #[test]
    /// # Panics
    /// Panics when CRI handler support checks accept an unreported handler.
    fn ensure_supported_requires_reported_handler_or_empty_default_path() {
        let status = StatusResponse {
            runtime_handlers: vec![
                RuntimeHandler {
                    name: "youki".into(),
                    ..Default::default()
                },
                RuntimeHandler {
                    name: "kata-clh".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        assert!(ensure_supported(&status, "kata-clh", "youki").is_ok());
        let error = ensure_supported(&status, "runc", "youki").unwrap_err();
        assert!(format!("{error}").contains("runc"), "{error}");
        let empty = StatusResponse::default();
        assert!(ensure_supported(&empty, "youki", "youki").is_ok());
        let error = ensure_supported(&empty, "kata-clh", "youki").unwrap_err();
        assert!(format!("{error}").contains("kata-clh"), "{error}");
    }

    #[test]
    /// # Panics
    /// Panics when sandbox reuse ignores state or runtime handler.
    fn sandbox_reusable_requires_ready_state_and_matching_handler() {
        let ready = PodSandbox {
            state: PodSandboxState::SandboxReady as i32,
            runtime_handler: "kata-clh".into(),
            ..Default::default()
        };
        assert!(sandbox_reusable(&ready, "kata-clh"));
        assert!(!sandbox_reusable(&ready, "youki"));
        let not_ready = PodSandbox {
            state: PodSandboxState::SandboxNotready as i32,
            ..ready
        };
        assert!(!sandbox_reusable(&not_ready, "kata-clh"));
        assert!(!sandbox_reusable(&not_ready, "youki"));
    }
}
