//! `certificates.k8s.io/v1` CertificateSigningRequest validation and
//! subresource preparation. Requests are validated and identity fields are
//! authoritative; nothing is approved or signed automatically.
use crate::{json_at, Failure, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use h3s_auth::User;
use serde_json::Value;

const VALID_USAGES: &[&str] = &[
    "signing",
    "digital signature",
    "content commitment",
    "key encipherment",
    "key agreement",
    "data encipherment",
    "cert sign",
    "crl sign",
    "encipher only",
    "decipher only",
    "any",
    "server auth",
    "client auth",
    "code signing",
    "email protection",
    "s/mime",
    "ipsec end system",
    "ipsec tunnel",
    "ipsec user",
    "timestamping",
    "ocsp signing",
    "microsoft sgc",
    "netscape sgc",
];
const IMMUTABLE_SPEC: &[&str] = &["request", "signerName", "username", "groups"];

/// # Errors
/// Returns 422 when a CertificateSigningRequest spec is invalid or mutates
/// immutable identity/request fields.
fn validate_signer_and_usages(value: &Value) -> Result<()> {
    let signer = json_at(value, &["spec", "signerName"]).as_str();
    if signer.is_none_or(str::is_empty) {
        return Err(Failure::new(422, "Invalid", "spec.signerName is required"));
    }
    let Some(usages) = json_at(value, &["spec", "usages"]).as_array() else {
        return Ok(());
    };
    for usage in usages {
        if usage
            .as_str()
            .is_some_and(|name| VALID_USAGES.contains(&name))
        {
            continue;
        }
        return Err(Failure::new(
            422,
            "Invalid",
            "spec.usages contains an unsupported usage",
        ));
    }
    Ok(())
}

/// # Errors
/// Returns 422 when `spec.request` is not base64-encoded PEM containing a
/// valid X.509 `CERTIFICATE REQUEST` block.
fn validate_request(value: &Value) -> Result<()> {
    let encoded = json_at(value, &["spec", "request"]).as_str().unwrap_or("");
    let raw = STANDARD.decode(encoded).map_err(|error| {
        Failure::new(
            422,
            "Invalid",
            format!("spec.request must be base64-encoded PEM: {error}"),
        )
    })?;
    let pem = std::str::from_utf8(&raw).map_err(|error| {
        Failure::new(
            422,
            "Invalid",
            format!("spec.request must be PEM text: {error}"),
        )
    })?;
    let pem = pem.trim();
    if matches!(
        (
            pem.starts_with("-----BEGIN CERTIFICATE REQUEST-----"),
            rcgen::CertificateSigningRequestParams::from_pem(pem).is_ok(),
        ),
        (true, true)
    ) {
        return Ok(());
    }
    Err(Failure::new(
        422,
        "Invalid",
        "spec.request must contain a valid PEM CERTIFICATE REQUEST",
    ))
}

/// # Errors
/// Returns 422 when the CSR spec is invalid or an update mutates an immutable
/// field. Creates receive the authenticated caller's username and groups.
fn prepare_spec(value: &mut Value, old: Option<&Value>, user: &User) -> Result<()> {
    validate_signer_and_usages(value)?;
    validate_request(value)?;
    if let Some(old) = old {
        for field in IMMUTABLE_SPEC {
            if json_at(value, &["spec", field]) != json_at(old, &["spec", field]) {
                return Err(Failure::new(
                    422,
                    "Invalid",
                    "CertificateSigningRequest spec is immutable",
                ));
            }
        }
        return Ok(());
    }
    crate::json_set(value, &["spec", "username"], user.name.clone().into());
    crate::json_set(value, &["spec", "groups"], serde_json::json!(user.groups));
    Ok(())
}

fn contradictory_conditions(conditions: &Value) -> bool {
    let Some(conditions) = conditions.as_array() else {
        return false;
    };
    let approved = conditions.iter().any(|condition| {
        matches!(
            (
                condition.get("type").and_then(Value::as_str),
                condition.get("status").and_then(Value::as_str),
            ),
            (Some("Approved"), Some("True"))
        )
    });
    let denied = conditions.iter().any(|condition| {
        matches!(
            (
                condition.get("type").and_then(Value::as_str),
                condition.get("status").and_then(Value::as_str),
            ),
            (Some("Denied"), Some("True"))
        )
    });
    approved && denied
}

/// # Errors
/// Returns 422 when approval conditions contradict or no stored object exists.
fn prepare_approval(value: &mut Value, old: Option<&Value>) -> Result<()> {
    let Some(old) = old else {
        return Err(Failure::new(
            422,
            "Invalid",
            "approval requires an existing object",
        ));
    };
    let conditions = json_at(value, &["status", "conditions"]).clone();
    if contradictory_conditions(&conditions) {
        return Err(Failure::new(
            422,
            "Invalid",
            "Approved and Denied conditions are mutually exclusive",
        ));
    }
    let mut status = json_at(old, &["status"]).clone();
    crate::json_set(&mut status, &["conditions"], conditions);
    crate::json_set(value, &["status"], status);
    Ok(())
}

/// # Errors
/// Returns 422 for invalid CSR content or immutable spec updates.
pub(crate) fn prepare(
    value: &mut Value,
    old: Option<&Value>,
    user: &User,
    subresource: Option<&str>,
) -> Result<()> {
    match subresource {
        Some(sub) => prepare_subresource(sub, value, old),
        None => prepare_spec(value, old, user),
    }
}

/// # Errors
/// Returns 422 when an approval subresource payload is invalid.
fn prepare_subresource(subresource: &str, value: &mut Value, old: Option<&Value>) -> Result<()> {
    if subresource == "approval" {
        return prepare_approval(value, old);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// # Panics
    /// Panics when request validation accepts malformed base64, text, or PEM.
    #[test]
    fn validate_request_rejects_bad_base64_utf8_and_pem() {
        let bad_base64 = json!({"spec": {"request": "not-base64!!!"}});
        assert_eq!(
            validate_request(&bad_base64).err().map(|error| error.code),
            Some(422),
            "base64"
        );
        let bad_utf8 = json!({"spec": {"request": STANDARD.encode([0xff_u8, 0xfe])}});
        assert_eq!(
            validate_request(&bad_utf8).err().map(|error| error.code),
            Some(422),
            "utf8"
        );
        let bad_pem = json!({
            "spec": {"request": STANDARD.encode("-----BEGIN CERTIFICATE REQUEST-----\n@@@\n-----END CERTIFICATE REQUEST-----\n")}
        });
        assert_eq!(
            validate_request(&bad_pem).err().map(|error| error.code),
            Some(422),
            "pem"
        );
    }

    /// # Panics
    /// Panics when signer/usages validation accepts invalid usage shapes.
    #[test]
    fn validate_signer_and_usages_rejects_invalid_shapes() {
        let missing = json!({"spec": {"signerName": "example.com/signer"}});
        assert!(
            validate_signer_and_usages(&missing).is_ok(),
            "missing usages"
        );
        let empty = json!({"spec": {"signerName": "example.com/signer", "usages": []}});
        assert!(validate_signer_and_usages(&empty).is_ok(), "empty usages");
        let non_string = json!({"spec": {"signerName": "example.com/signer", "usages": [123]}});
        assert_eq!(
            validate_signer_and_usages(&non_string)
                .err()
                .map(|error| error.code),
            Some(422),
            "non-string usage"
        );
        let unknown = json!({"spec": {"signerName": "example.com/signer", "usages": ["unknown"]}});
        assert_eq!(
            validate_signer_and_usages(&unknown)
                .err()
                .map(|error| error.code),
            Some(422),
            "unknown usage"
        );
    }

    /// # Panics
    /// Panics when approval conditions contradict detection drifts.
    #[test]
    fn contradictory_conditions_requires_true_approved_and_denied() {
        assert!(!contradictory_conditions(&json!({})), "non-array");
        assert!(!contradictory_conditions(&json!([])), "empty");
        let approved_denied = json!([
            {"type": "Approved", "status": "True"},
            {"type": "Denied", "status": "True"}
        ]);
        assert!(contradictory_conditions(&approved_denied), "both true");
        assert!(
            !contradictory_conditions(&json!([
                {"type": "Approved", "status": "True"},
                {"type": "Denied", "status": "False"}
            ])),
            "denied false"
        );
        assert!(
            !contradictory_conditions(&json!([
                {"type": "Denied", "status": "True"},
                {"type": "Failed", "status": "True"}
            ])),
            "failed is not approved"
        );
    }

    /// # Panics
    /// Panics when approval preparation fails to preserve certificate/spec/fails to reject.
    #[test]
    fn prepare_approval_preserves_certificate_and_rejects_contradictions() {
        let old = json!({
            "spec": {"signerName": "example.com/signer"},
            "status": {"certificate": "Y2VydA==", "conditions": []}
        });
        let mut value = json!({
            "status": {
                "certificate": "Zm9yZ2Vk",
                "conditions": [{"type": "Approved", "status": "True"}]
            }
        });
        assert!(prepare_approval(&mut value, Some(&old)).is_ok(), "approval");
        assert_eq!(
            value.pointer("/status/certificate"),
            Some(&json!("Y2VydA==")),
            "cert"
        );
        assert_eq!(
            value.pointer("/status/conditions/0/type"),
            Some(&json!("Approved")),
            "condition"
        );
        let mut no_old = json!({});
        assert_eq!(
            prepare_approval(&mut no_old, None).err().map(|e| e.code),
            Some(422),
            "existing required"
        );
        let mut bad = json!({
            "status": {"conditions": [
                {"type": "Approved", "status": "True"},
                {"type": "Denied", "status": "True"}
            ]}
        });
        let error = prepare_approval(&mut bad, Some(&old)).err();
        assert_eq!(error.as_ref().map(|e| e.code), Some(422), "code");
        assert_eq!(error.as_ref().map(|e| e.reason), Some("Invalid"), "reason");
    }
}
