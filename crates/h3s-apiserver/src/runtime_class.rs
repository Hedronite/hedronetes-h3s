//! `node.k8s.io/v1` RuntimeClass validation. The handler is a lowercase DNS
//! label and immutable; this slice refuses overhead and validates scheduling
//! constraints before the object is persisted.
use super::{resources::valid_label_name, Failure, Result};
use serde_json::Value;
use std::collections::BTreeSet;

fn invalid(message: &str) -> Failure {
    Failure::new(422, "Invalid", message)
}

/// # Errors
/// Rejects a missing, empty or invalid handler, a changed handler on update,
/// any overhead, or invalid scheduling constraints.
pub(crate) fn prepare(value: &Value, old: Option<&Value>) -> Result<()> {
    let handler = value["handler"].as_str().unwrap_or("");
    if !valid_label_name(handler) {
        return Err(invalid(
            "RuntimeClass handler must be a non-empty lowercase DNS label",
        ));
    }
    if old.is_some_and(|old| old["handler"].as_str() != Some(handler)) {
        return Err(invalid("RuntimeClass handler is immutable"));
    }
    if value.get("overhead").is_some_and(|v| !v.is_null()) {
        return Err(invalid("RuntimeClass overhead is not supported"));
    }
    validate_scheduling(&value["scheduling"])
}

/// # Errors
/// Rejects scheduling values that are neither null nor objects.
fn validate_scheduling(scheduling: &Value) -> Result<()> {
    if scheduling.is_null() {
        return Ok(());
    }
    let map = scheduling
        .as_object()
        .ok_or_else(|| invalid("RuntimeClass scheduling must be an object"))?;
    validate_scheduling_map(map)
}

/// # Errors
/// Rejects invalid nodeSelector or tolerations entries.
fn validate_scheduling_map(map: &serde_json::Map<String, Value>) -> Result<()> {
    if let Some(selector) = map.get("nodeSelector").filter(|v| !v.is_null()) {
        validate_node_selector(selector)?;
    }
    if let Some(tolerations) = map.get("tolerations").filter(|v| !v.is_null()) {
        validate_tolerations(tolerations)?;
    }
    Ok(())
}

/// # Errors
/// Rejects a non-object nodeSelector or any invalid label key/value.
fn validate_node_selector(selector: &Value) -> Result<()> {
    let map = selector
        .as_object()
        .ok_or_else(|| invalid("RuntimeClass scheduling.nodeSelector must be an object"))?;
    let invalid_entry = map.iter().any(|(key, value)| {
        !valid_label_key(key) || !value.as_str().is_some_and(valid_label_value)
    });
    if invalid_entry {
        return Err(invalid(
            "invalid RuntimeClass scheduling.nodeSelector label",
        ));
    }
    Ok(())
}

/// # Errors
/// Rejects a non-array tolerations list, invalid entries, and duplicates.
fn validate_tolerations(tolerations: &Value) -> Result<()> {
    let list = tolerations
        .as_array()
        .ok_or_else(|| invalid("RuntimeClass scheduling.tolerations must be an array"))?;
    let mut seen = BTreeSet::new();
    for toleration in list {
        validate_toleration(toleration)?;
        if !seen.insert(toleration_fields(toleration)) {
            return Err(invalid(
                "duplicate RuntimeClass scheduling.tolerations entry",
            ));
        }
    }
    Ok(())
}

/// # Errors
/// Rejects a toleration that fails key, seconds, operator, value or effect rules.
fn validate_toleration(toleration: &Value) -> Result<()> {
    let (key, operator, value, effect) = toleration_fields(toleration);
    validate_toleration_key(key, operator)?;
    validate_toleration_seconds(toleration, effect)?;
    validate_toleration_operator(operator, value)?;
    validate_toleration_effect(effect)
}

fn toleration_fields(toleration: &Value) -> (&str, &str, &str, &str) {
    (
        toleration["key"].as_str().unwrap_or(""),
        toleration["operator"].as_str().unwrap_or(""),
        toleration["value"].as_str().unwrap_or(""),
        toleration["effect"].as_str().unwrap_or(""),
    )
}

/// # Errors
/// Rejects empty keys without Exists and non-empty keys that are not labels.
fn validate_toleration_key(key: &str, operator: &str) -> Result<()> {
    if key.is_empty() {
        return if operator == "Exists" {
            Ok(())
        } else {
            Err(invalid(
                "RuntimeClass toleration operator must be Exists when key is empty",
            ))
        };
    }
    if valid_label_key(key) {
        Ok(())
    } else {
        Err(invalid("invalid RuntimeClass toleration key"))
    }
}

/// # Errors
/// Rejects tolerationSeconds unless the effect is NoExecute.
fn validate_toleration_seconds(toleration: &Value, effect: &str) -> Result<()> {
    if toleration["tolerationSeconds"].is_null() || effect == "NoExecute" {
        Ok(())
    } else {
        Err(invalid(
            "RuntimeClass toleration effect must be NoExecute when tolerationSeconds is set",
        ))
    }
}

/// # Errors
/// Rejects unknown operators and invalid Equal/Exists values.
fn validate_toleration_operator(operator: &str, value: &str) -> Result<()> {
    match operator {
        "" | "Equal" => validate_equal_value(value),
        "Exists" => validate_exists_value(value),
        _ => Err(invalid("invalid RuntimeClass toleration operator")),
    }
}

/// # Errors
/// Rejects a value that is not a valid Kubernetes label value.
fn validate_equal_value(value: &str) -> Result<()> {
    if valid_label_value(value) {
        Ok(())
    } else {
        Err(invalid("invalid RuntimeClass toleration value"))
    }
}

/// # Errors
/// Rejects a non-empty value for the Exists operator.
fn validate_exists_value(value: &str) -> Result<()> {
    if value.is_empty() {
        Ok(())
    } else {
        Err(invalid(
            "RuntimeClass toleration value must be empty when operator is Exists",
        ))
    }
}

/// # Errors
/// Rejects effects other than empty, NoSchedule, PreferNoSchedule or NoExecute.
fn validate_toleration_effect(effect: &str) -> Result<()> {
    if effect.is_empty() || matches!(effect, "NoSchedule" | "PreferNoSchedule" | "NoExecute") {
        Ok(())
    } else {
        Err(invalid("invalid RuntimeClass toleration effect"))
    }
}

fn valid_label_value(value: &str) -> bool {
    value.is_empty() || label_segment(value)
}

fn label_segment(value: &str) -> bool {
    let bytes = value.as_bytes();
    let (Some(first), Some(last)) = (bytes.first(), bytes.last()) else {
        return false;
    };
    value.len() <= 63
        && first.is_ascii_alphanumeric()
        && last.is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(c))
}

fn valid_label_key(key: &str) -> bool {
    match key.split_once('/') {
        Some((prefix, name)) => {
            !prefix.is_empty()
                && prefix.len() <= 253
                && prefix.split('.').all(valid_label_name)
                && label_segment(name)
        }
        None => label_segment(key),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn prepare_ok(value: &Value) -> bool {
        prepare(value, None).is_ok()
    }

    fn prepare_err(value: &Value) -> bool {
        match prepare(value, None) {
            Err(failure) => failure.code == 422 && failure.reason == "Invalid",
            Ok(()) => false,
        }
    }

    #[test]
    /// # Panics
    /// Panics when a handler validity or immutability assertion fails.
    fn handler_must_be_a_lowercase_dns_label_and_is_immutable() {
        assert!(prepare_ok(&json!({"handler":"kata-clh"})));
        assert!(prepare_ok(&json!({"handler":"a"})));
        assert!(prepare_ok(
            &json!({"handler":format!("a{}", "b".repeat(62))})
        ));
        assert!(prepare_err(&json!({})));
        assert!(prepare_err(&json!({"handler":""})));
        assert!(prepare_err(&json!({"handler":"Kata-clh"})));
        assert!(prepare_err(&json!({"handler":"kata_clh"})));
        assert!(prepare_err(&json!({"handler":"kata.clh"})));
        assert!(prepare_err(&json!({"handler":"-kata"})));
        assert!(prepare_err(&json!({"handler":"kata-"})));
        assert!(prepare_err(&json!({"handler":"a".repeat(64)})));
        assert!(prepare(&json!({"handler":"same"}), Some(&json!({"handler":"same"}))).is_ok());
        assert!(prepare(&json!({"handler":"new"}), Some(&json!({"handler":"old"}))).is_err());
        assert!(prepare(&json!({"handler":"new"}), Some(&json!({}))).is_err());
    }

    #[test]
    /// # Panics
    /// Panics when overhead acceptance or rejection differs from policy.
    fn overhead_is_rejected_while_null_is_absent() {
        assert!(prepare_ok(&json!({"handler":"kata-clh"})));
        assert!(prepare_ok(&json!({"handler":"kata-clh","overhead":null})));
        assert!(prepare_err(&json!({"handler":"kata-clh","overhead":{}})));
        assert!(prepare_err(
            &json!({"handler":"kata-clh","overhead":{"podFixed":{"cpu":"10m"}}})
        ));
    }

    #[test]
    /// # Panics
    /// Panics when valid scheduling nodeSelector values are rejected.
    fn scheduling_valid_node_selectors_are_accepted() {
        assert!(prepare_ok(&json!({"handler":"kata-clh","scheduling":{}})));
        assert!(prepare_ok(
            &json!({"handler":"kata-clh","scheduling":{"nodeSelector":{"valid":"yes","example.com/Name_1":"","empty":""}}})
        ));
        assert!(prepare_ok(
            &json!({"handler":"kata-clh","scheduling":{"nodeSelector":{"a-b.c/D_e":"v-1.2"}}})
        ));
    }

    #[test]
    /// # Panics
    /// Panics when invalid scheduling nodeSelector values are accepted.
    fn scheduling_invalid_node_selectors_are_rejected() {
        assert!(prepare_err(&json!({"handler":"kata-clh","scheduling":[]})));
        assert!(prepare_err(
            &json!({"handler":"kata-clh","scheduling":{"nodeSelector":[]}})
        ));
        assert!(prepare_err(
            &json!({"handler":"kata-clh","scheduling":{"nodeSelector":{"not a valid key!!!":"nope"}}})
        ));
        assert!(prepare_err(
            &json!({"handler":"kata-clh","scheduling":{"nodeSelector":{"valid":"bad value"}}})
        ));
        assert!(prepare_err(
            &json!({"handler":"kata-clh","scheduling":{"nodeSelector":{"valid":1}}})
        ));
        assert!(prepare_err(
            &json!({"handler":"kata-clh","scheduling":{"nodeSelector":{"bad prefix/key":"v"}}})
        ));
        assert!(prepare_err(
            &json!({"handler":"kata-clh","scheduling":{"nodeSelector":{"Example.com/key":"v"}}})
        ));
        assert!(prepare_err(
            &json!({"handler":"kata-clh","scheduling":{"nodeSelector":{"a/b/c":"v"}}})
        ));
        assert!(prepare_err(
            &json!({"handler":"kata-clh","scheduling":{"nodeSelector":{"k":"a".repeat(64)}}})
        ));
        assert!(prepare_err(
            &json!({"handler":"kata-clh","scheduling":{"nodeSelector":{"k":"bad value"}}})
        ));
        assert!(prepare_err(
            &json!({"handler":"kata-clh","scheduling":{"nodeSelector":{"a!b":"v"}}})
        ));
    }

    #[test]
    /// # Panics
    /// Panics when a valid toleration is rejected.
    fn scheduling_valid_tolerations_are_accepted() {
        for toleration in [
            json!({"key":"valid","operator":"Exists","effect":"NoSchedule"}),
            json!({"operator":"Exists"}),
            json!({"key":"valid","operator":"Equal","value":"yes","effect":"PreferNoSchedule"}),
            json!({"key":"valid","value":"","effect":""}),
            json!({"key":"valid","operator":"","value":"v","effect":"NoExecute"}),
            json!({"key":"valid","operator":"Equal","tolerationSeconds":5,"effect":"NoExecute"}),
            json!({"key":"valid","operator":"Exists","effect":"NoExecute","tolerationSeconds":0}),
        ] {
            let value =
                json!({"handler":"kata-clh","scheduling":{"tolerations":[toleration.clone()]}});
            assert!(prepare_ok(&value), "{toleration}");
        }
    }

    #[test]
    /// # Panics
    /// Panics when an invalid toleration is accepted.
    fn scheduling_invalid_tolerations_are_rejected() {
        for toleration in [
            json!({"key":"not a valid key!!!","operator":"Exists"}),
            json!({"key":"","operator":"Equal"}),
            json!({}),
            json!({"operator":""}),
            json!({"key":"valid","operator":"Equal","value":"bad value"}),
            json!({"key":"valid","operator":"Exists","value":"not-empty"}),
            json!({"key":"valid","operator":"Bad"}),
            json!({"key":"valid","operator":"Exists","effect":"Always"}),
            json!({"key":"valid","operator":"Equal","effect":"NoSchedule","tolerationSeconds":5}),
        ] {
            let value =
                json!({"handler":"kata-clh","scheduling":{"tolerations":[toleration.clone()]}});
            assert!(prepare_err(&value), "{toleration}");
        }
        assert!(prepare_err(
            &json!({"handler":"kata-clh","scheduling":{"tolerations":{}}})
        ));
    }

    #[test]
    /// # Panics
    /// Panics when toleration list/duplicate handling is wrong.
    fn scheduling_toleration_list_and_duplicates_are_checked() {
        assert!(prepare_ok(
            &json!({"handler":"kata-clh","scheduling":{"tolerations":null}})
        ));
        assert!(prepare_ok(
            &json!({"handler":"kata-clh","scheduling":{"tolerations":[]}})
        ));
        let duplicate = json!({"handler":"kata-clh","scheduling":{"tolerations":[
            {"key":"valid","operator":"Exists","effect":"NoExecute","tolerationSeconds":5},
            {"key":"valid","operator":"Exists","effect":"NoExecute","tolerationSeconds":10}
        ]}});
        assert!(prepare_err(&duplicate));
        let distinct = json!({"handler":"kata-clh","scheduling":{"tolerations":[
            {"key":"one","operator":"Exists","effect":"NoExecute"},
            {"key":"two","operator":"Exists","effect":"NoExecute"}
        ]}});
        assert!(prepare_ok(&distinct));
    }

    #[test]
    /// # Panics
    /// Panics when a label boundary check returns the wrong result.
    fn label_helpers_cover_boundaries() {
        assert!(valid_label_value(""));
        assert!(valid_label_value("a"));
        assert!(valid_label_value("a.b_c-D9"));
        assert!(!valid_label_value("-a"));
        assert!(!valid_label_value("a-"));
        assert!(!valid_label_value("a b"));
        assert!(!valid_label_value(&"a".repeat(64)));
        assert!(valid_label_key("a"));
        assert!(valid_label_key("a.b/c_d"));
        assert!(valid_label_key("example.com/Name"));
        assert!(!valid_label_key(""));
        assert!(!valid_label_key("/name"));
        assert!(!valid_label_key("prefix/"));
        assert!(!valid_label_key("prefix/a/b"));
        assert!(!valid_label_key("Prefix/key"));
        assert!(!valid_label_key("a..b/key"));
        assert!(!valid_label_key(&format!("{}/k", "a".repeat(64))));
        assert!(!valid_label_key("a/b c"));
        assert!(!label_segment("a".repeat(64).as_str()));
    }
}
