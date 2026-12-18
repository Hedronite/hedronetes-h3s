//! `node.k8s.io/v1` RuntimeClass validation. The handler is a lowercase DNS
//! label and immutable; this slice refuses overhead and validates scheduling
//! constraints before the object is persisted.
use super::{
    admission, key, object,
    resources::{valid_label_name, Target},
    Api, Failure, Result,
};
use serde_json::{json, Value};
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

fn forbidden(message: impl Into<String>) -> Failure {
    Failure::new(403, "Forbidden", message)
}

/// # Errors
/// Rejects a non-string, empty or invalid DNS subdomain runtimeClassName.
fn class_name(spec: &Value) -> Result<Option<&str>> {
    h3s_api::runtime_class::name(spec)
        .map_err(|error| invalid(&format!("invalid spec.runtimeClassName: {error}")))
}

/// # Errors
/// Rejects an invalid stored RuntimeClass handler, overhead or scheduling block.
fn validate_stored(class: &Value) -> Result<()> {
    prepare(class, Some(class))
}

/// # Errors
/// Rejects a missing RuntimeClass with 403 Forbidden or unreadable stored data.
async fn fetch_class(api: &Api, name: &str) -> Result<Value> {
    let path = key(format!("/registry/runtimeclasses/{name}"))?;
    let stored = api
        .store
        .get(&path)
        .await?
        .ok_or_else(|| forbidden(format!("RuntimeClass \"{name}\" not found")))?;
    object(stored)
}

/// # Errors
/// Rejects a Pod scheduling field whose stored shape is not an object.
fn ensure_object<'a>(
    spec: &'a mut Value,
    field: &str,
    message: &'static str,
) -> Result<&'a mut serde_json::Map<String, Value>> {
    if spec.get(field).is_none_or(Value::is_null) {
        if let Some(map) = spec.as_object_mut() {
            map.insert(field.into(), json!({}));
        }
    }
    spec.get_mut(field)
        .and_then(Value::as_object_mut)
        .ok_or_else(|| invalid(message))
}

/// # Errors
/// Rejects a Pod scheduling field whose stored shape is not an array.
fn ensure_array<'a>(
    spec: &'a mut Value,
    field: &str,
    message: &'static str,
) -> Result<&'a mut Vec<Value>> {
    if spec.get(field).is_none_or(Value::is_null) {
        if let Some(map) = spec.as_object_mut() {
            map.insert(field.into(), json!([]));
        }
    }
    spec.get_mut(field)
        .and_then(Value::as_array_mut)
        .ok_or_else(|| invalid(message))
}

fn node_selector_conflict(key: &str, runtime: &Value, pod: &Value) -> Failure {
    forbidden(format!(
        "conflict: runtimeClass.scheduling.nodeSelector[{key}] = {}; pod.spec.nodeSelector[{key}] = {}",
        runtime.as_str().unwrap_or(""),
        pod.as_str().unwrap_or("")
    ))
}

/// # Errors
/// Rejects a conflicting selector value for the same key.
fn merge_selector_entry(
    selector: &mut serde_json::Map<String, Value>,
    key: &str,
    runtime_value: &Value,
) -> Result<()> {
    match selector.get(key) {
        Some(pod_value) if pod_value != runtime_value => {
            Err(node_selector_conflict(key, runtime_value, pod_value))
        }
        Some(_) => Ok(()),
        None => {
            selector.insert(key.to_owned(), runtime_value.clone());
            Ok(())
        }
    }
}

/// # Errors
/// Rejects a conflicting pod.spec.nodeSelector key or malformed selector shape.
fn merge_node_selector(
    spec: &mut Value,
    runtime_selector: &serde_json::Map<String, Value>,
) -> Result<()> {
    if runtime_selector.is_empty() {
        return Ok(());
    }
    let selector = ensure_object(
        spec,
        "nodeSelector",
        "Pod spec.nodeSelector must be an object",
    )?;
    for (key, runtime_value) in runtime_selector {
        merge_selector_entry(selector, key, runtime_value)?;
    }
    Ok(())
}

/// # Errors
/// Rejects a malformed pod.spec.tolerations shape.
fn merge_tolerations(spec: &mut Value, runtime: &[Value]) -> Result<()> {
    if runtime.is_empty() {
        return Ok(());
    }
    let tolerations = ensure_array(spec, "tolerations", "Pod spec.tolerations must be an array")?;
    for toleration in runtime {
        let exists = tolerations.iter().any(|existing| existing == toleration);
        if !exists {
            tolerations.push(toleration.clone());
        }
    }
    Ok(())
}

/// # Errors
/// Rejects conflicting pod.spec.nodeSelector keys and malformed scheduling fields.
fn merge_scheduling(spec: &mut Value, class: &Value) -> Result<()> {
    let scheduling = &class["scheduling"];
    if scheduling.is_null() {
        return Ok(());
    }
    if let Some(selector) = scheduling["nodeSelector"].as_object() {
        merge_node_selector(spec, selector)?;
    }
    if let Some(tolerations) = scheduling["tolerations"].as_array() {
        merge_tolerations(spec, tolerations)?;
    }
    Ok(())
}

/// # Errors
/// Rejects missing or invalid RuntimeClass references and scheduling conflicts.
async fn admit_create(api: &Api, value: &mut Value) -> Result<()> {
    let Some(name) = class_name(&value["spec"])? else {
        return Ok(());
    };
    let class = fetch_class(api, name).await?;
    validate_stored(&class)?;
    merge_scheduling(&mut value["spec"], &class)
}

/// # Errors
/// Runs Pod Security, create-only RuntimeClass scheduling admission, then the runtime profile.
pub(crate) async fn admit_pod(
    api: &Api,
    namespace: &Value,
    value: &mut Value,
    old: Option<&Value>,
) -> Result<()> {
    admission::pod(namespace, value)?;
    if old.is_none() {
        admit_create(api, value).await?;
    }
    admission::runtime(value)
}

/// # Errors
/// Rejects invalid RuntimeClass references and scheduling conflicts without mutating the template.
pub(crate) async fn admit_template(api: &Api, target: &Target, value: &Value) -> Result<()> {
    if !matches!(target.resource.kind, "Deployment" | "ReplicaSet") {
        return Ok(());
    }
    let spec = value.pointer("/spec/template/spec").unwrap_or(&Value::Null);
    let Some(name) = class_name(spec)? else {
        return Ok(());
    };
    let class = fetch_class(api, name).await?;
    validate_stored(&class)?;
    let mut probe = spec.clone();
    merge_scheduling(&mut probe, &class)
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
    #[test]
    /// # Panics
    /// Panics when class_name or validate_stored acceptance/rejection is wrong.
    fn class_name_and_stored_validation_fail_closed() {
        assert!(class_name(&json!({})).unwrap().is_none());
        assert!(class_name(&json!({"runtimeClassName": null}))
            .unwrap()
            .is_none());
        assert_eq!(
            class_name(&json!({"runtimeClassName": "kata-clh"})).unwrap(),
            Some("kata-clh")
        );
        for bad in [
            json!(""),
            json!(1),
            json!("Upper"),
            json!("bad_name"),
            json!("-x"),
        ] {
            let failure = class_name(&json!({"runtimeClassName": bad})).unwrap_err();
            assert_eq!((failure.code, failure.reason), (422, "Invalid"));
        }
        assert!(validate_stored(&json!({"handler": "kata-clh"})).is_ok());
        for bad in [
            json!({"handler": ""}),
            json!({"handler": "Upper"}),
            json!({"handler": "kata-clh", "overhead": {}}),
            json!({"handler": "kata-clh", "scheduling": []}),
        ] {
            assert!(validate_stored(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    /// # Panics
    /// Panics when nodeSelector merge, conflicts or shape checks are wrong.
    fn merge_node_selector_unions_and_rejects_conflicts() {
        let mut pod = json!({"nodeSelector": {"zone": "a", "keep": "yes"}});
        let class = json!({"scheduling": {"nodeSelector": {"zone": "a", "runtime": "kata"}}});
        merge_scheduling(&mut pod, &class).unwrap();
        assert_eq!(
            pod.get("nodeSelector"),
            Some(&json!({"zone": "a", "keep": "yes", "runtime": "kata"}))
        );
        let mut empty = json!({});
        merge_scheduling(&mut empty, &class).unwrap();
        assert_eq!(
            empty.get("nodeSelector"),
            Some(&json!({"zone": "a", "runtime": "kata"}))
        );
        let mut conflict = json!({"nodeSelector": {"zone": "b"}});
        let failure = merge_scheduling(&mut conflict, &class).unwrap_err();
        assert_eq!((failure.code, failure.reason), (403, "Forbidden"));
        assert_eq!(
            failure.message,
            "conflict: runtimeClass.scheduling.nodeSelector[zone] = a; pod.spec.nodeSelector[zone] = b"
        );
        let mut no_selector = json!({});
        merge_scheduling(&mut no_selector, &json!({"scheduling": {}})).unwrap();
        assert!(no_selector.get("nodeSelector").is_none());
        let mut malformed = json!({"nodeSelector": "bad"});
        assert_eq!(
            merge_scheduling(&mut malformed, &class).unwrap_err().code,
            422
        );
    }

    #[test]
    /// # Panics
    /// Panics when tolerations merge/dedupe or shape checks are wrong.
    fn merge_tolerations_appends_deduped_and_preserves_existing() {
        let existing = json!({"key":"existing","operator":"Exists"});
        let added =
            json!({"key":"dedicated","operator":"Equal","value":"lab","effect":"NoSchedule"});
        let class = json!({"scheduling": {"tolerations": [existing, added, existing]}});
        let mut pod = json!({"tolerations": [existing]});
        merge_scheduling(&mut pod, &class).unwrap();
        assert_eq!(pod.get("tolerations"), Some(&json!([existing, added])));
        let mut fresh = json!({});
        merge_scheduling(&mut fresh, &class).unwrap();
        assert_eq!(fresh.get("tolerations"), Some(&json!([existing, added])));
        let mut empty = json!({"tolerations": [added]});
        merge_scheduling(&mut empty, &json!({"scheduling": {"tolerations": [added]}})).unwrap();
        assert_eq!(empty.get("tolerations"), Some(&json!([added])));
        let mut malformed = json!({"tolerations": "bad"});
        let class = json!({"scheduling": {"tolerations": [{"key":"x","operator":"Exists"}]}});
        assert_eq!(
            merge_scheduling(&mut malformed, &class).unwrap_err().code,
            422
        );
    }
}
