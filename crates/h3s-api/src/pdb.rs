//! PodDisruptionBudget spec, status, selector, and condition validation shared
//! by API admission, eviction handling, and the disruption controller.
use serde_json::Value;
use std::collections::BTreeSet;

/// A PodDisruptionBudget or Eviction field that violates validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Invalid(&'static str);
impl Invalid {
    /// Returns the validation failure message.
    pub const fn message(self) -> &'static str {
        self.0
    }
}
impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}
impl std::error::Error for Invalid {}

/// Validates a PodDisruptionBudget spec; null/absent specs are valid.
///
/// # Errors
/// Rejects mutually exclusive budgets, invalid percentages or integers,
/// invalid label selectors, and unknown unhealthy pod eviction policies.
pub fn validate_spec(spec: &Value) -> Result<(), Invalid> {
    if spec.is_null() {
        return Ok(());
    }
    if !spec.is_object() {
        return Err(Invalid("PodDisruptionBudget spec must be an object"));
    }
    validate_budgets(spec)?;
    validate_selector(spec)?;
    validate_eviction_policy(spec)
}

/// Validates a PodDisruptionBudget status; null/absent statuses are valid.
///
/// # Errors
/// Rejects non-object statuses, invalid counters, and malformed or duplicate
/// conditions.
pub fn validate_status(status: &Value) -> Result<(), Invalid> {
    if status.is_null() {
        return Ok(());
    }
    if !status.is_object() {
        return Err(Invalid("PodDisruptionBudget status must be an object"));
    }
    for (field, message) in STATUS_COUNTS {
        validate_status_count(status, field, message)?;
    }
    validate_conditions(status.get("conditions"))
}

const STATUS_COUNTS: [(&str, &str); 5] = [
    (
        "observedGeneration",
        "invalid PodDisruptionBudget status.observedGeneration",
    ),
    (
        "disruptionsAllowed",
        "invalid PodDisruptionBudget status.disruptionsAllowed",
    ),
    (
        "currentHealthy",
        "invalid PodDisruptionBudget status.currentHealthy",
    ),
    (
        "desiredHealthy",
        "invalid PodDisruptionBudget status.desiredHealthy",
    ),
    (
        "expectedPods",
        "invalid PodDisruptionBudget status.expectedPods",
    ),
];

/// # Errors
/// Returns `Invalid` when a status counter is negative or not an integer.
fn validate_status_count(
    status: &Value,
    field: &str,
    message: &'static str,
) -> Result<(), Invalid> {
    if let Some(value) = status.get(field).filter(|value| !value.is_null()) {
        if value.as_i64().is_none_or(|count| count < 0) {
            return Err(Invalid(message));
        }
    }
    Ok(())
}

fn field<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    value.get(name).filter(|entry| !entry.is_null())
}

fn both_set(min: Option<&Value>, max: Option<&Value>) -> bool {
    min.is_some() && max.is_some()
}

/// # Errors
/// Returns `Invalid` when both budgets are set or either value is invalid.
fn validate_budgets(spec: &Value) -> Result<(), Invalid> {
    let min = field(spec, "minAvailable");
    let max = field(spec, "maxUnavailable");
    if both_set(min, max) {
        return Err(Invalid(
            "minAvailable and maxUnavailable cannot be both set",
        ));
    }
    for (value, message) in [
        (min, "invalid PodDisruptionBudget spec.minAvailable"),
        (max, "invalid PodDisruptionBudget spec.maxUnavailable"),
    ] {
        if let Some(value) = value {
            validate_int_or_percent(value, message)?;
        }
    }
    Ok(())
}

/// # Errors
/// Returns `Invalid` unless the budget is a non-negative integer or 0..=100 percent.
fn validate_int_or_percent(value: &Value, message: &'static str) -> Result<(), Invalid> {
    let valid = value
        .as_i64()
        .map_or_else(|| value.as_str().is_some_and(valid_percent), |n| n >= 0);
    if valid {
        Ok(())
    } else {
        Err(Invalid(message))
    }
}

fn valid_percent(value: &str) -> bool {
    value.strip_suffix('%').is_some_and(|digits| {
        !digits.is_empty()
            && digits.bytes().all(|byte| byte.is_ascii_digit())
            && digits.parse::<u32>().is_ok_and(|percent| percent <= 100)
    })
}

/// # Errors
/// Returns `Invalid` when spec.selector or any match expression is invalid.
fn validate_selector(spec: &Value) -> Result<(), Invalid> {
    let Some(selector) = field(spec, "selector") else {
        return Ok(());
    };
    if !selector.is_object() {
        return Err(Invalid(
            "PodDisruptionBudget spec.selector must be an object",
        ));
    }
    validate_selector_fields(selector)
}

/// # Errors
/// Returns `Invalid` when a selector matchLabels or matchExpressions field is invalid.
fn validate_selector_fields(selector: &Value) -> Result<(), Invalid> {
    if let Some(labels) = field(selector, "matchLabels") {
        validate_match_labels(labels)?;
    }
    if let Some(expressions) = field(selector, "matchExpressions") {
        validate_match_expressions(expressions)?;
    }
    Ok(())
}

/// # Errors
/// Returns `Invalid` when matchLabels is not a valid label string map.
fn validate_match_labels(labels: &Value) -> Result<(), Invalid> {
    let map = labels.as_object().ok_or(Invalid(
        "PodDisruptionBudget spec.selector.matchLabels must be an object",
    ))?;
    for (key, value) in map {
        let valid = valid_label_key(key) && value.as_str().is_some_and(valid_label_value);
        if !valid {
            return Err(Invalid(
                "invalid PodDisruptionBudget spec.selector.matchLabels",
            ));
        }
    }
    Ok(())
}

/// # Errors
/// Returns `Invalid` when matchExpressions is not an array of valid requirements.
fn validate_match_expressions(expressions: &Value) -> Result<(), Invalid> {
    let list = expressions.as_array().ok_or(Invalid(
        "PodDisruptionBudget spec.selector.matchExpressions must be an array",
    ))?;
    for expression in list {
        validate_expression(expression)?;
    }
    Ok(())
}

/// # Errors
/// Returns `Invalid` when a selector requirement has a bad key, operator or values.
fn validate_expression(expression: &Value) -> Result<(), Invalid> {
    let object = expression.as_object().ok_or(Invalid(
        "PodDisruptionBudget selector expression must be an object",
    ))?;
    let key = object.get("key").and_then(Value::as_str).unwrap_or("");
    if !valid_label_key(key) {
        return Err(Invalid(
            "invalid PodDisruptionBudget spec.selector.matchExpressions key",
        ));
    }
    let operator = object.get("operator").and_then(Value::as_str).unwrap_or("");
    let values = expression_values(object.get("values"))?;
    validate_expression_values(operator, values)
}

/// # Errors
/// Returns `Invalid` when values is present but not an array.
fn expression_values(values: Option<&Value>) -> Result<&[Value], Invalid> {
    match values.filter(|value| !value.is_null()) {
        None => Ok(&[]),
        Some(value) => value.as_array().map(Vec::as_slice).ok_or(Invalid(
            "PodDisruptionBudget selector matchExpressions values must be an array",
        )),
    }
}

/// # Errors
/// Returns `Invalid` when the operator or its values are invalid.
fn validate_expression_values(operator: &str, values: &[Value]) -> Result<(), Invalid> {
    match operator {
        "In" | "NotIn" => validate_in_values(values),
        "Exists" | "DoesNotExist" if values.is_empty() => Ok(()),
        "Exists" | "DoesNotExist" => Err(Invalid(
            "invalid PodDisruptionBudget spec.selector.matchExpressions",
        )),
        _ => Err(Invalid("invalid PodDisruptionBudget selector operator")),
    }
}

/// # Errors
/// Returns `Invalid` when an In or NotIn requirement has no valid label values.
fn validate_in_values(values: &[Value]) -> Result<(), Invalid> {
    let valid = !values.is_empty()
        && values
            .iter()
            .all(|value| value.as_str().is_some_and(valid_label_value));
    if valid {
        Ok(())
    } else {
        Err(Invalid(
            "invalid PodDisruptionBudget spec.selector.matchExpressions",
        ))
    }
}

/// # Errors
/// Returns `Invalid` when unhealthyPodEvictionPolicy is not a supported policy.
fn validate_eviction_policy(spec: &Value) -> Result<(), Invalid> {
    match field(spec, "unhealthyPodEvictionPolicy") {
        None => Ok(()),
        Some(value) if matches!(value.as_str(), Some("IfHealthyBudget" | "AlwaysAllow")) => Ok(()),
        Some(_) => Err(Invalid(
            "invalid PodDisruptionBudget spec.unhealthyPodEvictionPolicy",
        )),
    }
}

/// # Errors
/// Returns `Invalid` when conditions is not an array of unique valid conditions.
fn validate_conditions(conditions: Option<&Value>) -> Result<(), Invalid> {
    let Some(conditions) = conditions.filter(|value| !value.is_null()) else {
        return Ok(());
    };
    let list = conditions.as_array().ok_or(Invalid(
        "PodDisruptionBudget status.conditions must be an array",
    ))?;
    let mut seen = BTreeSet::new();
    for condition in list {
        validate_condition(condition)?;
        let kind = condition.get("type").and_then(Value::as_str).unwrap_or("");
        if !seen.insert(kind) {
            return Err(Invalid("duplicate PodDisruptionBudget condition type"));
        }
    }
    Ok(())
}

/// # Errors
/// Returns `Invalid` when a condition has an invalid type, status, or field.
fn validate_condition(condition: &Value) -> Result<(), Invalid> {
    let object = condition
        .as_object()
        .ok_or(Invalid("PodDisruptionBudget condition must be an object"))?;
    let kind = object.get("type").and_then(Value::as_str).unwrap_or("");
    if !valid_label_key(kind) {
        return Err(Invalid("invalid PodDisruptionBudget condition type"));
    }
    let status = object.get("status").and_then(Value::as_str).unwrap_or("");
    if !matches!(status, "True" | "False" | "Unknown") {
        return Err(Invalid("invalid PodDisruptionBudget condition status"));
    }
    validate_condition_fields(object)
}

/// # Errors
/// Returns `Invalid` when condition generation, transition, reason or message is invalid.
fn validate_condition_fields(object: &serde_json::Map<String, Value>) -> Result<(), Invalid> {
    validate_condition_generation(object)?;
    let transition = object
        .get("lastTransitionTime")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.is_empty());
    if !transition {
        return Err(Invalid(
            "PodDisruptionBudget condition lastTransitionTime is required",
        ));
    }
    let reason = object
        .get("reason")
        .and_then(Value::as_str)
        .is_some_and(valid_condition_reason);
    if !reason {
        return Err(Invalid("invalid PodDisruptionBudget condition reason"));
    }
    validate_condition_message(object)
}

/// # Errors
/// Returns `Invalid` when condition observedGeneration is negative or not an integer.
fn validate_condition_generation(object: &serde_json::Map<String, Value>) -> Result<(), Invalid> {
    let Some(value) = object
        .get("observedGeneration")
        .filter(|value| !value.is_null())
    else {
        return Ok(());
    };
    if value.as_i64().is_none_or(|generation| generation < 0) {
        return Err(Invalid(
            "invalid PodDisruptionBudget condition observedGeneration",
        ));
    }
    Ok(())
}

/// # Errors
/// Returns `Invalid` when condition message is missing or too long.
fn validate_condition_message(object: &serde_json::Map<String, Value>) -> Result<(), Invalid> {
    let valid = object
        .get("message")
        .and_then(Value::as_str)
        .is_some_and(|message| message.len() <= 32 * 1024);
    if valid {
        Ok(())
    } else {
        Err(Invalid("invalid PodDisruptionBudget condition message"))
    }
}

fn valid_condition_reason(reason: &str) -> bool {
    let Some((first, rest)) = reason.as_bytes().split_first() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    let Some((last, middle)) = rest.split_last() else {
        return true;
    };
    (last.is_ascii_alphanumeric() || *last == b'_')
        && middle
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_,:".contains(byte))
}

fn valid_label_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let (Some(first), Some(last)) = (bytes.first(), bytes.last()) else {
        return false;
    };
    name.len() <= 63
        && first.is_ascii_alphanumeric()
        && last.is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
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
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(byte))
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

/// A normalized `policy/v1` or `policy/v1beta1` Eviction request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Eviction {
    name: String,
    namespace: String,
    grace_period_seconds: Option<i64>,
    dry_run: bool,
    precondition_uid: Option<String>,
    precondition_resource_version: Option<String>,
    propagation_policy: Option<String>,
}

impl Eviction {
    /// Returns the normalized Pod name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the normalized Pod namespace.
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// Returns an explicit deletion grace period in seconds.
    pub fn grace_period_seconds(&self) -> Option<i64> {
        self.grace_period_seconds
    }

    /// Returns whether the eviction is a dry run from the query or body.
    pub fn dry_run(&self) -> bool {
        self.dry_run
    }

    /// Returns the optional Pod UID precondition.
    pub fn precondition_uid(&self) -> Option<&str> {
        self.precondition_uid.as_deref()
    }

    /// Returns the optional Pod resourceVersion precondition.
    pub fn precondition_resource_version(&self) -> Option<&str> {
        self.precondition_resource_version.as_deref()
    }

    /// Returns the optional deletion propagation policy.
    pub fn propagation_policy(&self) -> Option<&str> {
        self.propagation_policy.as_deref()
    }
}

#[derive(Default)]
struct EvictionOptions {
    grace_period_seconds: Option<i64>,
    dry_run: bool,
    precondition_uid: Option<String>,
    precondition_resource_version: Option<String>,
    propagation_policy: Option<String>,
}

/// Parses and normalizes a `policy/v1` or `policy/v1beta1` Eviction payload.
///
/// # Errors
/// Rejects non-Eviction payloads, mismatched metadata, invalid deleteOptions,
/// and conflicting query/body dry-run settings.
pub fn parse_eviction(
    value: &Value,
    url_name: &str,
    url_namespace: &str,
    query_dry_run: bool,
) -> Result<Eviction, Invalid> {
    let object = value
        .as_object()
        .ok_or(Invalid("Eviction body must be an object"))?;
    validate_eviction_type(object)?;
    validate_eviction_metadata(object.get("metadata"), url_name, url_namespace)?;
    let options = eviction_options(object.get("deleteOptions"), query_dry_run)?;
    Ok(Eviction {
        name: url_name.to_owned(),
        namespace: url_namespace.to_owned(),
        grace_period_seconds: options.grace_period_seconds,
        dry_run: options.dry_run,
        precondition_uid: options.precondition_uid,
        precondition_resource_version: options.precondition_resource_version,
        propagation_policy: options.propagation_policy,
    })
}

/// # Errors
/// Returns `Invalid` when apiVersion or kind is not an accepted Eviction.
fn validate_eviction_type(object: &serde_json::Map<String, Value>) -> Result<(), Invalid> {
    let version = object.get("apiVersion").and_then(Value::as_str);
    if !matches!(version, Some("policy/v1" | "policy/v1beta1")) {
        return Err(Invalid(
            "Eviction apiVersion must be policy/v1 or policy/v1beta1",
        ));
    }
    if object.get("kind").and_then(Value::as_str) != Some("Eviction") {
        return Err(Invalid("Eviction kind must be Eviction"));
    }
    Ok(())
}

/// # Errors
/// Returns `Invalid` when Eviction metadata is malformed or mismatches the URL.
fn validate_eviction_metadata(
    metadata: Option<&Value>,
    url_name: &str,
    url_namespace: &str,
) -> Result<(), Invalid> {
    let Some(metadata) = metadata.filter(|value| !value.is_null()) else {
        return Ok(());
    };
    let object = metadata
        .as_object()
        .ok_or(Invalid("Eviction metadata must be an object"))?;
    validate_eviction_metadata_field(
        object.get("name"),
        url_name,
        "Eviction metadata.name must match Pod name",
    )?;
    validate_eviction_metadata_field(
        object.get("namespace"),
        url_namespace,
        "Eviction metadata.namespace must match namespace",
    )
}

/// # Errors
/// Returns `Invalid` when an optional metadata string is not a string or mismatches.
fn validate_eviction_metadata_field(
    value: Option<&Value>,
    expected: &str,
    message: &'static str,
) -> Result<(), Invalid> {
    let Some(value) = value.filter(|entry| !entry.is_null()) else {
        return Ok(());
    };
    let text = value.as_str().ok_or(Invalid(message))?;
    if !text.is_empty() && text != expected {
        return Err(Invalid(message));
    }
    Ok(())
}

/// # Errors
/// Returns `Invalid` when deleteOptions has invalid fields or dry-run settings.
fn eviction_options(
    options: Option<&Value>,
    query_dry_run: bool,
) -> Result<EvictionOptions, Invalid> {
    let Some(map) = eviction_options_map(options)? else {
        return Ok(EvictionOptions {
            dry_run: query_dry_run,
            ..EvictionOptions::default()
        });
    };
    let mut parsed = EvictionOptions::default();
    let (grace_period_seconds, dry_run) = eviction_limits(map, query_dry_run)?;
    parsed.grace_period_seconds = grace_period_seconds;
    parsed.dry_run = dry_run;
    eviction_preconditions(map.get("preconditions"), &mut parsed)?;
    parsed.propagation_policy = eviction_propagation_policy(map.get("propagationPolicy"))?;
    Ok(parsed)
}

/// # Errors
/// Returns `Invalid` when deleteOptions is present but not an object.
fn eviction_options_map(
    options: Option<&Value>,
) -> Result<Option<&serde_json::Map<String, Value>>, Invalid> {
    match options {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(map)) => Ok(Some(map)),
        Some(_) => Err(Invalid("Eviction deleteOptions must be an object")),
    }
}

/// # Errors
/// Returns `Invalid` when gracePeriodSeconds or dryRun is invalid.
fn eviction_limits(
    map: &serde_json::Map<String, Value>,
    query_dry_run: bool,
) -> Result<(Option<i64>, bool), Invalid> {
    let grace = eviction_grace(map.get("gracePeriodSeconds"))?;
    let dry_run = eviction_dry_run(map.get("dryRun"), query_dry_run)?;
    Ok((grace, dry_run))
}

/// # Errors
/// Returns `Invalid` when gracePeriodSeconds is not a non-negative integer.
fn eviction_grace(value: Option<&Value>) -> Result<Option<i64>, Invalid> {
    let Some(value) = value.filter(|entry| !entry.is_null()) else {
        return Ok(None);
    };
    match value.as_i64() {
        Some(seconds) if seconds >= 0 => Ok(Some(seconds)),
        _ => Err(Invalid(
            "Eviction deleteOptions.gracePeriodSeconds must be a non-negative integer",
        )),
    }
}

/// # Errors
/// Returns `Invalid` when dryRun is not an array of All or conflicts with query.
fn eviction_dry_run(value: Option<&Value>, query_dry_run: bool) -> Result<bool, Invalid> {
    let Some(value) = value.filter(|entry| !entry.is_null()) else {
        return Ok(query_dry_run);
    };
    let items = value
        .as_array()
        .ok_or(Invalid("Eviction deleteOptions.dryRun must be an array"))?;
    validate_dry_run(items, query_dry_run)?;
    Ok(query_dry_run || !items.is_empty())
}

/// # Errors
/// Returns `Invalid` when dryRun items or query/body reconciliation is invalid.
fn validate_dry_run(items: &[Value], query_dry_run: bool) -> Result<(), Invalid> {
    if !items.iter().all(|item| item.as_str() == Some("All")) {
        return Err(Invalid(
            "Eviction deleteOptions.dryRun must contain only All",
        ));
    }
    if query_dry_run && items.len() > 1 {
        return Err(Invalid(
            "non-matching dryRun options in request and content",
        ));
    }
    Ok(())
}

/// # Errors
/// Returns `Invalid` when preconditions is not an object or has invalid fields.
fn eviction_preconditions(
    value: Option<&Value>,
    options: &mut EvictionOptions,
) -> Result<(), Invalid> {
    let Some(value) = value.filter(|entry| !entry.is_null()) else {
        return Ok(());
    };
    let object = value.as_object().ok_or(Invalid(
        "Eviction deleteOptions.preconditions must be an object",
    ))?;
    options.precondition_uid = eviction_optional_string(
        object.get("uid"),
        "Eviction deleteOptions.preconditions.uid must be a string",
    )?;
    options.precondition_resource_version = eviction_optional_string(
        object.get("resourceVersion"),
        "Eviction deleteOptions.preconditions.resourceVersion must be a string",
    )?;
    Ok(())
}

/// # Errors
/// Returns `Invalid` when an optional string field is present with a non-string.
fn eviction_optional_string(
    value: Option<&Value>,
    message: &'static str,
) -> Result<Option<String>, Invalid> {
    match value.filter(|entry| !entry.is_null()) {
        None => Ok(None),
        Some(value) => {
            let text = value.as_str().ok_or(Invalid(message))?;
            Ok((!text.is_empty()).then(|| text.to_owned()))
        }
    }
}

/// # Errors
/// Returns `Invalid` when propagationPolicy is present but not a string.
fn eviction_propagation_policy(value: Option<&Value>) -> Result<Option<String>, Invalid> {
    match value.filter(|entry| !entry.is_null()) {
        None => Ok(None),
        Some(value) => value
            .as_str()
            .map(|text| text.to_owned())
            .map(Some)
            .ok_or(Invalid(
                "Eviction deleteOptions.propagationPolicy must be a string",
            )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// # Panics
    /// Panics when `parse_eviction` rejects a valid fixture.
    fn require_eviction(result: Result<Eviction, Invalid>) -> Option<Eviction> {
        let ok = result.is_ok();
        assert!(
            ok,
            "eviction parse failed: {:?}",
            result.as_ref().err().map(|invalid| invalid.message())
        );
        result.ok()
    }

    /// # Panics
    /// Panics when PodDisruptionBudget budget validation drifts.
    #[test]
    fn pdb_spec_budget_validation() {
        assert!(validate_spec(&Value::Null).is_ok(), "null spec allowed");
        assert!(validate_spec(&json!({})).is_ok(), "empty spec allowed");
        assert!(
            validate_spec(&json!({"minAvailable": 0})).is_ok(),
            "zero minAvailable allowed"
        );
        assert!(
            validate_spec(&json!({"maxUnavailable": "100%"})).is_ok(),
            "100 percent allowed"
        );
        assert!(
            validate_spec(&json!({"minAvailable": 1, "maxUnavailable": 1})).is_err(),
            "both budgets rejected"
        );
        assert!(validate_spec(&json!([])).is_err(), "array spec rejected");
    }

    /// # Panics
    /// Panics when invalid PodDisruptionBudget budget values are accepted.
    #[test]
    fn pdb_spec_budget_rejects_invalid_values() {
        for (field, message) in [
            (
                "minAvailable",
                "invalid PodDisruptionBudget spec.minAvailable",
            ),
            (
                "maxUnavailable",
                "invalid PodDisruptionBudget spec.maxUnavailable",
            ),
        ] {
            for budget in [
                json!(-1),
                json!("101%"),
                json!("-1%"),
                json!("50"),
                json!("abc"),
                json!(true),
                json!(1.5),
            ] {
                let mut case = json!({});
                if let Some(object) = case.as_object_mut() {
                    object.insert(field.into(), budget.clone());
                }
                assert_eq!(
                    validate_spec(&case).err().map(Invalid::message),
                    Some(message),
                    "invalid {field} {budget}"
                );
            }
        }
    }

    /// # Panics
    /// Panics when PodDisruptionBudget eviction policy validation drifts.
    #[test]
    fn pdb_spec_eviction_policy_validation() {
        for policy in ["IfHealthyBudget", "AlwaysAllow"] {
            let case = json!({"unhealthyPodEvictionPolicy": policy});
            assert!(validate_spec(&case).is_ok(), "policy {policy} allowed");
        }
        let bad = json!({"unhealthyPodEvictionPolicy": "Sometimes"});
        assert!(validate_spec(&bad).is_err(), "unknown policy rejected");
    }

    /// # Panics
    /// Panics when PodDisruptionBudget matchLabels validation drifts.
    #[test]
    fn pdb_selector_match_labels_validation() {
        assert!(
            validate_spec(&json!({"selector": {}})).is_ok(),
            "empty selector allowed"
        );
        assert!(
            validate_spec(&json!({"selector": {"matchLabels": {"app": "web"}}})).is_ok(),
            "valid matchLabels accepted"
        );
        for labels in [
            json!({"app": "bad value"}),
            json!({"": "web"}),
            json!({"app": 1}),
            json!("app=web"),
        ] {
            let case = json!({"selector": {"matchLabels": labels}});
            assert!(validate_spec(&case).is_err(), "matchLabels {labels}");
        }
        assert!(
            validate_spec(&json!({"selector": "app=web"})).is_err(),
            "string selector rejected"
        );
    }

    /// # Panics
    /// Panics when PodDisruptionBudget matchExpressions validation drifts.
    #[test]
    fn pdb_selector_match_expressions_validation() {
        let valid = json!({"selector": {"matchExpressions": [
            {"key": "app", "operator": "In", "values": ["web", "api"]},
            {"key": "tier", "operator": "Exists"}
        ]}});
        assert!(validate_spec(&valid).is_ok(), "valid expressions accepted");
        for expression in [
            json!({"key": "app", "operator": "In"}),
            json!({"key": "app", "operator": "NotIn", "values": []}),
            json!({"key": "app", "operator": "Exists", "values": ["web"]}),
            json!({"key": "app", "operator": "Bad"}),
            json!({"key": "", "operator": "Exists"}),
            json!({"key": "app", "operator": "In", "values": [1]}),
            json!({"key": "app", "operator": "In", "values": "web"}),
            json!("not-an-object"),
        ] {
            let case = json!({"selector": {"matchExpressions": [expression]}});
            assert!(validate_spec(&case).is_err(), "expression {expression}");
        }
        let non_empty = json!({"selector": {"matchExpressions": [
            {"key": "app", "operator": "Exists", "values": ["web"]}
        ]}});
        assert_eq!(
            validate_spec(&non_empty).err().map(Invalid::message),
            Some("invalid PodDisruptionBudget spec.selector.matchExpressions"),
            "Exists values rejected with selector message"
        );
        assert!(
            validate_spec(&json!({"selector": {"matchExpressions": {}}})).is_err(),
            "non-array matchExpressions rejected"
        );
    }

    /// # Panics
    /// Panics when PodDisruptionBudget status counter validation drifts.
    #[test]
    fn pdb_status_counts_reject_negative_or_non_integer_values() {
        let valid = json!({"observedGeneration": 1, "currentHealthy": 3, "desiredHealthy": 2,
            "disruptionsAllowed": 1, "expectedPods": 3});
        assert!(validate_status(&valid).is_ok(), "valid counters accepted");
        for (field, message) in STATUS_COUNTS {
            let mut negative = json!({});
            if let Some(object) = negative.as_object_mut() {
                object.insert(field.into(), json!(-1));
            }
            assert_eq!(
                validate_status(&negative).err().map(Invalid::message),
                Some(message),
                "negative {field}"
            );
            let mut stringly = json!({});
            if let Some(object) = stringly.as_object_mut() {
                object.insert(field.into(), json!("1"));
            }
            assert!(validate_status(&stringly).is_err(), "string {field}");
        }
        let zero = json!({"observedGeneration": 0, "currentHealthy": 0, "desiredHealthy": 0,
            "disruptionsAllowed": 0, "expectedPods": 0});
        assert!(validate_status(&zero).is_ok(), "zero counters accepted");
        assert!(validate_status(&json!({})).is_ok(), "empty status ok");
        assert!(validate_status(&Value::Null).is_ok(), "null status ok");
        assert!(
            validate_status(&json!([])).is_err(),
            "array status rejected"
        );
    }

    /// # Panics
    /// Panics when PodDisruptionBudget duplicate condition validation drifts.
    #[test]
    fn pdb_status_conditions_require_unique_valid_entries() {
        let condition = json!({"type": "DisruptionAllowed", "status": "True",
            "observedGeneration": 1, "lastTransitionTime": "2026-01-01T00:00:00Z",
            "reason": "SufficientPods", "message": "pods available"});
        assert!(
            validate_status(&json!({"conditions": [condition]})).is_ok(),
            "valid condition accepted"
        );
        let mut minimal = condition.clone();
        if let Some(object) = minimal.as_object_mut() {
            object.remove("observedGeneration");
        }
        assert!(
            validate_status(&json!({"conditions": [minimal]})).is_ok(),
            "missing condition generation allowed"
        );
        let mut zero_gen = condition.clone();
        if let Some(object) = zero_gen.as_object_mut() {
            object.insert("observedGeneration".into(), json!(0));
            object.insert("reason".into(), json!("Sufficient_Pods"));
            object.insert("message".into(), json!("x".repeat(1057)));
        }
        assert!(
            validate_status(&json!({"conditions": [zero_gen]})).is_ok(),
            "zero generation, trailing underscore and 1057-byte message allowed"
        );
        let duplicate = json!({"conditions": [condition.clone(), condition]});
        assert!(
            validate_status(&duplicate).is_err(),
            "duplicate condition type rejected"
        );
    }

    /// # Panics
    /// Panics when malformed PodDisruptionBudget condition validation drifts.
    #[test]
    fn pdb_status_conditions_reject_invalid_entries() {
        let base = json!({"type": "DisruptionAllowed", "status": "True",
            "observedGeneration": 1, "lastTransitionTime": "2026-01-01T00:00:00Z",
            "reason": "SufficientPods", "message": "pods available"});
        for (field, value) in [
            ("status", json!("Maybe")),
            ("type", json!("")),
            ("observedGeneration", json!(-1)),
            ("reason", json!("bad-reason")),
            ("lastTransitionTime", json!("")),
            ("message", json!(null)),
        ] {
            let mut bad = base.clone();
            if let Some(map) = bad.as_object_mut() {
                map.insert(field.into(), value);
            }
            let case = json!({"conditions": [bad]});
            assert!(validate_status(&case).is_err(), "field {field}");
        }
        let mut long = base;
        if let Some(object) = long.as_object_mut() {
            object.insert("message".into(), json!("x".repeat(32 * 1024 + 1)));
        }
        assert!(
            validate_status(&json!({"conditions": [long]})).is_err(),
            "oversized condition message rejected"
        );
        assert!(
            validate_status(&json!({"conditions": ["bad"]})).is_err(),
            "non-object condition rejected"
        );
        assert!(
            validate_status(&json!({"conditions": {}})).is_err(),
            "non-array conditions rejected"
        );
    }

    /// # Panics
    /// Panics when selector label key, value, and reason helpers drift.
    #[test]
    fn pdb_label_and_reason_helpers_cover_boundaries() {
        assert!(valid_label_key("a"), "short key");
        assert!(valid_label_key("a.b/c_d"), "prefixed key");
        assert!(valid_label_key("a1-b/c"), "digit and hyphen prefix");
        assert_eq!(Invalid("boom").message(), "boom", "error message accessor");
        assert_eq!(Invalid("boom").to_string(), "boom", "error display");
        assert!(std::error::Error::source(&Invalid("boom")).is_none());
        assert!(!valid_label_key(""), "empty key");
        assert!(!valid_label_key("/name"), "empty prefix");
        assert!(!valid_label_key("prefix/"), "empty name");
        assert!(!valid_label_key("prefix/a/b"), "double slash");
        assert!(!valid_label_key("Prefix/key"), "uppercase prefix");
        assert!(!valid_label_key("a..b/key"), "empty label segment");
        assert!(
            !valid_label_key(&format!("{}/key", "a".repeat(64))),
            "long prefix"
        );
        assert!(!valid_label_key("a/b c"), "invalid name segment");
        assert!(valid_label_value(""), "empty label value");
        assert!(valid_label_value("Web-1"), "valid label value");
        assert!(!valid_label_value("bad value"), "invalid label value");
        assert!(valid_condition_reason("A"), "single letter reason");
        assert!(
            valid_condition_reason("Sufficient_Pods:1"),
            "complex reason"
        );
        assert!(
            valid_condition_reason("Reason_"),
            "trailing underscore reason"
        );
        assert!(!valid_condition_reason(""), "empty reason");
        assert!(!valid_condition_reason("1bad"), "leading digit reason");
        assert!(!valid_condition_reason("bad-reason"), "hyphen reason");
    }

    /// # Panics
    /// Panics when Eviction parsing or accessors drift.
    #[test]
    fn eviction_parses_v1_with_accessors() {
        let body = json!({
            "apiVersion": "policy/v1",
            "kind": "Eviction",
            "metadata": {"name": "web", "namespace": "team-a"},
            "deleteOptions": {
                "gracePeriodSeconds": 30,
                "dryRun": ["All"],
                "preconditions": {"uid": "uid-1", "resourceVersion": "7"},
                "propagationPolicy": "Background"
            }
        });
        let Some(eviction) = require_eviction(parse_eviction(&body, "web", "team-a", false)) else {
            return;
        };
        assert_eq!(eviction.name(), "web", "name");
        assert_eq!(eviction.namespace(), "team-a", "namespace");
        assert_eq!(eviction.grace_period_seconds(), Some(30), "grace period");
        assert!(eviction.dry_run(), "body dryRun enabled");
        assert_eq!(eviction.precondition_uid(), Some("uid-1"), "uid");
        assert_eq!(
            eviction.precondition_resource_version(),
            Some("7"),
            "resourceVersion"
        );
        assert_eq!(
            eviction.propagation_policy(),
            Some("Background"),
            "propagationPolicy"
        );
    }

    /// # Panics
    /// Panics when Eviction defaults or null fields are handled incorrectly.
    #[test]
    fn eviction_normalizes_defaults_and_null_options() {
        let beta = json!({
            "apiVersion": "policy/v1beta1",
            "kind": "Eviction",
            "metadata": {"name": "", "namespace": ""},
            "deleteOptions": {}
        });
        let Some(eviction) = require_eviction(parse_eviction(&beta, "pod-a", "ns-a", false)) else {
            return;
        };
        assert_eq!(eviction.name(), "pod-a", "normalized name");
        assert_eq!(eviction.namespace(), "ns-a", "normalized namespace");
        assert_eq!(eviction.grace_period_seconds(), None, "default grace");
        assert!(!eviction.dry_run(), "default dry run");
        assert_eq!(eviction.precondition_uid(), None, "default uid");
        assert_eq!(
            eviction.precondition_resource_version(),
            None,
            "default resourceVersion"
        );
        assert_eq!(eviction.propagation_policy(), None, "default policy");
        let minimal = json!({"apiVersion": "policy/v1", "kind": "Eviction"});
        let Some(eviction) = require_eviction(parse_eviction(&minimal, "pod-a", "ns-a", true))
        else {
            return;
        };
        assert!(eviction.dry_run(), "query dry run");
        let nulls = json!({
            "apiVersion": "policy/v1",
            "kind": "Eviction",
            "metadata": null,
            "deleteOptions": null
        });
        assert!(
            parse_eviction(&nulls, "pod-a", "ns-a", false).is_ok(),
            "null metadata and options allowed"
        );
    }

    /// # Panics
    /// Panics when invalid Eviction type or metadata is accepted.
    #[test]
    fn eviction_rejects_invalid_type_and_metadata() {
        let base = json!({"apiVersion": "policy/v1", "kind": "Eviction"});
        let cases = [
            json!([]),
            json!({"apiVersion": "apps/v1", "kind": "Eviction"}),
            json!({"kind": "Eviction"}),
            json!({"apiVersion": "policy/v1", "kind": "Pod"}),
            json!({"apiVersion": "policy/v1"}),
            json!({"apiVersion": "policy/v1", "kind": "Eviction", "metadata": "bad"}),
            json!({"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"name": "other"}}),
            json!({"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"namespace": "other"}}),
            json!({"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"name": 7}}),
            json!({"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"namespace": 7}}),
        ];
        assert!(
            parse_eviction(&base, "pod-a", "ns-a", false).is_ok(),
            "base fixture valid"
        );
        for case in cases {
            assert!(
                parse_eviction(&case, "pod-a", "ns-a", false).is_err(),
                "invalid eviction accepted: {case}"
            );
        }
    }

    /// # Panics
    /// Panics when Eviction gracePeriodSeconds validation drifts.
    #[test]
    fn eviction_validates_grace_period() {
        for (value, expected) in [
            (json!(null), Some(None)),
            (json!(0), Some(Some(0))),
            (json!(30), Some(Some(30))),
            (json!(-1), None),
            (json!("30"), None),
            (json!(1.5), None),
            (json!(true), None),
        ] {
            let body = json!({
                "apiVersion": "policy/v1",
                "kind": "Eviction",
                "deleteOptions": {"gracePeriodSeconds": value}
            });
            let parsed = parse_eviction(&body, "pod-a", "ns-a", false);
            assert_eq!(
                parsed.ok().map(|eviction| eviction.grace_period_seconds()),
                expected,
                "gracePeriodSeconds {value}"
            );
        }
    }

    /// # Panics
    /// Panics when Eviction dryRun validation or reconciliation drifts.
    #[test]
    fn eviction_reconciles_dry_run() {
        let cases = [
            (json!(null), false, Some(false)),
            (json!(null), true, Some(true)),
            (json!([]), true, Some(true)),
            (json!(["All"]), false, Some(true)),
            (json!(["All"]), true, Some(true)),
            (json!(["All", "All"]), false, Some(true)),
            (json!(["All", "All"]), true, None),
            (json!("All"), false, None),
            (json!(["None"]), false, None),
            (json!([1]), false, None),
        ];
        for (dry_run, query_dry_run, expected) in cases {
            let body = json!({
                "apiVersion": "policy/v1",
                "kind": "Eviction",
                "deleteOptions": {"dryRun": dry_run}
            });
            let parsed = parse_eviction(&body, "pod-a", "ns-a", query_dry_run);
            assert_eq!(
                parsed.ok().map(|eviction| eviction.dry_run()),
                expected,
                "dryRun {dry_run} query {query_dry_run}"
            );
        }
        let bad_options = json!({
            "apiVersion": "policy/v1",
            "kind": "Eviction",
            "deleteOptions": "bad"
        });
        assert!(
            parse_eviction(&bad_options, "pod-a", "ns-a", false).is_err(),
            "non-object deleteOptions rejected"
        );
    }

    /// # Panics
    /// Panics when Eviction preconditions validation drifts.
    #[test]
    fn eviction_validates_preconditions() {
        let parse = |preconditions: Value| {
            let body = json!({
                "apiVersion": "policy/v1",
                "kind": "Eviction",
                "deleteOptions": {"preconditions": preconditions}
            });
            parse_eviction(&body, "pod-a", "ns-a", false)
        };
        let Some(both) = require_eviction(parse(json!({"uid": "u", "resourceVersion": "7"})))
        else {
            return;
        };
        assert_eq!(both.precondition_uid(), Some("u"), "uid");
        assert_eq!(both.precondition_resource_version(), Some("7"), "rv");
        let Some(empty) = require_eviction(parse(json!({"uid": "", "resourceVersion": ""}))) else {
            return;
        };
        assert_eq!(empty.precondition_uid(), None, "empty uid ignored");
        assert_eq!(
            empty.precondition_resource_version(),
            None,
            "empty rv ignored"
        );
        let Some(none) = require_eviction(parse(Value::Null)) else {
            return;
        };
        assert_eq!(none.precondition_uid(), None, "null uid");
        for invalid in [
            json!("bad"),
            json!({"uid": 1}),
            json!({"resourceVersion": 2}),
        ] {
            assert!(parse(invalid.clone()).is_err(), "invalid {invalid}");
        }
    }

    /// # Panics
    /// Panics when Eviction propagationPolicy validation drifts.
    #[test]
    fn eviction_validates_propagation_policy() {
        let parse = |policy: Value| {
            let body = json!({
                "apiVersion": "policy/v1",
                "kind": "Eviction",
                "deleteOptions": {"propagationPolicy": policy}
            });
            parse_eviction(&body, "pod-a", "ns-a", false)
        };
        let Some(background) = require_eviction(parse(json!("Background"))) else {
            return;
        };
        assert_eq!(
            background.propagation_policy(),
            Some("Background"),
            "policy accessor"
        );
        let Some(empty) = require_eviction(parse(json!(""))) else {
            return;
        };
        assert_eq!(empty.propagation_policy(), Some(""), "empty policy kept");
        let Some(none) = require_eviction(parse(Value::Null)) else {
            return;
        };
        assert_eq!(none.propagation_policy(), None, "null policy");
        assert!(parse(json!(7)).is_err(), "numeric policy rejected");
    }
}
