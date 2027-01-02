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

/// Returns whether a PodDisruptionBudget selector matches the supplied Pod labels.
///
/// A null or absent selector matches no Pods, an empty selector matches every
/// Pod, and an invalid selector is treated as non-matching.
pub fn matches_selector(spec: &Value, pod_labels: &Value) -> bool {
    let Some(selector) = field(spec, "selector").filter(|value| value.is_object()) else {
        return false;
    };
    if validate_selector_fields(selector).is_err() {
        return false;
    }
    selector_matches(selector, pod_labels)
}

fn selector_matches(selector: &Value, labels: &Value) -> bool {
    let labels_ok = match field(selector, "matchLabels") {
        Some(value) => labels_match(value, labels),
        None => true,
    };
    labels_ok
        && match field(selector, "matchExpressions") {
            Some(value) => expressions_match(value, labels),
            None => true,
        }
}

fn labels_match(required: &Value, labels: &Value) -> bool {
    let Some(required) = required.as_object() else {
        return false;
    };
    required
        .iter()
        .all(|(key, wanted)| label_matches(labels, key, wanted))
}

fn label_matches(labels: &Value, key: &str, wanted: &Value) -> bool {
    wanted
        .as_str()
        .is_some_and(|wanted| label_value(labels, key) == Some(wanted))
}

fn label_value<'a>(labels: &'a Value, key: &str) -> Option<&'a str> {
    labels.get(key).and_then(Value::as_str)
}

fn expressions_match(expressions: &Value, labels: &Value) -> bool {
    let Some(list) = expressions.as_array() else {
        return false;
    };
    list.iter()
        .all(|expression| expression_matches(expression, labels))
}

fn expression_matches(expression: &Value, labels: &Value) -> bool {
    let Some(object) = expression.as_object() else {
        return false;
    };
    let key = object.get("key").and_then(Value::as_str).unwrap_or("");
    let operator = object.get("operator").and_then(Value::as_str).unwrap_or("");
    operator_matches(operator, label_value(labels, key), object.get("values"))
}

fn operator_matches(operator: &str, current: Option<&str>, values: Option<&Value>) -> bool {
    match operator {
        "Exists" => current.is_some(),
        "DoesNotExist" => current.is_none(),
        "In" => in_values(values, current),
        "NotIn" => !in_values(values, current),
        _ => false,
    }
}

fn in_values(values: Option<&Value>, current: Option<&str>) -> bool {
    let Some(current) = current else {
        return false;
    };
    values
        .and_then(Value::as_array)
        .is_some_and(|list| list.iter().any(|entry| entry.as_str() == Some(current)))
}

/// Returns whether a Pod is in a terminal `Succeeded` or `Failed` phase.
pub fn is_terminal_pod(pod: &Value) -> bool {
    matches!(
        pod.pointer("/status/phase").and_then(Value::as_str),
        Some("Succeeded" | "Failed")
    )
}

/// Returns whether a Pod has a `Ready=True` condition.
pub fn is_pod_ready(pod: &Value) -> bool {
    pod.pointer("/status/conditions")
        .and_then(Value::as_array)
        .is_some_and(|conditions| {
            conditions.iter().any(|condition| {
                condition.get("type").and_then(Value::as_str) == Some("Ready")
                    && condition.get("status").and_then(Value::as_str) == Some("True")
            })
        })
}

/// Returns whether a Pod still needs PDB checks before eviction.
///
/// Terminal and already-deleting Pods bypass PDB checks.
pub fn pod_needs_pdb_check(pod: &Value) -> bool {
    !is_terminal_pod(pod) && !is_deleting_pod(pod)
}

fn is_deleting_pod(pod: &Value) -> bool {
    pod.pointer("/metadata/deletionTimestamp")
        .and_then(Value::as_str)
        .is_some_and(|timestamp| !timestamp.is_empty())
}

/// Computes the desired healthy Pod count for a PDB spec.
///
/// Percentages are rounded up for both `minAvailable` and `maxUnavailable`,
/// and a spec with neither budget protects every expected Pod.
pub fn desired_healthy(spec: &Value, expected_pods: i64) -> i64 {
    let expected = expected_pods.max(0);
    if let Some(value) = field(spec, "maxUnavailable") {
        let unavailable = scaled_budget(value, expected).unwrap_or(0);
        return expected.saturating_sub(unavailable).max(0);
    }
    if let Some(value) = field(spec, "minAvailable") {
        return scaled_budget(value, expected).unwrap_or(expected);
    }
    expected
}

fn scaled_budget(value: &Value, expected: i64) -> Option<i64> {
    if let Some(amount) = value.as_i64() {
        return (amount >= 0).then_some(amount);
    }
    let digits = value.as_str()?.strip_suffix('%')?;
    let Ok(percent) = digits.parse::<u32>() else {
        return None;
    };
    if percent > 100 {
        return None;
    }
    let percent = i64::from(percent);
    Some(expected.saturating_mul(percent).saturating_add(99) / 100)
}

/// A denied Pod eviction with Kubernetes Status details.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvictionDenial {
    code: u16,
    reason: &'static str,
    message: String,
    cause: Option<String>,
}

impl EvictionDenial {
    /// Returns the HTTP status code for this denial.
    pub fn code(&self) -> u16 {
        self.code
    }

    /// Returns the Kubernetes Status reason.
    pub fn reason(&self) -> &'static str {
        self.reason
    }

    /// Returns the human-readable denial message.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns the optional `DisruptionBudget` cause message.
    pub fn cause(&self) -> Option<&str> {
        self.cause.as_deref()
    }
}

/// Result of checking a Pod eviction against matching PDBs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvictionDecision {
    denial: Option<EvictionDenial>,
    updated_pdb: Option<Value>,
}

impl EvictionDecision {
    /// Returns whether the eviction may proceed.
    pub fn is_allowed(&self) -> bool {
        self.denial.is_none()
    }

    /// Returns the denial when the eviction is blocked.
    pub fn denial(&self) -> Option<&EvictionDenial> {
        self.denial.as_ref()
    }

    /// Returns the PDB with updated status when the eviction consumes budget.
    pub fn updated_pdb(&self) -> Option<&Value> {
        self.updated_pdb.as_ref()
    }

    fn allow(updated_pdb: Option<Value>) -> Self {
        Self {
            denial: None,
            updated_pdb,
        }
    }

    fn deny(denial: EvictionDenial) -> Self {
        Self {
            denial: Some(denial),
            updated_pdb: None,
        }
    }
}

const EVICTION_DENIED: &str = "Cannot evict pod as it would violate the pod's disruption budget.";
const MULTIPLE_PDBS: &str =
    "This pod has more than one PodDisruptionBudget, which the eviction subresource does not support.";

/// Checks whether a Pod eviction is allowed by any matching PDBs.
///
/// `now` is an RFC 3339 timestamp recorded in `status.disruptedPods`.
pub fn check_eviction(pdbs: &[Value], pod: &Value, now: &str) -> EvictionDecision {
    if !pod_needs_pdb_check(pod) {
        return EvictionDecision::allow(None);
    }
    let labels = pod
        .get("metadata")
        .and_then(|metadata| metadata.get("labels"))
        .unwrap_or(&Value::Null);
    let mut matching = pdbs
        .iter()
        .filter(|pdb| matches_selector(pdb.get("spec").unwrap_or(&Value::Null), labels));
    let Some(pdb) = matching.next() else {
        return EvictionDecision::allow(None);
    };
    if matching.next().is_some() {
        return EvictionDecision::deny(multiple_pdb_denial());
    }
    check_matching_pdb(pdb, pod, now)
}

fn check_matching_pdb(pdb: &Value, pod: &Value, now: &str) -> EvictionDecision {
    let status = pdb.get("status").unwrap_or(&Value::Null);
    let name = pdb
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or("");
    let observed = status_i64(status, "observedGeneration");
    let generation = pdb
        .pointer("/metadata/generation")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    if observed < generation {
        return EvictionDecision::deny(processing_denial(name));
    }
    if is_pod_ready(pod) {
        return check_healthy_pod(pdb, pod, status, name, now);
    }
    check_unhealthy_pod(pdb, status, name)
}

fn check_unhealthy_pod(pdb: &Value, status: &Value, name: &str) -> EvictionDecision {
    let spec = pdb.get("spec").unwrap_or(&Value::Null);
    let always =
        field(spec, "unhealthyPodEvictionPolicy").and_then(Value::as_str) == Some("AlwaysAllow");
    let desired = status_i64(status, "desiredHealthy");
    let current = status_i64(status, "currentHealthy");
    if always || (current >= desired && desired > 0) {
        return EvictionDecision::allow(None);
    }
    EvictionDecision::deny(budget_denial(name, desired, current))
}

fn check_healthy_pod(
    pdb: &Value,
    pod: &Value,
    status: &Value,
    name: &str,
    now: &str,
) -> EvictionDecision {
    let allowed = status_i64(status, "disruptionsAllowed");
    if allowed <= 0 {
        let desired = status_i64(status, "desiredHealthy");
        let current = status_i64(status, "currentHealthy");
        return EvictionDecision::deny(budget_denial(name, desired, current));
    }
    let pod_name = pod
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or("");
    EvictionDecision::allow(Some(updated_pdb(pdb, pod_name, allowed - 1, now)))
}

fn status_i64(status: &Value, name: &str) -> i64 {
    status.get(name).and_then(Value::as_i64).unwrap_or(0)
}

fn multiple_pdb_denial() -> EvictionDenial {
    EvictionDenial {
        code: 500,
        reason: "InternalError",
        message: MULTIPLE_PDBS.to_owned(),
        cause: None,
    }
}

fn processing_denial(name: &str) -> EvictionDenial {
    let cause = format!("The disruption budget {name} is still being processed by the controller.");
    EvictionDenial {
        code: 429,
        reason: "TooManyRequests",
        message: format!("{EVICTION_DENIED} {cause}"),
        cause: Some(cause),
    }
}

fn budget_denial(name: &str, desired: i64, current: i64) -> EvictionDenial {
    EvictionDenial {
        code: 429,
        reason: "TooManyRequests",
        message: EVICTION_DENIED.to_owned(),
        cause: Some(format!(
            "The disruption budget {name} needs {desired} healthy pods and has {current} currently"
        )),
    }
}

fn updated_pdb(pdb: &Value, pod_name: &str, allowed: i64, now: &str) -> Value {
    let mut status = pdb
        .get("status")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    status.insert("disruptionsAllowed".to_owned(), Value::from(allowed));
    let mut disrupted = status
        .get("disruptedPods")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    disrupted.insert(pod_name.to_owned(), Value::String(now.to_owned()));
    status.insert("disruptedPods".to_owned(), Value::Object(disrupted));
    if allowed == 0 {
        update_disruption_condition(&mut status, now);
    }
    let mut updated = pdb.clone();
    if let Some(object) = updated.as_object_mut() {
        object.insert("status".to_owned(), Value::Object(status));
    }
    updated
}

fn update_disruption_condition(status: &mut serde_json::Map<String, Value>, now: &str) {
    let mut conditions = status
        .get("conditions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let existing_index = conditions.iter().position(|condition| {
        condition.get("type").and_then(Value::as_str) == Some("DisruptionAllowed")
    });
    let last_transition = existing_index
        .and_then(|index| conditions.get(index))
        .filter(|condition| condition.get("status").and_then(Value::as_str) == Some("False"))
        .and_then(|condition| condition.get("lastTransitionTime").and_then(Value::as_str))
        .filter(|time| !time.is_empty())
        .unwrap_or(now)
        .to_owned();
    let observed = status
        .get("observedGeneration")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let condition = serde_json::json!({
        "type": "DisruptionAllowed",
        "status": "False",
        "observedGeneration": observed,
        "lastTransitionTime": last_transition,
        "reason": "InsufficientPods",
        "message": ""
    });
    if let Some(index) = existing_index {
        if let Some(slot) = conditions.get_mut(index) {
            *slot = condition;
        }
    } else {
        conditions.push(condition);
    }
    status.insert("conditions".to_owned(), Value::Array(conditions));
}

/// A computed `PodDisruptionBudgetStatus` for a PDB and its matching Pods.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PdbStatus {
    value: Value,
}

impl PdbStatus {
    /// Returns the Kubernetes `PodDisruptionBudgetStatus` JSON object.
    pub fn value(&self) -> &Value {
        &self.value
    }

    /// Consumes the status and returns its JSON object.
    pub fn into_value(self) -> Value {
        self.value
    }

    /// Returns the number of expected non-terminal matching Pods.
    pub fn expected_pods(&self) -> i64 {
        status_i64(&self.value, "expectedPods")
    }

    /// Returns the number of currently healthy matching Pods.
    pub fn current_healthy(&self) -> i64 {
        status_i64(&self.value, "currentHealthy")
    }

    /// Returns the desired number of healthy Pods.
    pub fn desired_healthy(&self) -> i64 {
        status_i64(&self.value, "desiredHealthy")
    }

    /// Returns the number of disruptions currently allowed.
    pub fn disruptions_allowed(&self) -> i64 {
        status_i64(&self.value, "disruptionsAllowed")
    }

    /// Returns the PDB generation observed by this status.
    pub fn observed_generation(&self) -> i64 {
        status_i64(&self.value, "observedGeneration")
    }

    /// Returns the pruned map of disrupted Pod timestamps.
    pub fn disrupted_pods(&self) -> Option<&serde_json::Map<String, Value>> {
        self.value.get("disruptedPods").and_then(Value::as_object)
    }

    fn new(
        counts: (i64, i64, i64, i64),
        observed_generation: i64,
        disrupted_pods: serde_json::Map<String, Value>,
        conditions: Vec<Value>,
    ) -> Self {
        let (expected_pods, current_healthy, desired_healthy, disruptions_allowed) = counts;
        let mut status = serde_json::Map::new();
        status.insert("expectedPods".to_owned(), Value::from(expected_pods));
        status.insert("currentHealthy".to_owned(), Value::from(current_healthy));
        status.insert("desiredHealthy".to_owned(), Value::from(desired_healthy));
        status.insert(
            "disruptionsAllowed".to_owned(),
            Value::from(disruptions_allowed),
        );
        status.insert(
            "observedGeneration".to_owned(),
            Value::from(observed_generation),
        );
        if !disrupted_pods.is_empty() {
            status.insert("disruptedPods".to_owned(), Value::Object(disrupted_pods));
        }
        status.insert("conditions".to_owned(), Value::Array(conditions));
        Self {
            value: Value::Object(status),
        }
    }
}

/// Computes a PDB status from the PDB object, candidate Pods, and RFC 3339 time.
pub fn compute_pdb_status(pdb: &Value, pods: &[Value], now: &str) -> PdbStatus {
    let matching = matching_pods(pdb, pods);
    let expected_pods = count_i64(matching.iter().filter(|pod| !is_terminal_pod(pod)).count());
    let disrupted = pruned_disrupted_pods(pdb, &matching, now);
    let current_healthy = count_current_healthy(&matching, &disrupted);
    let desired_healthy = desired_healthy(pdb.get("spec").unwrap_or(&Value::Null), expected_pods);
    let disruptions_allowed = current_healthy.saturating_sub(desired_healthy).max(0);
    let generation = pdb
        .pointer("/metadata/generation")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let status = pdb.get("status").unwrap_or(&Value::Null);
    let conditions =
        computed_conditions(status, disruptions_allowed, expected_pods, generation, now);
    PdbStatus::new(
        (
            expected_pods,
            current_healthy,
            desired_healthy,
            disruptions_allowed,
        ),
        generation,
        disrupted,
        conditions,
    )
}

fn matching_pods<'a>(pdb: &Value, pods: &'a [Value]) -> Vec<&'a Value> {
    let spec = pdb.get("spec").unwrap_or(&Value::Null);
    pods.iter()
        .filter(|pod| same_namespace(pdb, pod) && matches_selector(spec, pod_labels(pod)))
        .collect()
}

fn pod_labels(pod: &Value) -> &Value {
    pod.get("metadata")
        .and_then(|metadata| metadata.get("labels"))
        .unwrap_or(&Value::Null)
}

fn same_namespace(pdb: &Value, pod: &Value) -> bool {
    let namespace = pdb
        .pointer("/metadata/namespace")
        .and_then(Value::as_str)
        .unwrap_or("");
    namespace.is_empty()
        || pod.pointer("/metadata/namespace").and_then(Value::as_str) == Some(namespace)
}

fn count_i64(count: usize) -> i64 {
    i64::try_from(count).unwrap_or(i64::MAX)
}

fn pod_name(pod: &Value) -> &str {
    pod.pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or("")
}

fn pruned_disrupted_pods(
    pdb: &Value,
    matching: &[&Value],
    now: &str,
) -> serde_json::Map<String, Value> {
    pdb.pointer("/status/disruptedPods")
        .and_then(Value::as_object)
        .map(|existing| {
            existing
                .iter()
                .filter(|(name, timestamp)| keep_disrupted(name, timestamp, matching, now))
                .map(|(name, timestamp)| (name.clone(), timestamp.clone()))
                .collect()
        })
        .unwrap_or_default()
}

fn keep_disrupted(name: &str, timestamp: &Value, matching: &[&Value], now: &str) -> bool {
    let Some(pod) = matching.iter().find(|pod| pod_name(pod) == name) else {
        return false;
    };
    if is_terminal_pod(pod) {
        return false;
    }
    timestamp
        .as_str()
        .is_some_and(|stamp| within_deletion_timeout(stamp, now))
}

fn within_deletion_timeout(stamp: &str, now: &str) -> bool {
    let Some(stamp) = parse_timestamp(stamp) else {
        return false;
    };
    let Some(now) = parse_timestamp(now) else {
        return true;
    };
    now - stamp <= time::Duration::minutes(2)
}

fn parse_timestamp(text: &str) -> Option<time::OffsetDateTime> {
    time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339).ok()
}

fn count_current_healthy(matching: &[&Value], disrupted: &serde_json::Map<String, Value>) -> i64 {
    count_i64(
        matching
            .iter()
            .filter(|pod| is_current_healthy(pod, disrupted))
            .count(),
    )
}

fn is_current_healthy(pod: &Value, disrupted: &serde_json::Map<String, Value>) -> bool {
    !is_terminal_pod(pod)
        && !is_deleting_pod(pod)
        && is_running_ready(pod)
        && !disrupted.contains_key(pod_name(pod))
}

fn is_running_ready(pod: &Value) -> bool {
    pod.pointer("/status/phase").and_then(Value::as_str) == Some("Running") && is_pod_ready(pod)
}

fn computed_conditions(
    status: &Value,
    allowed: i64,
    expected: i64,
    generation: i64,
    now: &str,
) -> Vec<Value> {
    let mut conditions = status
        .get("conditions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let index = conditions.iter().position(|condition| {
        condition.get("type").and_then(Value::as_str) == Some("DisruptionAllowed")
    });
    let condition = disruption_allowed_condition(
        index.and_then(|index| conditions.get(index)),
        allowed,
        expected,
        generation,
        now,
    );
    if let Some(index) = index {
        if let Some(slot) = conditions.get_mut(index) {
            *slot = condition;
        }
    } else {
        conditions.push(condition);
    }
    conditions
}

fn disruption_allowed_condition(
    previous: Option<&Value>,
    allowed: i64,
    expected: i64,
    generation: i64,
    now: &str,
) -> Value {
    let (status, reason) = condition_state(allowed, expected);
    let same_status = previous
        .is_some_and(|condition| condition.get("status").and_then(Value::as_str) == Some(status));
    let last_transition = if same_status {
        previous
            .and_then(|condition| condition.get("lastTransitionTime"))
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .unwrap_or(now)
    } else {
        now
    };
    let message = if same_status {
        previous
            .and_then(|condition| condition.get("message"))
            .and_then(Value::as_str)
            .unwrap_or("")
    } else {
        ""
    };
    serde_json::json!({
        "type": "DisruptionAllowed",
        "status": status,
        "observedGeneration": generation,
        "lastTransitionTime": last_transition,
        "reason": reason,
        "message": message
    })
}

fn condition_state(allowed: i64, expected: i64) -> (&'static str, &'static str) {
    if allowed > 0 {
        ("True", "SufficientPods")
    } else if expected == 0 {
        ("False", "NoPods")
    } else {
        ("False", "InsufficientPods")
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

    fn test_pdb(name: &str, spec: Value, status: Value) -> Value {
        let metadata = json!({"name": name, "namespace": "team-a", "generation": 1});
        let mut object = serde_json::Map::new();
        object.insert("apiVersion".into(), json!("policy/v1"));
        object.insert("kind".into(), json!("PodDisruptionBudget"));
        object.insert("metadata".into(), metadata);
        object.insert("spec".into(), spec);
        object.insert("status".into(), status);
        Value::Object(object)
    }

    fn test_pod(name: &str, labels: Value, status: Value) -> Value {
        let mut metadata = serde_json::Map::new();
        metadata.insert("name".into(), json!(name));
        metadata.insert("namespace".into(), json!("team-a"));
        metadata.insert("labels".into(), labels);
        let mut object = serde_json::Map::new();
        object.insert("apiVersion".into(), json!("v1"));
        object.insert("kind".into(), json!("Pod"));
        object.insert("metadata".into(), Value::Object(metadata));
        object.insert("status".into(), status);
        Value::Object(object)
    }

    fn set_path(value: &mut Value, path: &[&str], replacement: Value) {
        let Some((last, parents)) = path.split_last() else {
            return;
        };
        let mut current = value;
        for parent in parents {
            let Some(object) = current.as_object_mut() else {
                return;
            };
            current = object.entry((*parent).to_owned()).or_insert(Value::Null);
        }
        if let Some(object) = current.as_object_mut() {
            object.insert((*last).to_owned(), replacement);
        }
    }

    fn running_ready() -> Value {
        json!({
            "phase": "Running",
            "conditions": [
                {"type": "Ready", "status": "True", "lastTransitionTime": "2026-01-01T00:00:00Z"}
            ]
        })
    }

    fn running_unready() -> Value {
        json!({
            "phase": "Running",
            "conditions": [
                {"type": "Ready", "status": "False", "lastTransitionTime": "2026-01-01T00:00:00Z"}
            ]
        })
    }

    fn pdb_counters(desired: i64, current: i64, allowed: i64) -> Value {
        json!({
            "observedGeneration": 1,
            "desiredHealthy": desired,
            "currentHealthy": current,
            "disruptionsAllowed": allowed,
            "expectedPods": current
        })
    }

    /// # Panics
    /// Panics when absent or empty PDB selectors match incorrectly.
    #[test]
    fn pdb_selector_matching_handles_missing_and_empty_selectors() {
        let labels = json!({"app": "web"});
        assert!(
            !matches_selector(&json!({}), &labels),
            "absent selector matches none"
        );
        assert!(
            !matches_selector(&json!({"selector": null}), &labels),
            "null selector matches none"
        );
        assert!(
            !matches_selector(&Value::Null, &labels),
            "null spec matches none"
        );
        assert!(
            !matches_selector(&json!({"selector": "app=web"}), &labels),
            "non-object selector matches none"
        );
        let empty = json!({"selector": {}});
        assert!(matches_selector(&empty, &labels), "empty selector matches");
        assert!(
            matches_selector(&empty, &json!({})),
            "empty selector matches empty labels"
        );
        assert!(
            matches_selector(&empty, &Value::Null),
            "empty selector matches null labels"
        );
        let null_fields = json!({"selector": {"matchLabels": null, "matchExpressions": null}});
        assert!(
            matches_selector(&null_fields, &json!({})),
            "null selector fields match"
        );
    }

    /// # Panics
    /// Panics when matchLabels matching drifts from selector semantics.
    #[test]
    fn pdb_selector_matches_labels_and_rejects_bad_shapes() {
        let selector = json!({"selector": {"matchLabels": {"app": "web", "tier": "front"}}});
        assert!(
            matches_selector(
                &selector,
                &json!({"app": "web", "tier": "front", "extra": "x"})
            ),
            "all matchLabels match"
        );
        assert!(
            !matches_selector(&selector, &json!({"app": "web"})),
            "missing label fails"
        );
        assert!(
            !matches_selector(&selector, &json!({"app": "api", "tier": "front"})),
            "wrong label value fails"
        );
        assert!(
            !matches_selector(&selector, &json!("not-a-map")),
            "non-object labels fail"
        );
        let empty = json!({"selector": {"matchLabels": {}}});
        assert!(
            matches_selector(&empty, &json!({})),
            "empty matchLabels matches all"
        );
        for invalid in [
            json!({"selector": {"matchLabels": "bad"}}),
            json!({"selector": {"matchLabels": {"app": 1}}}),
            json!({"selector": {"matchLabels": {"": "web"}}}),
        ] {
            assert!(
                !matches_selector(&invalid, &json!({"app": "web"})),
                "invalid matchLabels ignored: {invalid}"
            );
        }
        assert!(
            !labels_match(&json!("bad"), &json!({})),
            "defensive non-object required labels"
        );
    }

    /// # Panics
    /// Panics when In or NotIn matchExpressions match incorrectly.
    #[test]
    fn pdb_selector_expression_in_and_not_in() {
        let labels = json!({"app": "web", "tier": "front"});
        let cases = [
            (
                json!({"key": "app", "operator": "In", "values": ["web", "api"]}),
                true,
            ),
            (
                json!({"key": "app", "operator": "In", "values": ["api"]}),
                false,
            ),
            (
                json!({"key": "missing", "operator": "In", "values": ["web"]}),
                false,
            ),
            (
                json!({"key": "app", "operator": "NotIn", "values": ["api"]}),
                true,
            ),
            (
                json!({"key": "app", "operator": "NotIn", "values": ["web"]}),
                false,
            ),
            (
                json!({"key": "missing", "operator": "NotIn", "values": ["web"]}),
                true,
            ),
        ];
        assert_expression_cases(&labels, &cases);
    }

    /// # Panics
    /// Panics when expression selector matching drifts.
    fn assert_expression_cases(labels: &Value, cases: &[(Value, bool)]) {
        for (expression, expected) in cases {
            let selector = json!({"selector": {"matchExpressions": [expression.clone()]}});
            assert_eq!(
                matches_selector(&selector, labels),
                *expected,
                "expression {expression}"
            );
        }
    }

    /// # Panics
    /// Panics when Exists or composed matchExpressions selectors drift.
    #[test]
    fn pdb_selector_expression_exists_and_composition() {
        let labels = json!({"app": "web", "tier": "front"});
        let cases = [
            (json!({"key": "app", "operator": "Exists"}), true),
            (json!({"key": "missing", "operator": "Exists"}), false),
            (json!({"key": "missing", "operator": "DoesNotExist"}), true),
            (json!({"key": "app", "operator": "DoesNotExist"}), false),
            (
                json!({"key": "missing", "operator": "DoesNotExist", "values": null}),
                true,
            ),
        ];
        assert_expression_cases(&labels, &cases);
        let both = json!({"selector": {"matchExpressions": [
            {"key": "app", "operator": "In", "values": ["web"]},
            {"key": "tier", "operator": "Exists"}
        ]}});
        assert!(matches_selector(&both, &labels), "all expressions match");
        let split = json!({"selector": {"matchExpressions": [
            {"key": "app", "operator": "In", "values": ["web"]},
            {"key": "missing", "operator": "Exists"}
        ]}});
        assert!(
            !matches_selector(&split, &labels),
            "one failing expression fails"
        );
        let combined = json!({"selector": {
            "matchLabels": {"app": "web"},
            "matchExpressions": [{"key": "tier", "operator": "Exists"}]
        }});
        assert!(matches_selector(&combined, &labels), "both fields match");
        let bad_labels = json!({"selector": {"matchLabels": {"app": "api"}}});
        assert!(
            !matches_selector(&bad_labels, &labels),
            "matchLabels checked too"
        );
    }

    /// # Panics
    /// Panics when malformed expressions are treated as matching.
    #[test]
    fn pdb_selector_rejects_invalid_expressions() {
        let labels = json!({"app": "web"});
        for expression in [
            json!({"key": "app", "operator": "NotIn"}),
            json!({"key": "app", "operator": "In"}),
            json!({"key": "app", "operator": "In", "values": []}),
            json!({"key": "app", "operator": "In", "values": [1]}),
            json!({"key": "app", "operator": "In", "values": "web"}),
            json!({"key": "app", "operator": "Exists", "values": ["web"]}),
            json!({"key": "app", "operator": "DoesNotExist", "values": ["web"]}),
            json!({"key": "app", "operator": "Unknown"}),
            json!({"key": "", "operator": "Exists"}),
            json!("not-an-object"),
        ] {
            let selector = json!({"selector": {"matchExpressions": [expression.clone()]}});
            assert!(
                !matches_selector(&selector, &labels),
                "invalid expression ignored: {expression}"
            );
        }
        let not_in_missing = json!({"selector": {
            "matchExpressions": [{"key": "missing", "operator": "NotIn"}]
        }});
        assert!(
            !matches_selector(&not_in_missing, &labels),
            "invalid NotIn never matches absent labels"
        );
        let non_array = json!({"selector": {"matchExpressions": {}}});
        assert!(
            !matches_selector(&non_array, &labels),
            "non-array expressions never match"
        );
    }

    /// # Panics
    /// Panics when defensive expression helper edge cases drift.
    #[test]
    fn pdb_selector_private_helpers_cover_defensive_shapes() {
        let not_array = json!("not-an-array");
        assert!(
            !expressions_match(&json!({}), &json!({})),
            "non-array expressions matched"
        );
        assert!(
            !expression_matches(&json!("bad"), &json!({})),
            "non-object expression matched"
        );
        assert!(
            !operator_matches("Unknown", Some("web"), None),
            "unknown operator matched"
        );
        assert!(
            !operator_matches("In", Some("web"), Some(&not_array)),
            "non-array In values matched"
        );
        assert!(
            operator_matches("NotIn", Some("web"), Some(&not_array)),
            "non-array NotIn values complement In"
        );
        assert!(
            !operator_matches("In", None, Some(&json!(["web"]))),
            "In with absent label matched"
        );
        assert!(
            !operator_matches("Exists", None, None),
            "Exists with absent label matched"
        );
        assert!(
            !operator_matches("DoesNotExist", Some("web"), None),
            "DoesNotExist with present label matched"
        );
        let mixed = json!({"app": 1, "tier": "front"});
        assert_eq!(label_value(&mixed, "app"), None, "non-string ignored");
        assert_eq!(label_value(&mixed, "tier"), Some("front"), "string read");
        assert_eq!(label_value(&mixed, "missing"), None, "missing label none");
    }

    /// # Panics
    /// Panics when Pod terminal or deletion helpers drift.
    #[test]
    fn pdb_pod_terminal_and_deletion_classification() {
        for phase in ["Succeeded", "Failed"] {
            let pod = test_pod("p", json!({}), json!({"phase": phase}));
            assert!(is_terminal_pod(&pod), "terminal phase {phase}");
            assert!(!pod_needs_pdb_check(&pod), "terminal skips check {phase}");
        }
        for phase in ["Pending", "Running", "Unknown"] {
            let pod = test_pod("p", json!({}), json!({"phase": phase}));
            assert!(!is_terminal_pod(&pod), "non-terminal phase {phase}");
            assert!(pod_needs_pdb_check(&pod), "non-terminal checks {phase}");
        }
        assert!(!is_terminal_pod(&json!({})), "missing phase not terminal");
        assert!(
            !is_terminal_pod(&json!({"status": {"phase": 1}})),
            "non-string phase not terminal"
        );
        let mut deleting = test_pod("p", json!({}), running_ready());
        set_path(
            &mut deleting,
            &["metadata", "deletionTimestamp"],
            json!("2026-01-01T00:00:00Z"),
        );
        assert!(!pod_needs_pdb_check(&deleting), "deleting Pod skips check");
        let mut empty_timestamp = test_pod("p", json!({}), running_ready());
        set_path(
            &mut empty_timestamp,
            &["metadata", "deletionTimestamp"],
            json!(""),
        );
        assert!(
            pod_needs_pdb_check(&empty_timestamp),
            "empty deletionTimestamp still checks"
        );
        assert!(
            !is_deleting_pod(&json!({"metadata": {"deletionTimestamp": 1}})),
            "non-string deletionTimestamp ignored"
        );
    }

    /// # Panics
    /// Panics when Pod readiness classification drifts.
    #[test]
    fn pdb_pod_readiness_classification() {
        assert!(
            is_pod_ready(&test_pod("p", json!({}), running_ready())),
            "Ready=True is ready"
        );
        assert!(
            !is_pod_ready(&test_pod("p", json!({}), running_unready())),
            "Ready=False is not ready"
        );
        let no_conditions = json!({"status": {"phase": "Running"}});
        assert!(
            !is_pod_ready(&test_pod("p", json!({}), no_conditions)),
            "missing conditions not ready"
        );
        let bad_conditions = json!({"status": {"conditions": "bad"}});
        assert!(
            !is_pod_ready(&test_pod("p", json!({}), bad_conditions)),
            "non-array conditions not ready"
        );
        let other_type = json!({"status": {"conditions": [
            {"type": "Initialized", "status": "True"},
            {"type": "Ready", "status": "False"}
        ]}});
        assert!(
            !is_pod_ready(&test_pod("p", json!({}), other_type)),
            "only Ready brand counts"
        );
        let missing_status = json!({"status": {"conditions": [{"type": "Ready"}]}});
        assert!(
            !is_pod_ready(&test_pod("p", json!({}), missing_status)),
            "missing Ready status not ready"
        );
    }

    /// # Panics
    /// Panics when default or minAvailable budget math drifts.
    #[test]
    fn pdb_desired_healthy_defaults_and_min_available() {
        assert_eq!(
            desired_healthy(&Value::Null, 3),
            3,
            "null spec protects all"
        );
        assert_eq!(desired_healthy(&json!({}), 3), 3, "nil budgets protect all");
        assert_eq!(desired_healthy(&json!({}), 0), 0, "zero expected");
        assert_eq!(
            desired_healthy(&json!({}), -4),
            0,
            "negative expected clamped"
        );
        check_budget_cases(
            "minAvailable",
            &[
                (json!(0), 3, 0),
                (json!(2), 3, 2),
                (json!(5), 3, 5),
                (json!("0%"), 3, 0),
                (json!("25%"), 5, 2),
                (json!("50%"), 3, 2),
                (json!("100%"), 3, 3),
                (json!("50%"), 0, 0),
            ],
        );
    }

    /// # Panics
    /// Panics when desired healthy budget math drifts.
    fn check_budget_cases(field: &str, cases: &[(Value, i64, i64)]) {
        for (value, expected, want) in cases {
            let mut spec = serde_json::Map::new();
            spec.insert(field.to_owned(), value.clone());
            assert_eq!(
                desired_healthy(&Value::Object(spec), *expected),
                *want,
                "{field} {value} expected {expected}"
            );
        }
    }

    /// # Panics
    /// Panics when maxUnavailable budget math drifts from round-up rules.
    #[test]
    fn pdb_desired_healthy_max_unavailable() {
        check_budget_cases(
            "maxUnavailable",
            &[
                (json!(0), 3, 3),
                (json!(1), 3, 2),
                (json!(5), 3, 0),
                (json!("0%"), 3, 3),
                (json!("25%"), 5, 3),
                (json!("50%"), 3, 1),
                (json!("100%"), 3, 0),
                (json!("50%"), 0, 0),
            ],
        );
        let both = json!({"minAvailable": 1, "maxUnavailable": 1});
        assert_eq!(desired_healthy(&both, 3), 2, "maxUnavailable precedence");
    }

    /// # Panics
    /// Panics when invalid budget values weaken the default protection.
    #[test]
    fn pdb_desired_healthy_falls_back_to_full_protection() {
        for value in [
            json!(-1),
            json!(1.5),
            json!(true),
            json!("50"),
            json!("101%"),
            json!("abc%"),
            json!("%"),
        ] {
            let min_spec = json!({"minAvailable": value});
            assert_eq!(
                desired_healthy(&min_spec, 3),
                3,
                "invalid minAvailable {value}"
            );
            let max_spec = json!({"maxUnavailable": value});
            assert_eq!(
                desired_healthy(&max_spec, 3),
                3,
                "invalid maxUnavailable {value}"
            );
        }
        let null_budgets = json!({"minAvailable": null, "maxUnavailable": null});
        assert_eq!(
            desired_healthy(&null_budgets, 4),
            4,
            "null budgets protect all"
        );
    }

    /// # Panics
    /// Panics when terminal or non-matching PDB eviction checks drift.
    #[test]
    fn pdb_check_eviction_bypasses_terminal_and_unmatched_pods() {
        let pdb = test_pdb(
            "guard",
            json!({"selector": {"matchLabels": {"app": "web"}}}),
            pdb_counters(1, 1, 0),
        );
        let healthy = test_pod("web", json!({"app": "web"}), running_ready());
        let allowed = check_eviction(&[], &healthy, "2026-01-02T00:00:00Z");
        assert!(allowed.is_allowed(), "no PDB allows eviction");
        assert_eq!(allowed.denial(), None, "no denial without PDB");
        assert_eq!(allowed.updated_pdb(), None, "no PDB update without PDB");
        let other = test_pod("other", json!({"app": "api"}), running_ready());
        assert!(
            check_eviction(std::slice::from_ref(&pdb), &other, "now").is_allowed(),
            "non-matching RDB ignored"
        );
        let terminal = test_pod("web", json!({"app": "web"}), json!({"phase": "Succeeded"}));
        assert!(
            check_eviction(std::slice::from_ref(&pdb), &terminal, "now").is_allowed(),
            "terminal Pod skips PDB"
        );
        let mut deleting = healthy;
        set_path(
            &mut deleting,
            &["metadata", "deletionTimestamp"],
            json!("2026-01-01T00:00:00Z"),
        );
        assert!(
            check_eviction(std::slice::from_ref(&pdb), &deleting, "now").is_allowed(),
            "deleting Pod skips PDB"
        );
    }

    /// # Panics
    /// Panics when Pending Pods bypass PDB checks.
    #[test]
    fn pdb_check_eviction_checks_pending_pod() {
        let pdb = test_pdb(
            "guard",
            json!({"selector": {"matchLabels": {"app": "web"}}}),
            pdb_counters(2, 1, 0),
        );
        let pending = test_pod("web", json!({"app": "web"}), json!({"phase": "Pending"}));
        let blocked = check_eviction(std::slice::from_ref(&pdb), &pending, "now");
        assert!(!blocked.is_allowed(), "Pending Pod still checks PDB");
        assert_eq!(
            blocked.denial().map(EvictionDenial::code),
            Some(429),
            "Pending blocked code"
        );
    }

    /// # Panics
    /// Panics when multiple matching PDBs do not produce a failure denial.
    #[test]
    fn pdb_check_eviction_rejects_multiple_matching_pdbs() {
        let spec = json!({"selector": {}});
        let first = test_pdb("one", spec.clone(), pdb_counters(1, 1, 2));
        let second = test_pdb("two", spec, pdb_counters(1, 1, 2));
        let pod = test_pod("web", json!({}), running_ready());
        let blocked = check_eviction(&[first.clone(), second], &pod, "now");
        assert!(!blocked.is_allowed(), "multiple PDBs block");
        let Some(denial) = blocked.denial() else {
            return;
        };
        assert_eq!(denial.code(), 500, "multiple PDB code");
        assert_eq!(denial.reason(), "InternalError", "multiple PDB reason");
        assert_eq!(denial.message(), MULTIPLE_PDBS, "multiple PDB message");
        assert_eq!(denial.cause(), None, "multiple PDB has no cause");
        assert_eq!(blocked.updated_pdb(), None, "multiple PDB no update");
        let unmatched = test_pdb(
            "unmatched",
            json!({"selector": {"matchLabels": {"app": "api"}}}),
            pdb_counters(1, 1, 2),
        );
        let allowed = check_eviction(&[first, unmatched], &pod, "now");
        assert!(allowed.is_allowed(), "only matching PDB counts");
        assert!(allowed.updated_pdb().is_some(), "single PDB updates");
    }

    /// # Panics
    /// Panics when a processing PDB does not return a 429 denial.
    #[test]
    fn pdb_check_eviction_rejects_processing_pdb() {
        let pod = test_pod("web", json!({}), running_ready());
        let mut processing = test_pdb("slow", json!({"selector": {}}), pdb_counters(1, 1, 2));
        set_path(&mut processing, &["metadata", "generation"], json!(3));
        set_path(&mut processing, &["status", "observedGeneration"], json!(2));
        let blocked = check_eviction(&[processing], &pod, "now");
        assert!(!blocked.is_allowed(), "processing PDB blocks eviction");
        let Some(denial) = blocked.denial() else {
            return;
        };
        assert_eq!(denial.code(), 429, "processing code");
        assert_eq!(denial.reason(), "TooManyRequests", "processing reason");
        assert!(
            denial.message().contains("slow"),
            "processing message names PDB"
        );
        assert!(
            denial.message().contains("still being processed"),
            "processing message explains state"
        );
        let Some(cause) = denial.cause() else {
            return;
        };
        assert!(cause.contains("slow"), "processing cause names PDB");
        assert_eq!(blocked.updated_pdb(), None, "processing no update");
        let mut mismatch = test_pdb("short", json!({"selector": {}}), pdb_counters(1, 1, 2));
        set_path(&mut mismatch, &["metadata", "generation"], json!(2));
        set_path(&mut mismatch, &["status", "observedGeneration"], json!(1));
        assert!(
            !check_eviction(&[mismatch], &pod, "now").is_allowed(),
            "observedGeneration below generation blocks"
        );
    }

    /// # Panics
    /// Panics when processing checks do not precede unhealthy policy allowed.
    #[test]
    fn pdb_check_eviction_processing_precedes_unhealthy_policy() {
        let unready = test_pod("web", json!({}), running_unready());
        let mut always = test_pdb(
            "slow-always",
            json!({"selector": {}, "unhealthyPodEvictionPolicy": "AlwaysAllow"}),
            pdb_counters(1, 0, 2),
        );
        set_path(&mut always, &["metadata", "generation"], json!(2));
        set_path(&mut always, &["status", "observedGeneration"], json!(1));
        assert!(
            !check_eviction(&[always], &unready, "now").is_allowed(),
            "processing gate precedes unhealthy policy"
        );
    }

    /// # Panics
    /// Panics when unhealthy Pods are not allowed without budget consumption.
    #[test]
    fn pdb_check_eviction_unhealthy_allows_without_update() {
        let pod = test_pod("web", json!({}), running_unready());
        let allowed_spec = json!({
            "selector": {},
            "unhealthyPodEvictionPolicy": "AlwaysAllow"
        });
        let decision = check_eviction(
            &[test_pdb("p", allowed_spec, pdb_counters(2, 0, 1))],
            &pod,
            "now",
        );
        assert!(decision.is_allowed(), "AlwaysAllow allows unhealthy");
        assert_eq!(decision.updated_pdb(), None, "AlwaysAllow no update");
        let default_spec = json!({"selector": {}});
        let enough = check_eviction(
            &[test_pdb("p", default_spec, pdb_counters(2, 2, 1))],
            &pod,
            "now",
        );
        assert!(
            enough.is_allowed(),
            "default policy allows when healthy enough"
        );
        assert_eq!(enough.updated_pdb(), None, "default allow no update");
        let explicit = json!({"selector": {}, "unhealthyPodEvictionPolicy": "IfHealthyBudget"});
        let healthy_budget = check_eviction(
            &[test_pdb("p", explicit, pdb_counters(1, 1, 0))],
            &pod,
            "now",
        );
        assert!(
            healthy_budget.is_allowed(),
            "IfHealthyBudget allows healthy enough"
        );
        assert_eq!(
            healthy_budget.updated_pdb(),
            None,
            "IfHealthyBudget no update"
        );
    }

    /// # Panics
    /// Panics when unhealthy Pods below desired healthy are not blocked.
    #[test]
    fn pdb_check_eviction_unhealthy_blocks_below_budget() {
        let pod = test_pod("web", json!({}), running_unready());
        let mut spec = json!({"selector": {}});
        let blocked = check_eviction(
            &[test_pdb("p", spec.clone(), pdb_counters(2, 1, 5))],
            &pod,
            "now",
        );
        assert!(!blocked.is_allowed(), "unhealthy below desired blocks");
        let Some(denial) = blocked.denial() else {
            return;
        };
        assert_eq!(denial.code(), 429, "unhealthy blocked code");
        assert_eq!(
            denial.message(),
            EVICTION_DENIED,
            "unhealthy blocked message"
        );
        assert!(
            denial
                .cause()
                .is_some_and(|cause| cause.contains("needs 2 healthy pods and has 1 currently")),
            "unhealthy cause counters"
        );
        let zero_desired = check_eviction(
            &[test_pdb("p", spec.clone(), pdb_counters(0, 0, 5))],
            &pod,
            "now",
        );
        assert!(
            !zero_desired.is_allowed(),
            "requires positive desiredHealthy"
        );
        set_path(&mut spec, &["unhealthyPodEvictionPolicy"], json!("Unknown"));
        let unknown = check_eviction(&[test_pdb("p", spec, pdb_counters(1, 0, 1))], &pod, "now");
        assert!(!unknown.is_allowed(), "unknown policy defaults to budget");
    }

    /// # Panics
    /// Panics when healthy eviction budget blocking drifts.
    #[test]
    fn pdb_check_eviction_healthy_blocked_when_zero() {
        let pod = test_pod("web", json!({"app": "web"}), running_ready());
        for allowed in [0_i64, -1] {
            let pdb = test_pdb("p", json!({"selector": {}}), pdb_counters(2, 1, allowed));
            let blocked = check_eviction(&[pdb], &pod, "2026-01-02T00:00:00Z");
            assert!(!blocked.is_allowed(), "allowed {allowed} blocks");
            let denial = blocked.denial();
            assert_eq!(denial.map(EvictionDenial::code), Some(429), "blocked code");
            assert_eq!(
                denial.map(EvictionDenial::message),
                Some(EVICTION_DENIED),
                "message"
            );
            assert_eq!(
                denial.and_then(EvictionDenial::cause),
                Some("The disruption budget p needs 2 healthy pods and has 1 currently"),
                "blocked cause"
            );
            assert_eq!(blocked.updated_pdb(), None, "blocked no update");
        }
        let missing_status = json!({
            "apiVersion": "policy/v1",
            "kind": "PodDisruptionBudget",
            "metadata": {"name": "p", "generation": 0},
            "spec": {"selector": {}}
        });
        assert!(
            !check_eviction(&[missing_status], &pod, "now").is_allowed(),
            "missing status means zero allowed"
        );
    }

    /// # Panics
    /// Panics when healthy eviction budget decrement or disruption record drifts.
    #[test]
    fn pdb_check_eviction_healthy_decrements_and_records_disruption() {
        let pod = test_pod("web", json!({"app": "web"}), running_ready());
        let now = "2026-01-02T00:00:00Z";
        let mut status = pdb_counters(1, 2, 1);
        set_path(
            &mut status,
            &["disruptedPods"],
            json!({"older": "2026-01-01T00:00:00Z"}),
        );
        let pdb = test_pdb("web", json!({"selector": {}}), status);
        let decision = check_eviction(std::slice::from_ref(&pdb), &pod, now);
        assert!(decision.is_allowed(), "allowed eviction");
        let Some(updated) = decision.updated_pdb() else {
            return;
        };
        assert_eq!(original_allowed(&pdb), Some(1), "source PDB untouched");
        assert_eq!(
            updated.pointer("/status/disruptionsAllowed"),
            Some(&json!(0)),
            "budget decremented"
        );
        assert_eq!(
            updated.pointer("/status/disruptedPods/older"),
            Some(&json!("2026-01-01T00:00:00Z")),
            "prior disrupted pod preserved"
        );
        assert_eq!(
            updated.pointer("/status/disruptedPods/web"),
            Some(&json!(now)),
            "pod recorded"
        );
    }

    /// # Panics
    /// Panics when the DisruptionAllowed condition update drifts.
    #[test]
    fn pdb_check_eviction_healthy_updates_disruption_condition() {
        let pod = test_pod("web", json!({"app": "web"}), running_ready());
        let now = "2026-01-02T00:00:00Z";
        let mut status = pdb_counters(1, 2, 1);
        set_path(
            &mut status,
            &["conditions"],
            json!([
                {"type": "Other", "status": "True", "observedGeneration": 1,
                 "lastTransitionTime": "2025-01-01T00:00:00Z", "reason": "Stable", "message": "keep"},
                {"type": "DisruptionAllowed", "status": "True", "observedGeneration": 1,
                 "lastTransitionTime": "2025-01-01T00:00:00Z", "reason": "SufficientPods",
                 "message": "enough"}
            ]),
        );
        let pdb = test_pdb("web", json!({"selector": {}}), status);
        let decision = check_eviction(&[pdb], &pod, now);
        let Some(updated) = decision.updated_pdb() else {
            return;
        };
        assert_eq!(
            updated.pointer("/status/conditions/0/message"),
            Some(&json!("keep")),
            "other condition kept"
        );
        let expected = json!({
            "type": "DisruptionAllowed",
            "status": "False",
            "observedGeneration": 1,
            "lastTransitionTime": now,
            "reason": "InsufficientPods",
            "message": ""
        });
        assert_eq!(
            updated.pointer("/status/conditions/1"),
            Some(&expected),
            "DisruptionAllowed condition updated"
        );
    }

    fn original_allowed(pdb: &Value) -> Option<i64> {
        pdb.pointer("/status/disruptionsAllowed")
            .and_then(Value::as_i64)
    }

    /// # Panics
    /// Panics when healthy eviction leaves extra budget or conditions wrong.
    #[test]
    fn pdb_check_eviction_healthy_budget_preserves_conditions_above_zero() {
        let pod = test_pod("web", json!({}), running_ready());
        let now = "2026-01-02T00:00:00Z";
        let mut status = pdb_counters(1, 3, 2);
        set_path(
            &mut status,
            &["conditions"],
            json!([
                {"type": "DisruptionAllowed", "status": "True", "observedGeneration": 1,
                 "lastTransitionTime": "2025-01-01T00:00:00Z", "reason": "SufficientPods",
                 "message": "enough"}
            ]),
        );
        let pdb = test_pdb("web", json!({"selector": {}}), status);
        let decision = check_eviction(std::slice::from_ref(&pdb), &pod, now);
        assert!(decision.is_allowed(), "allowed with spare budget");
        let Some(updated) = decision.updated_pdb() else {
            return;
        };
        assert_eq!(
            updated.pointer("/status/disruptionsAllowed"),
            Some(&json!(1)),
            "budget decremented by one"
        );
        assert_eq!(
            updated.pointer("/status/conditions/0/status"),
            Some(&json!("True")),
            "condition unchanged above zero"
        );
        assert_eq!(
            updated.pointer("/status/conditions/0/lastTransitionTime"),
            Some(&json!("2025-01-01T00:00:00Z")),
            "condition timestamp preserved"
        );
        assert_eq!(
            updated.pointer("/status/disruptedPods/web"),
            Some(&json!(now)),
            "disrupted pod recorded"
        );
    }

    /// # Panics
    /// Panics when same-status condition updates do not preserve transition time.
    #[test]
    fn pdb_check_eviction_preserves_same_status_transition_time() {
        let pod = test_pod("web", json!({}), running_ready());
        let now = "2026-03-01T00:00:00Z";
        let mut status = pdb_counters(1, 2, 1);
        set_path(
            &mut status,
            &["conditions"],
            json!([
                {"type": "DisruptionAllowed", "status": "False", "observedGeneration": 1,
                 "lastTransitionTime": "2025-05-05T00:00:00Z", "reason": "OldReason",
                 "message": "old"}
            ]),
        );
        let pdb = test_pdb("web", json!({"selector": {}}), status);
        let decision = check_eviction(&[pdb], &pod, now);
        let Some(updated) = decision.updated_pdb() else {
            return;
        };
        assert_eq!(
            updated.pointer("/status/conditions/0/status"),
            Some(&json!("False")),
            "false"
        );
        assert_eq!(
            updated.pointer("/status/conditions/0/lastTransitionTime"),
            Some(&json!("2025-05-05T00:00:00Z")),
            "same status keeps timestamp"
        );
        assert_eq!(
            updated.pointer("/status/conditions/0/reason"),
            Some(&json!("InsufficientPods")),
            "reason"
        );
        assert_eq!(
            updated
                .pointer("/status/conditions")
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(1),
            "no duplicate condition"
        );
    }

    /// # Panics
    /// Panics when a changed condition does not refresh transition time.
    #[test]
    fn pdb_check_eviction_updates_changed_condition_timestamp() {
        let pod = test_pod("web", json!({}), running_ready());
        let now = "2026-03-01T00:00:00Z";
        let mut status = pdb_counters(1, 2, 1);
        set_path(
            &mut status,
            &["conditions"],
            json!([
                {"type": "DisruptionAllowed", "status": "True", "observedGeneration": 1,
                 "lastTransitionTime": "2025-05-05T00:00:00Z", "reason": "SufficientPods",
                 "message": "old"}
            ]),
        );
        let pdb = test_pdb("web", json!({"selector": {}}), status);
        let decision = check_eviction(&[pdb], &pod, now);
        let Some(updated) = decision.updated_pdb() else {
            return;
        };
        assert_eq!(
            updated.pointer("/status/conditions/0/lastTransitionTime"),
            Some(&json!(now)),
            "changed status updates timestamp"
        );
    }

    /// # Panics
    /// Panics when an empty condition timestamp is not replaced.
    #[test]
    fn pdb_check_eviction_replaces_empty_condition_timestamp() {
        let pod = test_pod("web", json!({}), running_ready());
        let now = "2026-03-01T00:00:00Z";
        let mut status = pdb_counters(1, 2, 1);
        set_path(
            &mut status,
            &["conditions"],
            json!([
                {"type": "DisruptionAllowed", "status": "False", "observedGeneration": 1,
                 "lastTransitionTime": "", "reason": "OldReason", "message": "old"}
            ]),
        );
        let pdb = test_pdb("web", json!({"selector": {}}), status);
        let decision = check_eviction(&[pdb], &pod, now);
        let Some(updated) = decision.updated_pdb() else {
            return;
        };
        assert_eq!(
            updated.pointer("/status/conditions/0/lastTransitionTime"),
            Some(&json!(now)),
            "empty transition time replaced"
        );
    }

    fn ready_pod(name: &str, app: &str) -> Value {
        test_pod(name, json!({"app": app}), running_ready())
    }

    fn unready_pod(name: &str, app: &str) -> Value {
        test_pod(name, json!({"app": app}), running_unready())
    }

    fn status_pdb(spec: Value, status: Value) -> Value {
        test_pdb("web", spec, status)
    }

    /// # Panics
    /// Panics when minAvailable counts, accessors, or True conditions drift.
    #[test]
    fn pdb_status_compute_counts_and_min_available() {
        let pdb = status_pdb(
            json!({"minAvailable": 1, "selector": {"matchLabels": {"app": "web"}}}),
            json!({}),
        );
        let mut other_ns = ready_pod("other-ns", "web");
        set_path(&mut other_ns, &["metadata", "namespace"], json!("other"));
        let pods = vec![
            ready_pod("one", "web"),
            ready_pod("two", "web"),
            unready_pod("three", "web"),
            test_pod("done", json!({"app": "web"}), json!({"phase": "Succeeded"})),
            ready_pod("other-app", "api"),
            other_ns,
        ];
        let now = "2026-01-02T00:00:00Z";
        let status = compute_pdb_status(&pdb, &pods, now);
        assert_eq!(
            status.expected_pods(),
            3,
            "expected excludes terminal/other"
        );
        assert_eq!(status.current_healthy(), 2, "current healthy ready running");
        assert_eq!(status.desired_healthy(), 1, "minAvailable desired");
        assert_eq!(status.disruptions_allowed(), 1, "disruptions allowed");
        assert_eq!(status.observed_generation(), 1, "generation observed");
        assert_eq!(status.disrupted_pods(), None, "no disrupted pods");
        let value = status.into_value();
        assert_eq!(
            value.pointer("/desiredHealthy"),
            Some(&json!(1)),
            "into_value"
        );
        assert_eq!(
            value.pointer("/conditions/0/status"),
            Some(&json!("True")),
            "condition status"
        );
    }

    /// # Panics
    /// Panics when status ignores the PDB metadata generation.
    #[test]
    fn pdb_status_compute_uses_pdb_generation() {
        let mut pdb = status_pdb(
            json!({"minAvailable": 1, "selector": {"matchLabels": {"app": "web"}}}),
            json!({}),
        );
        set_path(&mut pdb, &["metadata", "generation"], json!(3));
        let status = compute_pdb_status(&pdb, &[], "2026-01-02T00:00:00Z");
        assert_eq!(status.observed_generation(), 3, "generation accessor");
        assert_eq!(
            status.value().pointer("/observedGeneration"),
            Some(&json!(3)),
            "status generation"
        );
        assert_eq!(
            status.value().pointer("/conditions/0/observedGeneration"),
            Some(&json!(3)),
            "condition generation"
        );
    }

    /// # Panics
    /// Panics when computed budgets for min/max/nil specs drift.
    #[test]
    fn pdb_status_compute_budget_variants() {
        let pods = vec![
            ready_pod("one", "web"),
            ready_pod("two", "web"),
            unready_pod("three", "web"),
            unready_pod("four", "web"),
        ];
        let cases = [
            (json!({"maxUnavailable": 1}), 4, 3, 0),
            (json!({"maxUnavailable": "50%"}), 4, 2, 0),
            (json!({"minAvailable": "50%"}), 4, 2, 0),
            (json!({"minAvailable": 2}), 4, 2, 0),
            (json!({}), 4, 4, 0),
            (json!({"minAvailable": 1}), 4, 1, 1),
        ];
        for (budget, expected, desired, allowed) in cases {
            let mut spec = serde_json::Map::new();
            spec.insert("selector".into(), json!({"matchLabels": {"app": "web"}}));
            if let Some(object) = budget.as_object() {
                for (key, value) in object {
                    spec.insert(key.clone(), value.clone());
                }
            }
            let pdb = status_pdb(Value::Object(spec), json!({}));
            let status = compute_pdb_status(&pdb, &pods, "2026-01-02T00:00:00Z");
            assert_eq!(status.expected_pods(), expected, "expected {budget}");
            assert_eq!(status.desired_healthy(), desired, "desired {budget}");
            assert_eq!(status.disruptions_allowed(), allowed, "allowed {budget}");
        }
    }

    /// # Panics
    /// Panics when unhealthy, pending, deleting, or terminal Pods count wrongly.
    #[test]
    fn pdb_status_compute_pod_health_classes() {
        let pdb = status_pdb(
            json!({"minAvailable": 1, "selector": {"matchLabels": {"app": "web"}}}),
            json!({}),
        );
        let mut deleting = ready_pod("deleting", "web");
        set_path(
            &mut deleting,
            &["metadata", "deletionTimestamp"],
            json!("2026-01-01T00:00:00Z"),
        );
        let pending_ready = test_pod("pending", json!({"app": "web"}), running_ready());
        let mut pending = pending_ready;
        set_path(&mut pending, &["status", "phase"], json!("Pending"));
        let pods = vec![
            ready_pod("healthy", "web"),
            pending,
            unready_pod("unready", "web"),
            deleting,
            test_pod(
                "succeeded",
                json!({"app": "web"}),
                json!({"phase": "Succeeded"}),
            ),
            test_pod("failed", json!({"app": "web"}), json!({"phase": "Failed"})),
        ];
        let status = compute_pdb_status(&pdb, &pods, "2026-01-02T00:00:00Z");
        assert_eq!(status.expected_pods(), 4, "non-terminal matching pods");
        assert_eq!(
            status.current_healthy(),
            1,
            "only running ready non-deleting"
        );
        assert_eq!(
            status.disruptions_allowed(),
            0,
            "desired wins over one healthy"
        );
    }

    /// # Panics
    /// Panics when disruptedPods pruning or healthy exclusion drifts.
    #[test]
    fn pdb_status_compute_prunes_disrupted_pods() {
        let mut pdb = status_pdb(
            json!({"minAvailable": 1, "selector": {"matchLabels": {"app": "web"}}}),
            json!({}),
        );
        set_path(
            &mut pdb,
            &["status", "disruptedPods"],
            json!({
                "active": "2026-01-10T11:59:00Z",
                "boundary": "2026-01-10T11:58:00Z",
                "expired": "2026-01-10T11:57:59Z",
                "terminal": "2026-01-10T11:59:30Z",
                "gone": "2026-01-10T11:59:00Z",
                "bad": "not-a-time"
            }),
        );
        let pods = vec![
            ready_pod("active", "web"),
            ready_pod("boundary", "web"),
            ready_pod("expired", "web"),
            test_pod(
                "terminal",
                json!({"app": "web"}),
                json!({"phase": "Failed"}),
            ),
            ready_pod("bad", "web"),
        ];
        let status = compute_pdb_status(&pdb, &pods, "2026-01-10T12:00:00Z");
        assert_eq!(status.expected_pods(), 4, "terminal excluded from expected");
        assert_eq!(status.current_healthy(), 2, "active/boundary excluded");
        assert_eq!(status.disruptions_allowed(), 1, "minAvailable one");
        assert_eq!(
            status
                .disrupted_pods()
                .map(|map| map.keys().cloned().collect::<Vec<_>>()),
            Some(vec!["active".to_owned(), "boundary".to_owned()]),
            "only live timestamps kept"
        );
    }

    /// # Panics
    /// Panics when an unparseable current time prunes timestamps.
    #[test]
    fn pdb_status_compute_invalid_now_keeps_timestamps() {
        let mut pdb = status_pdb(
            json!({"minAvailable": 1, "selector": {"matchLabels": {"app": "web"}}}),
            json!({}),
        );
        set_path(
            &mut pdb,
            &["status", "disruptedPods"],
            json!({"active": "2026-01-10T11:59:00Z"}),
        );
        let pods = vec![ready_pod("active", "web")];
        let status = compute_pdb_status(&pdb, &pods, "not-a-time");
        assert!(
            status
                .disrupted_pods()
                .is_some_and(|map| map.contains_key("active")),
            "unparseable now keeps active timestamps"
        );
    }

    /// # Panics
    /// Panics when non-owned PDB conditions are dropped or duplicated.
    #[test]
    fn pdb_status_compute_preserves_non_owned_conditions() {
        let mut pdb = status_pdb(
            json!({"minAvailable": 1, "selector": {"matchLabels": {"app": "web"}}}),
            json!({}),
        );
        let condition = json!({
            "type": "Other",
            "status": "True",
            "lastTransitionTime": "2020-01-01T00:00:00Z",
            "reason": "Stable",
            "message": "keep"
        });
        set_path(
            &mut pdb,
            &["status", "conditions"],
            json!([
                condition,
                {"type": "DisruptionAllowed", "status": "True", "observedGeneration": 1,
                 "lastTransitionTime": "2020-02-02T00:00:00Z", "reason": "Old",
                 "message": "kept"}
            ]),
        );
        let pods = vec![ready_pod("one", "web"), ready_pod("two", "web")];
        let status = compute_pdb_status(&pdb, &pods, "2026-01-02T00:00:00Z");
        assert_eq!(
            status.value().pointer("/conditions/0"),
            Some(&condition),
            "non-owned condition preserved"
        );
        assert_eq!(
            status
                .value()
                .pointer("/conditions")
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(2),
            "no duplicate condition"
        );
    }

    /// # Panics
    /// Panics when same-status condition preservation drifts.
    #[test]
    fn pdb_status_compute_preserves_same_status_transition() {
        let mut pdb = status_pdb(
            json!({"minAvailable": 1, "selector": {"matchLabels": {"app": "web"}}}),
            json!({}),
        );
        set_path(
            &mut pdb,
            &["status", "conditions"],
            json!([{
                "type": "DisruptionAllowed", "status": "True", "observedGeneration": 1,
                "lastTransitionTime": "2020-02-02T00:00:00Z", "reason": "Old",
                "message": "kept"
            }]),
        );
        let pods = vec![ready_pod("one", "web"), ready_pod("two", "web")];
        let status = compute_pdb_status(&pdb, &pods, "2026-01-02T00:00:00Z");
        let updated = status.value().pointer("/conditions/0");
        assert_eq!(
            updated.and_then(|c| c.pointer("/lastTransitionTime")),
            Some(&json!("2020-02-02T00:00:00Z")),
            "unchanged status keeps timestamp"
        );
        assert_eq!(
            updated.and_then(|c| c.pointer("/reason")),
            Some(&json!("SufficientPods")),
            "reason refreshed"
        );
        assert_eq!(
            updated.and_then(|c| c.pointer("/message")),
            Some(&json!("kept")),
            "unchanged status keeps message"
        );
    }

    /// # Panics
    /// Panics when condition status changes drift.
    #[test]
    fn pdb_status_compute_updates_condition_changes() {
        let mut pdb = status_pdb(
            json!({"minAvailable": 1, "selector": {"matchLabels": {"app": "web"}}}),
            json!({}),
        );
        set_path(
            &mut pdb,
            &["status", "conditions"],
            json!([
                {"type": "DisruptionAllowed", "status": "True", "observedGeneration": 1,
                 "lastTransitionTime": "2020-02-02T00:00:00Z", "reason": "SufficientPods",
                 "message": "old"}
            ]),
        );
        let pods = vec![unready_pod("one", "web")];
        let now = "2026-01-02T00:00:00Z";
        let status = compute_pdb_status(&pdb, &pods, now);
        let condition = status.value().pointer("/conditions/0");
        assert_eq!(
            condition.and_then(|c| c.pointer("/status")),
            Some(&json!("False")),
            "changed status"
        );
        assert_eq!(
            condition.and_then(|c| c.pointer("/reason")),
            Some(&json!("InsufficientPods")),
            "changed reason"
        );
        assert_eq!(
            condition.and_then(|c| c.pointer("/lastTransitionTime")),
            Some(&json!(now)),
            "changed status gets new timestamp"
        );
        assert_eq!(
            condition.and_then(|c| c.pointer("/message")),
            Some(&json!("")),
            "changed status clears message"
        );
    }

    /// # Panics
    /// Panics when zero expected Pods do not use the NoPods reason.
    #[test]
    fn pdb_status_compute_reports_no_pods() {
        let pdb = status_pdb(
            json!({"minAvailable": 1, "selector": {"matchLabels": {"app": "web"}}}),
            json!({}),
        );
        let empty = compute_pdb_status(&pdb, &[], "2026-01-02T00:00:00Z");
        assert_eq!(
            empty.value().pointer("/conditions/0/status"),
            Some(&json!("False")),
            "no pods condition false"
        );
        assert_eq!(
            empty.value().pointer("/conditions/0/reason"),
            Some(&json!("NoPods")),
            "zero expected pods reason"
        );
    }
}
