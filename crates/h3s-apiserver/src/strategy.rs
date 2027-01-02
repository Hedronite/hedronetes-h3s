//! Resource strategies for the M1 workload API. Runtime admission is separate.
use super::{resources::Resource, Failure, Result};
use h3s_api::pod_profile::PodRuntimeProfile;
use serde_json::{json, Value};
use std::collections::BTreeSet;

fn invalid(message: &str) -> Failure {
    Failure::new(422, "Invalid", message)
}

fn pod_images_only(old: &Value, new: &Value) -> bool {
    let mut allowed = old["spec"].clone();
    for field in ["containers", "initContainers"] {
        keep_images(&mut allowed, field, &new["spec"]);
    }
    allowed == new["spec"]
}

fn keep_images(allowed: &mut Value, field: &str, new_spec: &Value) {
    if let (Some(before), Some(after)) = (
        allowed.get_mut(field).and_then(Value::as_array_mut),
        new_spec[field].as_array(),
    ) {
        if before.len() == after.len() {
            for (a, b) in before.iter_mut().zip(after) {
                a["image"] = b["image"].clone();
            }
        }
    }
}

fn status_default(kind: &str) -> Value {
    match kind {
        "Namespace" => json!({"phase":"Active"}),
        "Pod" => json!({"phase":"Pending"}),
        "PersistentVolumeClaim" => json!({"phase":"Pending"}),
        "PodDisruptionBudget" => json!({
            "currentHealthy": 0,
            "desiredHealthy": 0,
            "disruptionsAllowed": 0,
            "expectedPods": 0
        }),
        _ => json!({}),
    }
}
fn default(value: &mut Value, key: &str, fallback: Value) {
    if value.get(key).is_none_or(Value::is_null)
        || (fallback.is_string() && value[key].as_str() == Some(""))
    {
        value[key] = fallback;
    }
}
/// # Errors
/// Returns an error when the operation or validation fails.
fn one_of(value: &Value, choices: &[&str], field: &str) -> Result<()> {
    if !value.as_str().is_some_and(|v| choices.contains(&v)) {
        return Err(invalid(field));
    }
    Ok(())
}

/// Copy `key` from `from`, leaving it absent rather than null when unset so
/// the once-normalized object stays canonical without another round-trip.
fn copy(value: &mut Value, key: &str, from: &Value) {
    match from.get(key).filter(|v| !v.is_null()) {
        Some(v) => value[key] = v.clone(),
        None => {
            if let Some(object) = value.as_object_mut() {
                object.remove(key);
            }
        }
    }
}
/// # Errors
/// Returns an error when the operation or validation fails.
/// `value` is already normalized by the write pipeline; every default and
/// copy below keeps it typed so no further k8s-openapi round-trip is needed.
pub(crate) fn prepare(
    resource: Resource,
    mut value: Value,
    old: Option<&Value>,
    status: bool,
) -> Result<Value> {
    if status {
        if let ("Namespace", Some(old)) = (resource.kind, old) {
            prepare_namespace_status(&mut value, old)?;
            return Ok(value);
        }
        prepare_status(&mut value, old, resource.kind)?;
        return Ok(value);
    }
    prepare_non_status(&resource, &mut value, old)?;
    Ok(value)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn prepare_non_status(resource: &Resource, value: &mut Value, old: Option<&Value>) -> Result<()> {
    if resource.has_status() {
        value["status"] = old
            .and_then(|old| {
                old.get("status")
                    .filter(|status| !status.is_null())
                    .cloned()
            })
            .unwrap_or_else(|| status_default(resource.kind));
    }
    if resource.kind == "Service" {
        super::services::normalize_transition(value, old);
    }
    prepare_kind(*resource, value, old)?;
    check_existing(value, old, resource.kind)?;
    update_generation(*resource, value, old)
}

/// # Errors
/// Returns 422 when Namespace status metadata carries an invalid PSA setting.
fn prepare_namespace_status(value: &mut Value, old: &Value) -> Result<()> {
    let rv = crate::json_at(value, &["metadata", "resourceVersion"]).clone();
    let mut metadata = crate::json_at(old, &["metadata"]).clone();
    for field in ["labels", "annotations"] {
        if let Some(incoming) = value.get("metadata").and_then(|meta| meta.get(field)) {
            crate::json_set(&mut metadata, &[field], incoming.clone());
        }
    }
    crate::json_set(&mut metadata, &["resourceVersion"], rv);
    crate::json_set(value, &["metadata"], metadata);
    copy(value, "spec", old);
    crate::admission::namespace(value)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn prepare_status(value: &mut Value, old: Option<&Value>, kind: &str) -> Result<()> {
    let old = old.ok_or_else(|| invalid("status updates require an existing object"))?;
    let rv = crate::json_at(value, &["metadata", "resourceVersion"]).clone();
    // Node status writers (including Flannel) and Service status lifecycle
    // updates may change labels/annotations. Node admission still enforces
    // ownership and administrative labels; other status resources stay frozen.
    copy(value, "spec", old);
    if kind != "Node" {
        prepare_status_metadata(value, old, kind);
    }
    crate::json_set(value, &["metadata", "resourceVersion"], rv);
    if kind == "Pod" && !crate::json_at(value, &["status", "phase"]).is_null() {
        one_of(
            crate::json_at(value, &["status", "phase"]),
            &["Pending", "Running", "Succeeded", "Failed", "Unknown"],
            "invalid Pod status.phase",
        )?;
    }
    validate_pdb_status(value, kind)
}

/// # Errors
/// Returns 422 when a PodDisruptionBudget status is invalid.
fn validate_pdb_status(value: &Value, kind: &str) -> Result<()> {
    if kind != "PodDisruptionBudget" {
        return Ok(());
    }
    h3s_api::pdb::validate_status(crate::json_at(value, &["status"]))
        .map_err(|error| invalid(error.message()))
}

fn prepare_status_metadata(value: &mut Value, old: &Value, kind: &str) {
    const MERGE_METADATA_KINDS: &[&str] = &[
        "Service",
        "Ingress",
        "CronJob",
        "Job",
        "DaemonSet",
        "StatefulSet",
        "Deployment",
        "ReplicaSet",
        "PersistentVolume",
        "PersistentVolumeClaim",
        "CertificateSigningRequest",
    ];
    if !MERGE_METADATA_KINDS.contains(&kind) {
        value["metadata"] = old["metadata"].clone();
        return;
    }
    let mut metadata = old.get("metadata").cloned().unwrap_or_else(|| json!({}));
    for field in ["labels", "annotations"] {
        if let Some(incoming) = value.get("metadata").and_then(|meta| meta.get(field)) {
            crate::json_set(&mut metadata, &[field], incoming.clone());
        }
    }
    crate::json_set(value, &["metadata"], metadata);
}

/// # Errors
/// Returns 422 Invalid when a ConfigMap or Secret map contains an empty key.
fn validate_map_keys(value: &Value, kind: &str) -> Result<()> {
    for field in ["data", "stringData"] {
        let empty = value
            .get(field)
            .and_then(Value::as_object)
            .is_some_and(|map| map.contains_key(""));
        if empty {
            let message = format!("{kind} {field} contains an empty key");
            return Err(invalid(&message));
        }
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn prepare_kind(resource: Resource, value: &mut Value, old: Option<&Value>) -> Result<()> {
    if matches!(
        resource.kind,
        "Event" | "IngressClass" | "ConfigMap" | "Secret"
    ) {
        return prepare_special_kind(resource.kind, value, old);
    }
    if matches!(
        resource.kind,
        "Pod" | "Deployment" | "ReplicaSet" | "DaemonSet" | "StatefulSet" | "Job" | "CronJob"
    ) {
        return prepare_workload(resource.kind, value);
    }
    if matches!(
        resource.kind,
        "Service" | "Ingress" | "EndpointSlice" | "NetworkPolicy"
    ) {
        return prepare_network(resource.kind, value);
    }
    if resource.kind == "PodDisruptionBudget" {
        let spec = value.get("spec").unwrap_or(&Value::Null);
        return h3s_api::pdb::validate_spec(spec).map_err(|error| invalid(error.message()));
    }
    prepare_storage(resource.kind, value, old)
}

/// # Errors
/// Returns 422 when a special kind's object or map key is invalid.
fn prepare_special_kind(kind: &str, value: &mut Value, old: Option<&Value>) -> Result<()> {
    if kind == "Event" {
        return prepare_event(value);
    }
    if kind == "IngressClass" {
        return prepare_ingress_class(value, old);
    }
    validate_map_keys(value, kind)
}

/// # Errors
/// Returns 422 when a namespaced Event targets a different namespace.
fn prepare_event(value: &Value) -> Result<()> {
    let namespace = crate::json_at(value, &["metadata", "namespace"])
        .as_str()
        .unwrap_or("");
    let targets = [
        (
            "involvedObject",
            crate::json_at(value, &["involvedObject", "namespace"])
                .as_str()
                .unwrap_or(""),
        ),
        (
            "regarding",
            crate::json_at(value, &["regarding", "namespace"])
                .as_str()
                .unwrap_or(""),
        ),
    ];
    let mismatch = targets
        .iter()
        .filter(|(_, target)| target.bytes().next().is_some())
        .find(|(_, target)| *target != namespace);
    if let Some((field, _)) = mismatch {
        let message = format!("Event {field}.namespace must match metadata.namespace");
        return Err(invalid(&message));
    }
    Ok(())
}

/// # Errors
/// Returns 422 when IngressClass spec.controller is invalid or changes on update.
fn prepare_ingress_class(value: &Value, old: Option<&Value>) -> Result<()> {
    let controller = crate::json_at(value, &["spec", "controller"])
        .as_str()
        .unwrap_or("");
    if !valid_ingress_controller(controller) {
        return Err(invalid(
            "IngressClass spec.controller must be a domain-prefixed path",
        ));
    }
    if let Some(old) = old {
        let previous = crate::json_at(old, &["spec", "controller"])
            .as_str()
            .unwrap_or("");
        if previous != controller {
            return Err(invalid("IngressClass spec.controller is immutable"));
        }
    }
    Ok(())
}

fn valid_ingress_controller(controller: &str) -> bool {
    let Some((domain, path)) = controller.split_once('/') else {
        return false;
    };
    if controller.as_bytes().get(250).is_some() {
        return false;
    }
    !domain.is_empty() && !path.is_empty() && super::resources::valid_name(domain)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn workload_spec(value: &mut Value) -> Result<&mut Value> {
    let spec = value
        .get_mut("spec")
        .filter(|spec| spec.is_object())
        .ok_or_else(|| invalid("spec is required"))?;
    default(spec, "replicas", json!(1));
    if spec["replicas"]
        .as_i64()
        .is_none_or(|replicas| replicas < 0)
    {
        return Err(invalid("replicas must be nonnegative"));
    }
    Ok(spec)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn prepare_template(spec: &mut Value) -> Result<()> {
    let selector = spec["selector"].clone();
    let template = spec
        .get_mut("template")
        .filter(|template| template.is_object())
        .ok_or_else(|| invalid("template is required"))?;
    pod(&mut template["spec"])?;
    if crate::json_at(template, &["spec", "restartPolicy"]) != "Always" {
        return Err(invalid("workload template restartPolicy must be Always"));
    }
    PodRuntimeProfile
        .check(&template["spec"])
        .map_err(|error| {
            invalid(&format!(
                "template cannot run under the {} runtime profile ({}): {error}",
                PodRuntimeProfile::NAME,
                PodRuntimeProfile::CONTRACT_SET
            ))
        })?;
    selector_matches(&selector, crate::json_at(template, &["metadata", "labels"]))
}

/// # Errors
/// Returns 422 when `field` is present and not a nonnegative integer.
fn require_nonneg_opt(spec: &Value, field: &str) -> Result<()> {
    if let Some(val) = spec.get(field).filter(|v| !v.is_null()) {
        if val.as_i64().is_none_or(|n| n < 0) {
            return Err(invalid(&format!("{field} must be nonnegative")));
        }
    }
    Ok(())
}

/// # Errors
/// Returns 422 when the container list at `path` is missing or empty.
fn require_containers_at(value: &Value, path: &[&str]) -> Result<()> {
    if crate::json_at(value, path)
        .as_array()
        .is_none_or(Vec::is_empty)
    {
        return Err(invalid("at least one container is required"));
    }
    Ok(())
}

/// # Errors
/// Returns 422 when containers are missing or selector disagrees with template labels.
fn require_selector_and_containers(spec: &Value) -> Result<()> {
    require_containers_at(spec, &["template", "spec", "containers"])?;
    let labels = crate::json_at(spec, &["template", "metadata", "labels"]);
    selector_matches(crate::json_at(spec, &["selector"]), labels)
}

/// # Errors
/// Returns 422 when the DaemonSet spec, containers, or selector are invalid.
fn prepare_daemonset(value: &mut Value) -> Result<()> {
    let spec = value
        .get_mut("spec")
        .filter(|s| s.is_object())
        .ok_or_else(|| invalid("DaemonSet spec is required"))?;
    require_selector_and_containers(spec)?;
    default(spec, "updateStrategy", json!({}));
    if let Some(strat) = spec.get_mut("updateStrategy") {
        default(strat, "type", json!("RollingUpdate"));
    }
    Ok(())
}

/// # Errors
/// Returns 422 when the StatefulSet spec, serviceName, replicas, or selector are invalid.
fn prepare_statefulset(value: &mut Value) -> Result<()> {
    let spec = workload_spec(value)?;
    if crate::json_at(spec, &["serviceName"])
        .as_str()
        .is_none_or(str::is_empty)
    {
        return Err(invalid("StatefulSet serviceName is required"));
    }
    require_selector_and_containers(spec)?;
    default(spec, "podManagementPolicy", json!("OrderedReady"));
    default(spec, "updateStrategy", json!({}));
    if let Some(strat) = spec.get_mut("updateStrategy") {
        default(strat, "type", json!("RollingUpdate"));
    }
    Ok(())
}

/// # Errors
/// Returns 422 when the Job spec, counters, containers, or restartPolicy are invalid.
fn prepare_job(value: &mut Value) -> Result<()> {
    let spec = value
        .get_mut("spec")
        .filter(|s| s.is_object())
        .ok_or_else(|| invalid("Job spec is required"))?;
    require_containers_at(spec, &["template", "spec", "containers"])?;
    for field in ["completions", "parallelism", "backoffLimit"] {
        require_nonneg_opt(spec, field)?;
    }
    let pod_spec = crate::json_at_mut(spec, &["template", "spec"]);
    default(pod_spec, "restartPolicy", json!("Never"));
    one_of(
        crate::json_at(pod_spec, &["restartPolicy"]),
        &["Never", "OnFailure"],
        "Job restartPolicy must be Never or OnFailure",
    )
}

/// # Errors
/// Returns 422 when history limits are negative or the jobTemplate lacks containers.
fn validate_cronjob_limits_and_template(spec: &Value) -> Result<()> {
    for field in ["successfulJobsHistoryLimit", "failedJobsHistoryLimit"] {
        require_nonneg_opt(spec, field)?;
    }
    require_containers_at(
        spec,
        &["jobTemplate", "spec", "template", "spec", "containers"],
    )
}

/// # Errors
/// Returns 422 when the CronJob schedule, concurrencyPolicy, history limits, or template are invalid.
fn prepare_cronjob(value: &mut Value) -> Result<()> {
    let spec = value
        .get_mut("spec")
        .filter(|s| s.is_object())
        .ok_or_else(|| invalid("CronJob spec is required"))?;
    if crate::json_at(spec, &["schedule"])
        .as_str()
        .is_none_or(str::is_empty)
    {
        return Err(invalid("CronJob schedule is required"));
    }
    default(spec, "concurrencyPolicy", json!("Allow"));
    one_of(
        crate::json_at(spec, &["concurrencyPolicy"]),
        &["Allow", "Forbid", "Replace"],
        "invalid CronJob concurrencyPolicy",
    )?;
    validate_cronjob_limits_and_template(spec)
}

/// # Errors
/// Returns 422 when a Deployment or ReplicaSet spec or template is invalid.
fn prepare_replica_workload(kind: &str, value: &mut Value) -> Result<()> {
    let spec = workload_spec(value)?;
    prepare_template(spec)?;
    if kind == "Deployment" {
        prepare_deployment(spec)?;
    }
    Ok(())
}

/// # Errors
/// Returns 422 when a batch or daemon/stateful workload spec is invalid.
fn prepare_extended_workload(kind: &str, value: &mut Value) -> Result<()> {
    match kind {
        "DaemonSet" => prepare_daemonset(value),
        "StatefulSet" => prepare_statefulset(value),
        "Job" => prepare_job(value),
        "CronJob" => prepare_cronjob(value),
        _ => prepare_replica_workload(kind, value),
    }
}

/// # Errors
/// Returns 422 when the workload spec, template, or policy is invalid.
fn prepare_workload(kind: &str, value: &mut Value) -> Result<()> {
    if kind == "Pod" {
        return pod(&mut value["spec"]);
    }
    prepare_extended_workload(kind, value)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn prepare_deployment(spec: &mut Value) -> Result<()> {
    default(spec, "revisionHistoryLimit", json!(10));
    default(spec, "progressDeadlineSeconds", json!(600));
    default(spec, "strategy", json!({}));
    default(&mut spec["strategy"], "type", json!("RollingUpdate"));
    one_of(
        crate::json_at(spec, &["strategy", "type"]),
        &["RollingUpdate", "Recreate"],
        "invalid deployment strategy",
    )?;
    if crate::json_at(spec, &["strategy", "type"]) != "RollingUpdate" {
        if spec["strategy"]
            .get("rollingUpdate")
            .is_some_and(|value| !value.is_null())
        {
            return Err(invalid("Recreate cannot set rollingUpdate"));
        }
        return Ok(());
    }
    default(&mut spec["strategy"], "rollingUpdate", json!({}));
    default(
        crate::json_at_mut(spec, &["strategy", "rollingUpdate"]),
        "maxSurge",
        json!("25%"),
    );
    default(
        crate::json_at_mut(spec, &["strategy", "rollingUpdate"]),
        "maxUnavailable",
        json!("25%"),
    );
    Ok(())
}

/// # Errors
/// Returns 422 when an `except` entry is not a valid CIDR inside `cidr`.
fn validate_ip_except_entry(cidr: &ipnet::IpNet, entry: &Value) -> Result<()> {
    let ex: ipnet::IpNet = entry
        .as_str()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| invalid("ipBlock.except entry must be a valid CIDR"))?;
    if !cidr.contains(&ex) {
        return Err(invalid("ipBlock.except entry must be contained in cidr"));
    }
    Ok(())
}

/// # Errors
/// Returns 422 when `cidr` or any `except` entry is invalid or outside `cidr`.
fn validate_ip_block(block: &Value) -> Result<()> {
    let raw = crate::json_at(block, &["cidr"])
        .as_str()
        .ok_or_else(|| invalid("ipBlock.cidr is required"))?;
    let cidr: ipnet::IpNet = raw
        .parse()
        .map_err(|err| invalid(&format!("ipBlock.cidr must be a valid CIDR: {err}")))?;
    for entry in crate::json_at(block, &["except"])
        .as_array()
        .into_iter()
        .flatten()
    {
        validate_ip_except_entry(&cidr, entry)?;
    }
    Ok(())
}

/// # Errors
/// Returns 422 when any peer `ipBlock` fails CIDR validation.
fn validate_policy_peers(rules: &Value, peers_key: &str) -> Result<()> {
    for rule in rules.as_array().into_iter().flatten() {
        for peer in crate::json_at(rule, &[peers_key])
            .as_array()
            .into_iter()
            .flatten()
        {
            if let Some(block) = peer.get("ipBlock").filter(|v| !v.is_null()) {
                validate_ip_block(block)?;
            }
        }
    }
    Ok(())
}

fn default_policy_types(spec: &mut Value) {
    let missing = spec
        .get("policyTypes")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty);
    if !missing {
        return;
    }
    let has_egress = spec
        .get("egress")
        .and_then(Value::as_array)
        .is_some_and(|list| !list.is_empty());
    let types = if has_egress {
        json!(["Ingress", "Egress"])
    } else {
        json!(["Ingress"])
    };
    crate::json_set(spec, &["policyTypes"], types);
}

/// # Errors
/// Returns 422 when the NetworkPolicy spec, policyTypes, or peer ipBlocks are invalid.
fn prepare_network_policy(value: &mut Value) -> Result<()> {
    let spec = value
        .get_mut("spec")
        .filter(|s| s.is_object())
        .ok_or_else(|| invalid("NetworkPolicy spec is required"))?;
    default_policy_types(spec);
    for policy_type in crate::json_at(spec, &["policyTypes"])
        .as_array()
        .into_iter()
        .flatten()
    {
        one_of(
            policy_type,
            &["Ingress", "Egress"],
            "invalid NetworkPolicy policyType",
        )?;
    }
    validate_policy_peers(crate::json_at(spec, &["ingress"]), "from")?;
    validate_policy_peers(crate::json_at(spec, &["egress"]), "to")
}

/// # Errors
/// Returns 422 when the network resource spec is invalid.
fn prepare_network(kind: &str, value: &mut Value) -> Result<()> {
    match kind {
        "Service" => service(&mut value["spec"]),
        "Ingress" => ingress(value),
        "NetworkPolicy" => prepare_network_policy(value),
        _ => endpoints(value),
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn prepare_storage(kind: &str, value: &mut Value, old: Option<&Value>) -> Result<()> {
    if kind == "RuntimeClass" {
        return super::runtime_class::prepare(value, old);
    }
    if kind == "Node" {
        return node(value);
    }
    prepare_storage_kind(kind, value, old)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn prepare_storage_kind(kind: &str, value: &mut Value, old: Option<&Value>) -> Result<()> {
    match kind {
        "PersistentVolumeClaim" => claim(&mut value["spec"], old.map(|old| &old["spec"])),
        "PersistentVolume" => volume(&mut value["spec"]),
        "StorageClass" => storage_class(value),
        "Lease" => lease(value),
        _ => Ok(()),
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn ingress(value: &mut Value) -> Result<()> {
    if !value["spec"].is_object() {
        return Err(invalid("Ingress spec is required"));
    }
    if value["spec"]
        .get("rules")
        .is_some_and(|rules| !rules.is_array())
    {
        return Err(invalid("spec.rules must be an array"));
    }
    if value["spec"]
        .get("defaultBackend")
        .is_some_and(|backend| !backend.is_object())
    {
        return Err(invalid("spec.defaultBackend must name a Service"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn node(value: &mut Value) -> Result<()> {
    default(value, "spec", json!({}));
    if let Some(cidr) = crate::json_at(value, &["spec", "podCIDR"])
        .as_str()
        .filter(|cidr| !cidr.is_empty())
    {
        if cidr.parse::<ipnet::IpNet>().is_err() {
            return Err(invalid("invalid node podCIDR"));
        }
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn lease(value: &Value) -> Result<()> {
    if crate::json_at(value, &["spec", "leaseDurationSeconds"])
        .as_i64()
        .is_some_and(|seconds| seconds <= 0)
    {
        return Err(invalid("lease duration must be positive"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_existing(value: &mut Value, old: Option<&Value>, kind: &str) -> Result<()> {
    let Some(old) = old else {
        if let Some(object) = value["metadata"].as_object_mut() {
            object.remove("generation");
        }
        return Ok(());
    };
    check_immutable(value, old, kind)?;
    crate::json_set(
        value,
        &["metadata", "generation"],
        crate::json_at(old, &["metadata", "generation"]).clone(),
    );
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_selector_immutable(value: &Value, old: &Value, kind: &str) -> Result<()> {
    if matches!(
        kind,
        "Deployment" | "ReplicaSet" | "DaemonSet" | "StatefulSet"
    ) && crate::json_at(value, &["spec", "selector"])
        != crate::json_at(old, &["spec", "selector"])
    {
        return Err(invalid("workload selector is immutable"));
    }
    check_service_name_immutable(value, old, kind)
}

/// # Errors
/// Returns 422 when a StatefulSet update changes `spec.serviceName`.
fn check_service_name_immutable(value: &Value, old: &Value, kind: &str) -> Result<()> {
    if kind == "StatefulSet"
        && crate::json_at(value, &["spec", "serviceName"])
            != crate::json_at(old, &["spec", "serviceName"])
    {
        return Err(invalid("StatefulSet serviceName is immutable"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_pod_update(value: &Value, old: &Value, kind: &str) -> Result<()> {
    if kind == "Pod" && !pod_images_only(old, value) {
        return Err(invalid(
            "this Pod update changes immutable spec fields; scheduling requires binding",
        ));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_endpoint_immutable(value: &Value, old: &Value, kind: &str) -> Result<()> {
    if kind == "EndpointSlice" && value["addressType"] != old["addressType"] {
        return Err(invalid("addressType is immutable"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_immutable(value: &Value, old: &Value, kind: &str) -> Result<()> {
    check_selector_immutable(value, old, kind)?;
    check_pod_update(value, old, kind)?;
    check_endpoint_immutable(value, old, kind)?;
    check_immutable_data(value, old, kind)
}

fn immutable_data_changed(value: &Value, old: &Value) -> bool {
    value["immutable"] != true
        || value["data"] != old["data"]
        || value["binaryData"] != old["binaryData"]
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_secret_type(value: &Value, old: &Value, kind: &str) -> Result<()> {
    if kind == "Secret" && value["type"] != old["type"] {
        return Err(invalid("Secret type is immutable"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_immutable_data(value: &Value, old: &Value, kind: &str) -> Result<()> {
    if matches!(kind, "Secret" | "ConfigMap")
        && old["immutable"] == true
        && immutable_data_changed(value, old)
    {
        return Err(invalid("immutable object data cannot change"));
    }
    check_secret_type(value, old, kind)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn update_generation(resource: Resource, value: &mut Value, old: Option<&Value>) -> Result<()> {
    if !resource.has_generation() {
        return Ok(());
    }
    let changed = old.is_some_and(|old| {
        old["spec"] != value["spec"]
            || (resource.kind == "Deployment"
                && crate::json_at(old, &["metadata", "annotations"])
                    != crate::json_at(value, &["metadata", "annotations"]))
    });
    let generation = old
        .and_then(|old| crate::json_at(old, &["metadata", "generation"]).as_i64())
        .unwrap_or(1);
    crate::json_set(
        value,
        &["metadata", "generation"],
        json!(generation
            .checked_add(i64::from(changed))
            .ok_or_else(|| invalid("generation overflow"))?),
    );
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn pod(spec: &mut Value) -> Result<()> {
    if !spec.is_object() {
        return Err(invalid("Pod spec is required"));
    }
    if spec["containers"].as_array().is_none_or(Vec::is_empty) {
        return Err(invalid("at least one container is required"));
    }
    pod_defaults(spec);
    pod_service_account(spec)?;
    check_termination_grace(spec)?;
    validate_containers(spec)?;
    Ok(())
}

fn pod_defaults(spec: &mut Value) {
    default(spec, "restartPolicy", json!("Always"));
    default(spec, "dnsPolicy", json!("ClusterFirst"));
    default(spec, "schedulerName", json!("default-scheduler"));
    default(spec, "terminationGracePeriodSeconds", json!(30));
    PodRuntimeProfile.defaults(spec);
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn pod_service_account(spec: &mut Value) -> Result<()> {
    if let Some(alias) = spec["serviceAccount"]
        .as_str()
        .filter(|alias| !alias.is_empty())
        .map(str::to_owned)
    {
        if spec["serviceAccountName"]
            .as_str()
            .is_some_and(|name| !name.is_empty() && name != alias)
        {
            return Err(invalid("serviceAccount and serviceAccountName must agree"));
        }
        spec["serviceAccountName"] = alias.into();
    }
    default(spec, "serviceAccountName", json!("default"));
    spec["serviceAccount"] = spec["serviceAccountName"].clone();
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_termination_grace(spec: &Value) -> Result<()> {
    one_of(
        &spec["restartPolicy"],
        &["Always", "OnFailure", "Never"],
        "invalid restartPolicy",
    )?;
    one_of(
        &spec["dnsPolicy"],
        &["ClusterFirst", "Default", "ClusterFirstWithHostNet", "None"],
        "invalid dnsPolicy",
    )?;
    if spec["terminationGracePeriodSeconds"]
        .as_i64()
        .is_none_or(|seconds| seconds < 0)
    {
        return Err(invalid("termination grace must be nonnegative"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_containers(spec: &mut Value) -> Result<()> {
    let mut names = BTreeSet::new();
    for field in ["containers", "initContainers"] {
        if let Some(containers) = spec.get_mut(field).and_then(Value::as_array_mut) {
            for container in containers {
                validate_container(container, &mut names)?;
            }
        }
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// # Panics
/// Panics when a precondition or fixture check fails.
fn container_image(container: &mut Value) -> Result<()> {
    let image = container["image"]
        .as_str()
        .filter(|image| !image.trim().is_empty())
        .ok_or_else(|| invalid("container image is required"))?;
    let latest = !image.contains('@')
        && (image.ends_with(":latest") || !image.rsplit('/').next().unwrap_or(image).contains(':'));
    default(
        container,
        "imagePullPolicy",
        json!(if latest { "Always" } else { "IfNotPresent" }),
    );
    default(
        container,
        "terminationMessagePath",
        json!("/dev/termination-log"),
    );
    default(container, "terminationMessagePolicy", json!("File"));
    one_of(
        &container["imagePullPolicy"],
        &["Always", "IfNotPresent", "Never"],
        "invalid imagePullPolicy",
    )
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_container(container: &mut Value, names: &mut BTreeSet<String>) -> Result<()> {
    let name = container["name"].as_str().unwrap_or("");
    if !super::resources::valid_label_name(name) || !names.insert(name.to_owned()) {
        return Err(invalid("container names must be unique DNS labels"));
    }
    container_image(container)?;
    validate_ports(container)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_ports(container: &mut Value) -> Result<()> {
    let Some(ports) = container.get_mut("ports").and_then(Value::as_array_mut) else {
        return Ok(());
    };
    for port in ports {
        valid_port(&port["containerPort"])?;
        default(port, "protocol", json!("TCP"));
        one_of(
            &port["protocol"],
            &["TCP", "UDP", "SCTP"],
            "invalid port protocol",
        )?;
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn selector_matches(selector: &Value, labels: &Value) -> Result<()> {
    let labels_count = checked_label_selector(selector, labels)?;
    let expressions_count = checked_expression_selector(selector, labels)?;
    if labels_count + expressions_count == 0 {
        return Err(invalid("workload selector must not be empty"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn checked_label_selector(selector: &Value, labels: &Value) -> Result<usize> {
    let Some(wanted) = selector["matchLabels"].as_object() else {
        return Ok(0);
    };
    for (key, value) in wanted {
        if labels[key] != *value {
            return Err(invalid("selector does not match template labels"));
        }
    }
    Ok(wanted.len())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn checked_expression_selector(selector: &Value, labels: &Value) -> Result<usize> {
    let Some(expressions) = selector["matchExpressions"].as_array() else {
        return Ok(0);
    };
    for expr in expressions {
        if !expression_matches(expr, labels)? {
            return Err(invalid("selector does not match template labels"));
        }
    }
    Ok(expressions.len())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn expression_key(expr: &Value) -> Result<&str> {
    let key = expr["key"].as_str().unwrap_or("");
    if key.is_empty() {
        return Err(invalid("selector expression key is required"));
    }
    Ok(key)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn in_match(values: &[Value], labels: &Value, key: &str) -> Result<bool> {
    if values.is_empty() {
        return Err(invalid("invalid selector operator or values"));
    }
    Ok(labels.get(key).is_some() && values.contains(&labels[key]))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn not_in_match(values: &[Value], labels: &Value, key: &str) -> Result<bool> {
    if values.is_empty() {
        return Err(invalid("invalid selector operator or values"));
    }
    Ok(labels.get(key).is_none() || !values.contains(&labels[key]))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn exists_match(values: &[Value], present: bool) -> Result<bool> {
    if values.is_empty() {
        return Ok(present);
    }
    Err(invalid("invalid selector operator or values"))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn does_not_exist_match(values: &[Value], present: bool) -> Result<bool> {
    if values.is_empty() {
        return Ok(!present);
    }
    Err(invalid("invalid selector operator or values"))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn operator_match(
    operator: &str,
    values: &[Value],
    labels: &Value,
    key: &str,
    present: bool,
) -> Result<bool> {
    if operator == "In" {
        return in_match(values, labels, key);
    }
    if operator == "NotIn" {
        return not_in_match(values, labels, key);
    }
    if operator == "Exists" {
        return exists_match(values, present);
    }
    if operator == "DoesNotExist" {
        return does_not_exist_match(values, present);
    }
    Err(invalid("invalid selector operator or values"))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn expression_matches(expr: &Value, labels: &Value) -> Result<bool> {
    let key = expression_key(expr)?;
    let values = expr["values"].as_array().cloned().unwrap_or_default();
    let present = labels.get(key).is_some();
    operator_match(
        expr["operator"].as_str().unwrap_or(""),
        &values,
        labels,
        key,
        present,
    )
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn valid_port(value: &Value) -> Result<()> {
    if value.as_i64().is_none_or(|n| !(1..=65535).contains(&n)) {
        return Err(invalid("port must be in 1..65535"));
    }
    Ok(())
}
/// # Errors
/// Returns an error when the operation or validation fails.
/// A resource quantity the local-path driver can allocate, in bytes.
fn storage(value: &Value, field: &str) -> Result<i64> {
    value
        .as_str()
        .and_then(h3s_api::quantity::Quantity::parse)
        .and_then(|q| q.as_bytes())
        .ok_or_else(|| invalid(&format!("{field} must be a resource quantity")))
}
/// # Errors
/// Returns an error when the operation or validation fails.
fn access_modes(value: &Value) -> Result<()> {
    let modes = value
        .as_array()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| invalid("accessModes are required"))?;
    for mode in modes {
        one_of(
            mode,
            &["ReadWriteOnce", "ReadOnlyMany", "ReadWriteMany"],
            "unsupported accessMode",
        )?;
    }
    Ok(())
}
/// # Errors
/// Returns an error when the operation or validation fails.
/// `PersistentVolumeClaim`. The claim is bound by the API's own local-path
/// provisioner and is only ever extended, never shrunk or re-pointed.
/// # Errors
/// Returns 422 when a claim changes its storage class, volume mode, or access modes.
fn check_claim_immutable_fields(spec: &Value, old: &Value) -> Result<()> {
    for field in ["storageClassName", "volumeMode"] {
        if old.get(field) != spec.get(field) {
            return Err(invalid("claim storage class and volume mode are immutable"));
        }
    }
    if old.get("accessModes") != spec.get("accessModes") {
        return Err(invalid("claim access modes are immutable"));
    }
    Ok(())
}

/// # Errors
/// Returns 422 when an update shrinks the claim request or re-points a bound volume.
fn check_claim_update(spec: &Value, old: &Value, requested: i64) -> Result<()> {
    check_claim_immutable_fields(spec, old)?;
    let old_storage = old
        .get("resources")
        .and_then(|r| r.get("requests"))
        .and_then(|r| r.get("storage"))
        .unwrap_or(&Value::Null);
    if storage(old_storage, "storage")? > requested {
        return Err(invalid("a claim may not shrink its storage request"));
    }
    if old
        .get("volumeName")
        .and_then(Value::as_str)
        .is_some_and(|v| !v.is_empty() && old.get("volumeName") != spec.get("volumeName"))
    {
        return Err(invalid("a bound claim keeps its volume"));
    }
    Ok(())
}

/// # Errors
/// Returns 422 when the claim spec, volumeMode, accessModes, or storage request is invalid.
fn validate_claim_spec(spec: &mut Value) -> Result<i64> {
    default(spec, "volumeMode", json!("Filesystem"));
    one_of(
        &spec["volumeMode"],
        &["Filesystem"],
        "the local-path driver supports Filesystem claims",
    )?;
    access_modes(&spec["accessModes"])?;
    storage(
        &spec["resources"]["requests"]["storage"],
        "resources.requests.storage",
    )
}

/// # Errors
/// Returns 422 when claim validation or immutability checks fail.
fn claim(spec: &mut Value, old: Option<&Value>) -> Result<()> {
    if !spec.is_object() {
        return Err(invalid("PersistentVolumeClaim spec is required"));
    }
    let requested = validate_claim_spec(spec)?;
    if let Some(old) = old {
        check_claim_update(spec, old, requested)?;
    }
    Ok(())
}

/// # Errors
/// Returns 422 when a PersistentVolume uses `hostPath` or an invalid local path.
fn validate_local_volume_path(spec: &Value) -> Result<()> {
    if spec.get("hostPath").is_some_and(|v| !v.is_null()) {
        return Err(invalid(
            "hostPath volumes are not implemented; use a local volume",
        ));
    }
    let path = spec
        .get("local")
        .and_then(|l| l.get("path"))
        .and_then(Value::as_str)
        .filter(|p| p.starts_with('/') && p.len() <= 4096 && !p.contains(' ') && !p.contains(".."))
        .ok_or_else(|| invalid("a local volume requires an absolute path without . or .."))?;
    if path.trim_end_matches('/') == "/var/lib/hedronetes/local-path" {
        return Err(invalid("the local-path driver owns its own directory"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// `PersistentVolume`. Only node-local volumes are implemented; the node that
/// mounts the claim creates the directory.
/// # Errors
/// Returns 422 when PersistentVolume reclaim policy, volumeMode, or accessModes are invalid.
fn validate_volume_modes(spec: &mut Value) -> Result<()> {
    default(spec, "persistentVolumeReclaimPolicy", json!("Delete"));
    default(spec, "volumeMode", json!("Filesystem"));
    one_of(
        &spec["persistentVolumeReclaimPolicy"],
        &["Delete", "Retain"],
        "unsupported PersistentVolume reclaim policy",
    )?;
    one_of(
        &spec["volumeMode"],
        &["Filesystem"],
        "the local-path driver supports Filesystem volumes",
    )?;
    access_modes(&spec["accessModes"])
}

/// # Errors
/// Returns 422 when PersistentVolume validation fails.
fn volume(spec: &mut Value) -> Result<()> {
    if !spec.is_object() {
        return Err(invalid("PersistentVolume spec is required"));
    }
    validate_volume_modes(spec)?;
    storage(
        spec.get("capacity")
            .and_then(|c| c.get("storage"))
            .unwrap_or(&Value::Null),
        "capacity.storage",
    )?;
    validate_local_volume_path(spec)
}
/// # Errors
/// Returns an error when the operation or validation fails.
/// `StorageClass`. The provisioner name is published, not the driver's code:
/// only this API's own local-path provisioner acts on a claim.
fn storage_class(value: &mut Value) -> Result<()> {
    // A provisioner is a qualified name like `h3s.io/local-path`.
    let provisioner = value["provisioner"].as_str().unwrap_or("");
    if !(1..=253).contains(&provisioner.len())
        || provisioner.contains("..")
        || provisioner.starts_with('/')
        || provisioner.ends_with('/')
        || !provisioner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._/".contains(&b))
    {
        return Err(invalid("StorageClass provisioner is required"));
    }
    default(value, "reclaimPolicy", json!("Delete"));
    default(value, "volumeBindingMode", json!("Immediate"));
    one_of(
        &value["reclaimPolicy"],
        &["Delete", "Retain"],
        "unsupported StorageClass reclaim policy",
    )?;
    one_of(
        &value["volumeBindingMode"],
        &["Immediate"],
        "only immediate volume binding is implemented",
    )?;
    Ok(())
}
/// # Errors
/// Returns an error when the operation or validation fails.
fn service(spec: &mut Value) -> Result<()> {
    if !spec.is_object() {
        return Err(invalid("Service spec is required"));
    }
    default(spec, "type", json!("ClusterIP"));
    one_of(
        &spec["type"],
        &["ClusterIP", "NodePort", "ExternalName", "LoadBalancer"],
        "currently supported Service types are ClusterIP, NodePort, ExternalName and LoadBalancer",
    )?;
    if spec["type"] == "ExternalName" {
        return external_name(spec);
    }
    service_policy(spec)?;
    validate_service_ports(spec)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn external_name(spec: &Value) -> Result<()> {
    if !spec["externalName"]
        .as_str()
        .is_some_and(super::resources::valid_name)
    {
        return Err(invalid("externalName must be a DNS name"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn service_external_policy(spec: &mut Value) -> Result<()> {
    // A node frontend forwards node traffic to any ready endpoint. Local-only
    // external traffic needs a per-node health endpoint the proxy does not run.
    default(spec, "externalTrafficPolicy", json!("Cluster"));
    one_of(
        &spec["externalTrafficPolicy"],
        &["Cluster"],
        "externalTrafficPolicy Local is not implemented by the native Service proxy",
    )?;
    if spec["healthCheckNodePort"]
        .as_i64()
        .is_some_and(|port| port != 0)
    {
        return Err(invalid(
            "healthCheckNodePort is not implemented by the native Service proxy",
        ));
    }
    if spec["type"] == "NodePort" && spec["clusterIP"].as_str() == Some("None") {
        return Err(invalid("a NodePort Service requires a ClusterIP"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn service_session_policy(spec: &mut Value) -> Result<()> {
    default(spec, "sessionAffinity", json!("None"));
    one_of(
        &spec["sessionAffinity"],
        &["None"],
        "ClientIP affinity is not implemented by the native Service proxy",
    )?;
    let unsupported = spec["externalIPs"]
        .as_array()
        .is_some_and(|addresses| !addresses.is_empty())
        || !spec["trafficDistribution"].is_null();
    if unsupported {
        return Err(invalid(
            "externalIPs and trafficDistribution are not implemented by the native Service proxy",
        ));
    }
    default(spec, "internalTrafficPolicy", json!("Cluster"));
    one_of(
        &spec["internalTrafficPolicy"],
        &["Cluster", "Local"],
        "invalid internalTrafficPolicy",
    )
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn service_policy(spec: &mut Value) -> Result<()> {
    service_external_policy(spec)?;
    service_session_policy(spec)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_service_ports(spec: &mut Value) -> Result<()> {
    let node_port_type = matches!(spec["type"].as_str(), Some("NodePort" | "LoadBalancer"));
    let ports = spec
        .get_mut("ports")
        .and_then(Value::as_array_mut)
        .filter(|ports| !ports.is_empty())
        .ok_or_else(|| invalid("Service ports are required"))?;
    let multiple = ports.len() > 1;
    let mut names = BTreeSet::new();
    for port in ports {
        validate_service_port(port, node_port_type, multiple, &mut names)?;
    }
    Ok(())
}

fn normalize_port(port: &mut Value) -> Value {
    let target = port["port"].clone();
    if port["targetPort"] == 0 {
        port["targetPort"] = Value::Null;
    }
    // The protobuf wire form reports an unset nodePort as zero.
    if port["nodePort"] == 0 {
        port["nodePort"] = Value::Null;
    }
    target
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_protocol(port: &mut Value) -> Result<()> {
    default(port, "protocol", json!("TCP"));
    one_of(
        &port["protocol"],
        &["TCP", "UDP"],
        "native Service forwarding supports TCP and UDP",
    )
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_service_port(
    port: &mut Value,
    node_port_type: bool,
    multiple: bool,
    names: &mut BTreeSet<String>,
) -> Result<()> {
    valid_port(&port["port"])?;
    let target = normalize_port(port);
    validate_node_port(port, node_port_type)?;
    default(port, "targetPort", target);
    validate_target_port(&port["targetPort"])?;
    validate_protocol(port)?;
    validate_port_name(port, multiple, names)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_node_port(port: &Value, node_port_type: bool) -> Result<()> {
    if node_port_type {
        if !port["nodePort"].is_null()
            && port["nodePort"]
                .as_i64()
                .is_none_or(|value| !(30000..=32767).contains(&value))
        {
            return Err(invalid("nodePort must be between 30000 and 32767"));
        }
    } else if !port["nodePort"].is_null() {
        return Err(invalid("nodePort requires Service type NodePort"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_target_port(target: &Value) -> Result<()> {
    if target.is_number() {
        valid_port(target)?;
    } else if !target
        .as_str()
        .is_some_and(super::resources::valid_label_name)
    {
        return Err(invalid("invalid named targetPort"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_port_name(port: &Value, multiple: bool, names: &mut BTreeSet<String>) -> Result<()> {
    let name = port["name"].as_str().unwrap_or("");
    if (multiple && name.is_empty())
        || (!name.is_empty() && !super::resources::valid_label_name(name))
        || !names.insert(name.to_owned())
    {
        return Err(invalid("Service port names must be valid and unique"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// # Panics
/// Panics when a precondition or fixture check fails.
fn valid_endpoint_address(address_type: &str, address: &str) -> bool {
    match address_type {
        "IPv4" => address.parse::<std::net::Ipv4Addr>().is_ok(),
        "IPv6" => address.parse::<std::net::Ipv6Addr>().is_ok(),
        _ => super::resources::valid_name(address),
    }
}

/// # Errors
/// Returns 422 when any endpoint entry lacks addresses or disagrees with `address_type`.
fn validate_endpoint_entries(value: &Value, address_type: &str) -> Result<()> {
    for endpoint in value["endpoints"].as_array().into_iter().flatten() {
        let addresses = endpoint
            .get("addresses")
            .and_then(Value::as_array)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| invalid("endpoint addresses required"))?;
        if addresses
            .iter()
            .any(|a| !valid_endpoint_address(address_type, a.as_str().unwrap_or("")))
        {
            return Err(invalid("endpoint address does not match addressType"));
        }
    }
    Ok(())
}

/// # Errors
/// Returns 422 when an endpoint port number or protocol is invalid.
fn validate_endpoint_ports(value: &mut Value) -> Result<()> {
    let Some(ports) = value.get_mut("ports").and_then(Value::as_array_mut) else {
        return Ok(());
    };
    for port in ports {
        if !port["port"].is_null() {
            valid_port(&port["port"])?;
        }
        default(port, "protocol", json!("TCP"));
        one_of(
            &port["protocol"],
            &["TCP", "UDP", "SCTP"],
            "invalid endpoint protocol",
        )?;
    }
    Ok(())
}

/// # Errors
/// Returns 422 when EndpointSlice addressType, entries, or ports are invalid.
/// # Panics
/// Panics only if `addressType` is not a string after `one_of` validation.
fn endpoints(value: &mut Value) -> Result<()> {
    one_of(
        &value["addressType"],
        &["IPv4", "IPv6", "FQDN"],
        "invalid EndpointSlice addressType",
    )?;
    let address_type = value
        .get("addressType")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("invalid EndpointSlice addressType"))?
        .to_owned();
    validate_endpoint_entries(value, &address_type)?;
    validate_endpoint_ports(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    /// # Panics
    /// Panics when a default status value differs from the strategy contract.
    fn default_status_for_new_resources() {
        assert_eq!(status_default("Namespace"), json!({"phase":"Active"}));
        assert_eq!(status_default("Pod"), json!({"phase":"Pending"}));
        assert_eq!(
            status_default("PersistentVolumeClaim"),
            json!({"phase":"Pending"})
        );
        assert_eq!(
            status_default("PodDisruptionBudget"),
            json!({"currentHealthy":0,"desiredHealthy":0,"disruptionsAllowed":0,"expectedPods":0}),
            "PDB counters default to zero"
        );
        assert_eq!(status_default("Node"), json!({}));
    }
    #[test]
    /// # Panics
    /// Panics when an image-only Pod update or an immutable change is misclassified.
    fn pod_images_only_allows_only_image_changes() {
        let old = json!({"spec":{
            "containers":[{"name":"web","image":"example.invalid/web:v1"}],
            "initContainers":[{"name":"init","image":"example.invalid/init:v1"}]
        }});
        assert!(pod_images_only(&old, &old));
        let new = json!({"spec":{
            "containers":[{"name":"web","image":"example.invalid/web:v2"}],
            "initContainers":[{"name":"init","image":"example.invalid/init:v2"}]
        }});
        assert!(pod_images_only(&old, &new));
        let changed = json!({"spec":{
            "containers":[{"name":"web","image":"example.invalid/web:v2","args":["x"]}],
            "initContainers":[{"name":"init","image":"example.invalid/init:v2"}]
        }});
        assert!(!pod_images_only(&old, &changed));
        let shrink = json!({"spec":{"containers":[],"initContainers":[]}});
        assert!(!pod_images_only(&old, &shrink));
        let missing = json!({"spec":{}});
        assert!(!pod_images_only(&old, &missing));
    }
    /// # Panics
    /// Panics when a precondition or fixture check fails.
    fn resource(kind: &str) -> Resource {
        *crate::resources::RESOURCES
            .iter()
            .find(|resource| resource.kind == kind)
            .unwrap()
    }

    /// # Panics
    /// Panics when selector, ingress, node or service validation helpers diverge from contract.
    #[test]
    fn selector_and_validation_helpers_cover_error_and_success_branches() {
        let labels = json!({"app":"web","tier":"front"});
        for (operator, values, expected) in [
            ("In", json!(["web"]), Ok(true)),
            ("In", json!([]), Err(())),
            ("NotIn", json!(["db"]), Ok(true)),
            ("NotIn", json!([]), Err(())),
            ("Exists", json!([]), Ok(true)),
            ("DoesNotExist", json!([]), Ok(false)),
            ("DoesNotExist", json!(["x"]), Err(())),
            ("Bad", json!([]), Err(())),
        ] {
            let expr = json!({"key":"app","operator":operator,"values":values});
            match expression_matches(&expr, &labels) {
                Ok(value) => assert_eq!(value, expected.unwrap(), "{operator}"),
                Err(_) => assert!(expected.is_err(), "{operator}"),
            }
        }
        assert!(expression_matches(&json!({"key":""}), &labels).is_err());
        assert!(!expression_matches(
            &json!({"key":"missing","operator":"Exists","values":[]}),
            &labels
        )
        .unwrap());
        assert!(selector_matches(&json!({"matchLabels":{"app":"web"}}), &labels).is_ok());
        assert!(selector_matches(&json!({"matchLabels":{"app":"db"}}), &labels).is_err());
        assert!(selector_matches(
            &json!({"matchExpressions":[{"key":"app","operator":"In","values":["web"]}]}),
            &labels
        )
        .is_ok());
        assert!(selector_matches(
            &json!({"matchExpressions":[{"key":"app","operator":"In","values":["db"]}]}),
            &labels
        )
        .is_err());
        assert!(selector_matches(&json!({}), &labels).is_err());
        assert!(ingress(&mut json!({})).is_err());
        assert!(ingress(&mut json!({"spec":{}})).is_ok());
        assert!(ingress(&mut json!({"spec":{"rules":{}}})).is_err());
        assert!(ingress(&mut json!({"spec":{"defaultBackend":"x"}})).is_err());
        let mut node_value = json!({});
        assert!(node(&mut node_value).is_ok());
        assert_eq!(crate::json_at(&node_value, &["spec"]), &json!({}));
        assert!(node(&mut json!({"spec":{"podCIDR":"bad"}})).is_err());
        assert!(node(&mut json!({"spec":{"podCIDR":"10.0.0.0/24"}})).is_ok());
        assert!(lease(&json!({"spec":{"leaseDurationSeconds":0}})).is_err());
        assert!(lease(&json!({"spec":{"leaseDurationSeconds":5}})).is_ok());
        assert!(service(&mut json!({})).is_err());
        assert!(service(&mut json!({"type":"ExternalName","externalName":"ok.example"})).is_ok());
        assert!(service(&mut json!({"type":"ExternalName","externalName":"bad name"})).is_err());
        assert!(
            service(&mut json!({"type":"NodePort","clusterIP":"None","ports":[{"port":80}]}))
                .is_err()
        );
        assert!(service(
            &mut json!({"type":"ClusterIP","externalTrafficPolicy":"Local","ports":[{"port":80}]})
        )
        .is_err());
        assert!(service(
            &mut json!({"type":"ClusterIP","healthCheckNodePort":30001,"ports":[{"port":80}]})
        )
        .is_err());
        assert!(service(
            &mut json!({"type":"ClusterIP","sessionAffinity":"ClientIP","ports":[{"port":80}]})
        )
        .is_err());
        assert!(service(
            &mut json!({"type":"ClusterIP","trafficDistribution":"x","ports":[{"port":80}]})
        )
        .is_err());
        assert!(service(
            &mut json!({"type":"ClusterIP","internalTrafficPolicy":"Bad","ports":[{"port":80}]})
        )
        .is_err());
        assert!(service(&mut json!({"type":"ClusterIP"})).is_err());
        assert!(service(&mut json!({"type":"ClusterIP","ports":[{"port":80}]})).is_ok());
        assert!(service(
            &mut json!({"type":"NodePort","ports":[{"port":80,"nodePort":30000,"name":"http"}]})
        )
        .is_ok());
        assert!(
            service(&mut json!({"type":"NodePort","ports":[{"port":80,"nodePort":29999}]}))
                .is_err()
        );
        assert!(
            service(&mut json!({"type":"ClusterIP","ports":[{"port":80,"nodePort":30000}]}))
                .is_err()
        );
        assert!(service(
            &mut json!({"type":"ClusterIP","ports":[{"port":80,"targetPort":"bad name"}]})
        )
        .is_err());
        assert!(
            service(&mut json!({"type":"ClusterIP","ports":[{"port":80,"protocol":"SCTP"}]}))
                .is_err()
        );
        assert!(
            service(&mut json!({"type":"ClusterIP","ports":[{"port":80},{"port":81}]})).is_err()
        );
    }

    fn set_container(value: &mut Value, field: &str, new: Value) {
        let containers = crate::json_at_mut(value, &["spec", "containers"]);
        if let Some(container) = containers
            .as_array_mut()
            .and_then(|items| items.first_mut())
        {
            crate::json_set(container, &[field], new);
        }
    }

    fn set_template_container(value: &mut Value, field: &str, new: Value) {
        let template = crate::json_at_mut(value, &["spec", "template", "spec", "containers"]);
        if let Some(container) = template.as_array_mut().and_then(|items| items.first_mut()) {
            crate::json_set(container, &[field], new);
        }
    }

    /// # Panics
    /// Panics when prepare defaults, updates or immutability guards break.
    #[test]
    fn prepare_paths_cover_workloads_status_pods_and_immutability() {
        let deployment = resource("Deployment");
        let old = json!({"metadata":{"generation":1},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"web"}},"template":{"metadata":{"labels":{"app":"web"}},"spec":{"securityContext":{"runAsNonRoot":true,"runAsUser":65534,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"web","image":"x:v1","securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]},"strategy":{"type":"Recreate"}}}});
        let mut new = old.clone();
        set_template_container(&mut new, "image", json!("x:v2"));
        crate::json_set(&mut new, &["spec", "strategy"], json!({"type":"Recreate"}));
        let prepared = prepare(deployment, new, Some(&old), false).unwrap();
        assert_eq!(
            crate::json_at(&prepared, &["metadata", "generation"]),
            &json!(2)
        );
        let mut changed = old.clone();
        crate::json_set(&mut changed, &["spec", "replicas"], json!(2));
        assert!(prepare(deployment, changed, Some(&old), false).is_ok());
        let mut bad_selector = old.clone();
        crate::json_set(
            &mut bad_selector,
            &["spec", "selector"],
            json!({"matchLabels":{"app":"other"}}),
        );
        assert!(prepare(deployment, bad_selector, Some(&old), false).is_err());
        let mut bad_strategy = old.clone();
        crate::json_set(
            &mut bad_strategy,
            &["spec", "strategy"],
            json!({"type":"Recreate","rollingUpdate":{"maxSurge":"1"}}),
        );
        assert!(prepare(deployment, bad_strategy, None, false).is_err());
        let mut rolling = old.clone();
        crate::json_set(
            &mut rolling,
            &["spec", "strategy"],
            json!({"type":"RollingUpdate"}),
        );
        assert!(prepare(deployment, rolling, None, false).is_ok());
        let mut status = old;
        crate::json_set(&mut status, &["status"], json!({"phase":"Running"}));
        assert!(prepare(deployment, status, None, true).is_err());
        let pod_resource = resource("Pod");
        let pod_old = prepare(
            pod_resource,
            json!({"metadata":{"labels":{"a":"1"}},"spec":{"securityContext":{"runAsNonRoot":true,"runAsUser":65534,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"web","image":"x:v1","securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}}),
            None,
            false,
        )
        .unwrap();
        let mut pod_status = pod_old.clone();
        crate::json_set(&mut pod_status, &["metadata", "labels"], json!({"a":"2"}));
        crate::json_set(&mut pod_status, &["status"], json!({"phase":"Running"}));
        let prepared_status = prepare(pod_resource, pod_status, Some(&pod_old), true).unwrap();
        assert_eq!(
            crate::json_at(&prepared_status, &["metadata", "labels"]),
            &json!({"a":"1"})
        );
        let mut bad_phase = pod_old.clone();
        crate::json_set(&mut bad_phase, &["status"], json!({"phase":"Bogus"}));
        assert!(prepare(pod_resource, bad_phase, Some(&pod_old), true).is_err());
        let mut pod_changed = pod_old.clone();
        set_container(&mut pod_changed, "args", json!(["x"]));
        assert!(prepare(pod_resource, pod_changed, Some(&pod_old), false).is_err());
        let mut pod_image = pod_old.clone();
        set_container(&mut pod_image, "image", json!("x:v2"));
        assert!(prepare(pod_resource, pod_image, Some(&pod_old), false).is_ok());
        let secret = resource("Secret");
        let secret_old =
            json!({"metadata":{"generation":1},"immutable":true,"type":"Opaque","data":{"a":"x"}});
        assert!(prepare(
            secret,
            json!({"metadata":{},"immutable":true,"type":"Opaque","data":{"a":"y"}}),
            Some(&secret_old),
            false
        )
        .is_err());
        assert!(prepare(
            secret,
            json!({"metadata":{},"immutable":true,"type":"Other","data":{"a":"x"}}),
            Some(&secret_old),
            false
        )
        .is_err());
        let endpoint = resource("EndpointSlice");
        let endpoint_old = json!({"metadata":{"generation":1},"addressType":"IPv4"});
        assert!(prepare(
            endpoint,
            json!({"metadata":{},"addressType":"IPv6"}),
            Some(&endpoint_old),
            false
        )
        .is_err());
        assert!(pod(&mut json!({"containers":[]})).is_err());
        assert!(pod(&mut json!({"containers":[{"name":"a","image":"x"}]})).is_ok());
        assert!(pod(&mut json!({"containers":[{"name":"a","image":""}]})).is_err());
        assert!(pod(
            &mut json!({"containers":[{"name":"a","image":"x"},{"name":"a","image":"y"}]})
        )
        .is_err());
        assert!(pod(&mut json!({"serviceAccount":"a","serviceAccountName":"b","containers":[{"name":"a","image":"x"}]})).is_err());
        assert!(pod(
            &mut json!({"terminationGracePeriodSeconds":-1,"containers":[{"name":"a","image":"x"}]})
        )
        .is_err());
        assert!(pod(
            &mut json!({"containers":[{"name":"a","image":"x","ports":[{"containerPort":0}]}]})
        )
        .is_err());
    }
    /// # Panics
    /// Panics when network or storage dispatch skips a supported resource kind.
    #[test]
    fn network_and_storage_dispatch_cover_supported_kinds() {
        let mut ingress = json!({"spec":{}});
        assert!(prepare_network("Ingress", &mut ingress).is_ok());
        let mut service = json!({"spec":{"type":"ClusterIP","ports":[{"port":80}]}});
        assert!(prepare_network("Service", &mut service).is_ok());
        let mut pv = json!({"spec":{"accessModes":["ReadWriteOnce"],"capacity":{"storage":"1Gi"},"local":{"path":"/tmp/pv"}}});
        assert!(prepare_storage_kind("PersistentVolume", &mut pv, None).is_ok());
        assert!(prepare_storage_kind("PersistentVolume", &mut json!({"spec":{}}), None).is_err());
        let mut class = json!({"provisioner":"h3s.io/local-path"});
        assert!(prepare_storage_kind("StorageClass", &mut class, None).is_ok());
        assert!(prepare_storage_kind("StorageClass", &mut json!({}), None).is_err());
        let mut lease = json!({"spec":{"leaseDurationSeconds":5}});
        assert!(prepare_storage_kind("Lease", &mut lease, None).is_ok());
        assert!(prepare_storage_kind(
            "Lease",
            &mut json!({"spec":{"leaseDurationSeconds":0}}),
            None
        )
        .is_err());
        let mut unknown = json!({});
        assert!(prepare_storage_kind("ConfigMap", &mut unknown, None).is_ok());
    }

    /// # Panics
    /// Panics when immutability, generation or grace-period guards accept bad updates.
    #[test]
    fn immutability_generation_and_grace_cover_edge_cases() {
        let base = json!({"immutable":true,"data":{"a":"x"},"binaryData":{"b":"y"}});
        assert!(!immutable_data_changed(&base, &base));
        let mut changed = base.clone();
        crate::json_set(&mut changed, &["data"], json!({"a":"z"}));
        assert!(immutable_data_changed(&changed, &base));
        let mut binary = base.clone();
        crate::json_set(&mut binary, &["binaryData"], json!({"b":"z"}));
        assert!(immutable_data_changed(&binary, &base));
        let mut data_changed = json!({"metadata":{},"immutable":false,"data":{"a":"y"}});
        assert!(immutable_data_changed(
            &data_changed,
            &json!({"immutable":false,"data":{"a":"x"}})
        ));
        crate::json_set(&mut data_changed, &["immutable"], json!(true));
        assert!(check_immutable_data(
            &data_changed,
            &json!({"immutable":true,"data":{"a":"x"}}),
            "Secret"
        )
        .is_err());
        let deployment = resource("Deployment");
        let old = json!({"metadata":{"generation":1,"annotations":{"a":"1"}},"spec":{}});
        let mut new = json!({"metadata":{"annotations":{"a":"2"}},"spec":{}});
        update_generation(deployment, &mut new, Some(&old)).unwrap();
        assert_eq!(crate::json_at(&new, &["metadata", "generation"]), &json!(2));
        assert!(check_termination_grace(&json!({"restartPolicy":"Always","dnsPolicy":"ClusterFirst","terminationGracePeriodSeconds":0})).is_ok());
        assert!(check_termination_grace(&json!({"restartPolicy":"Always","dnsPolicy":"ClusterFirst","terminationGracePeriodSeconds":-1})).is_err());
    }

    /// # Panics
    /// Panics when image pull policy defaults or port name validation diverge.
    #[test]
    fn container_image_and_port_names_cover_latest_digest_and_duplicates() {
        let mut latest = json!({"image":"foo:latest"});
        container_image(&mut latest).unwrap();
        assert_eq!(
            crate::json_at(&latest, &["imagePullPolicy"]),
            &json!("Always")
        );
        let mut versioned = json!({"image":"foo:v1"});
        container_image(&mut versioned).unwrap();
        assert_eq!(
            crate::json_at(&versioned, &["imagePullPolicy"]),
            &json!("IfNotPresent")
        );
        let mut digest = json!({"image":"foo@bar"});
        container_image(&mut digest).unwrap();
        assert_eq!(
            crate::json_at(&digest, &["imagePullPolicy"]),
            &json!("IfNotPresent")
        );
        let mut registry = json!({"image":"registry:5000/foo"});
        container_image(&mut registry).unwrap();
        assert_eq!(
            crate::json_at(&registry, &["imagePullPolicy"]),
            &json!("Always")
        );
        let mut names = BTreeSet::new();
        assert!(validate_port_name(&json!({"name":"http"}), true, &mut names).is_ok());
        assert!(validate_port_name(&json!({"name":"http"}), true, &mut names).is_err());
        assert!(validate_port_name(&json!({"name":""}), true, &mut names).is_err());
        assert!(validate_port_name(&json!({"name":"bad name"}), true, &mut names).is_err());
        assert!(validate_port_name(&json!({"name":""}), false, &mut names).is_ok());
    }

    /// # Panics
    /// Panics if claim validation or immutability checks differ.
    #[test]
    fn claim_and_update_helpers_enforce_immutability_and_size() {
        let mut spec = json!({"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Gi"}}});
        assert_eq!(
            validate_claim_spec(&mut spec).ok(),
            Some(1_073_741_824),
            "valid claim spec"
        );
        assert!(claim(&mut spec, None).is_ok(), "create ok");
        let old_same = json!({"volumeMode": "Filesystem", "accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Gi"}}, "volumeName": "pv1"});
        let changed_sc = json!({"volumeMode": "Filesystem", "storageClassName": "other", "accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Gi"}}});
        assert!(
            check_claim_immutable_fields(&changed_sc, &old_same).is_err(),
            "class immutable"
        );
        assert!(
            check_claim_update(&spec, &old_same, 1024).is_err(),
            "shrink rejected"
        );
        assert!(
            check_claim_update(&spec, &old_same, 1_073_741_824).is_err(),
            "volumeName immutable"
        );
        let same_vol = json!({"volumeMode": "Filesystem", "accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Gi"}}, "volumeName": "pv1"});
        assert!(
            check_claim_update(&same_vol, &old_same, 1_073_741_824).is_ok(),
            "equal size & vol ok"
        );
        assert!(
            check_claim_update(&same_vol, &old_same, 2_147_483_648).is_ok(),
            "expansion ok"
        );
        assert!(check_claim_update(&json!({"accessModes": ["ReadWriteOnce"], "volumeName": ""}), &json!({"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Gi"}}, "volumeName": ""}), 1_073_741_824).is_ok(), "empty volName ok");
    }

    /// # Panics
    /// Panics if PersistentVolume mode or local path checks differ.
    #[test]
    fn volume_helpers_reject_hostpath_traversal_and_bad_modes() {
        let mut bad_mode = json!({"volumeMode": "Block", "accessModes": ["ReadWriteOnce"]});
        assert!(
            validate_volume_modes(&mut bad_mode).is_err(),
            "Block rejected"
        );
        assert!(
            validate_local_volume_path(
                &json!({"hostPath": {"path": "/x"}, "local": {"path": "/var/lib/custom-pv"}})
            )
            .is_err(),
            "hostPath rejected"
        );
        assert!(
            validate_local_volume_path(&json!({"local": {"path": "/tmp/../etc"}})).is_err(),
            ".. rejected"
        );
        assert!(
            validate_local_volume_path(
                &json!({"local": {"path": "/var/lib/hedronetes/local-path"}})
            )
            .is_err(),
            "owned dir rejected"
        );
        assert!(
            validate_local_volume_path(&json!({"local": {"path": "/var/lib/custom-pv"}})).is_ok(),
            "custom path ok"
        );
    }

    /// # Panics
    /// Panics if EndpointSlice address, entry, or port checks differ.
    #[test]
    fn endpoints_helpers_validate_addresses_entries_and_ports() {
        assert!(valid_endpoint_address("IPv4", "10.0.0.1"), "ipv4 ok");
        assert!(
            !valid_endpoint_address("IPv4", "not-ip"),
            "bad ipv4 rejected"
        );
        assert!(valid_endpoint_address("IPv6", "2001:db8::1"), "ipv6 ok");
        assert!(
            !valid_endpoint_address("IPv6", "not-ipv6"),
            "bad ipv6 rejected"
        );
        assert!(
            validate_endpoint_entries(&json!({"endpoints": [{"addresses": ["not-ip"]}]}), "IPv4")
                .is_err(),
            "bad entry"
        );
        assert!(
            validate_endpoint_ports(&mut json!({"ports": [{"port": 99999}]})).is_err(),
            "bad port"
        );
        let mut slice = json!({"addressType": "IPv4", "endpoints": [{"addresses": ["10.0.0.1"]}], "ports": [{"port": 80}]});
        assert!(endpoints(&mut slice).is_ok(), "valid slice ok");
        assert!(
            endpoints(&mut json!({"addressType": "IPv4", "endpoints": [{"addresses": ["bad"]}]}))
                .is_err(),
            "invalid slice err"
        );
    }

    /// # Panics
    /// Panics when DaemonSet or StatefulSet validation, defaults, or immutability drift.
    #[test]
    fn daemonset_and_statefulset_validation_defaults_and_immutability() {
        let mut ds = json!({"spec": {"selector": {"matchLabels": {"app": "a"}}, "template": {"metadata": {"labels": {"app": "a"}}, "spec": {"containers": [{"name": "c"}]}}}});
        assert!(prepare_daemonset(&mut ds).is_ok());
        assert_eq!(
            ds.pointer("/spec/updateStrategy/type"),
            Some(&json!("RollingUpdate"))
        );
        assert!(prepare_daemonset(&mut json!({})).is_err());
        let old_ds = ds.clone();
        crate::json_set(
            &mut ds,
            &["spec", "selector", "matchLabels", "app"],
            json!("b"),
        );
        assert!(check_selector_immutable(&ds, &old_ds, "DaemonSet").is_err());

        let mut sts = json!({"spec": {"serviceName": "db", "selector": {"matchLabels": {"app": "db"}}, "template": {"metadata": {"labels": {"app": "db"}}, "spec": {"containers": [{"name": "p"}]}}}});
        assert!(prepare_statefulset(&mut sts).is_ok());
        assert_eq!(sts.pointer("/spec/replicas"), Some(&json!(1)));
        assert_eq!(
            sts.pointer("/spec/podManagementPolicy"),
            Some(&json!("OrderedReady"))
        );
        assert_eq!(
            sts.pointer("/spec/updateStrategy/type"),
            Some(&json!("RollingUpdate"))
        );
        assert!(prepare_statefulset(&mut json!({"spec": {"selector": {"matchLabels": {"a": "b"}}, "template": {"metadata": {"labels": {"a": "b"}}, "spec": {"containers": [{"name": "p"}]}}}})).is_err());
        let mut bad_svc = sts.clone();
        crate::json_set(&mut bad_svc, &["spec", "serviceName"], json!("other"));
        assert!(check_service_name_immutable(&bad_svc, &sts, "StatefulSet").is_err());
        assert!(check_service_name_immutable(&sts, &sts, "StatefulSet").is_ok());
        assert!(check_service_name_immutable(&bad_svc, &sts, "Deployment").is_ok());
    }

    /// # Panics
    /// Panics when Job or CronJob validation or defaults drift.
    #[test]
    fn job_and_cronjob_validation_and_defaults() {
        let mut job = json!({"spec": {"completions": 2, "parallelism": 1, "backoffLimit": 3, "template": {"spec": {"containers": [{"name": "j"}]}}}});
        assert!(prepare_job(&mut job).is_ok());
        assert_eq!(
            job.pointer("/spec/template/spec/restartPolicy"),
            Some(&json!("Never"))
        );
        assert!(prepare_job(&mut json!({"spec": {"template": {"spec": {"restartPolicy": "OnFailure", "containers": [{"name": "j"}]}}}})).is_ok());
        assert!(prepare_job(&mut json!({"spec": {"template": {"spec": {"restartPolicy": "Always", "containers": [{"name": "j"}]}}}})).is_err());
        assert!(prepare_job(&mut json!({"spec": {"completions": -1, "template": {"spec": {"containers": [{"name": "j"}]}}}})).is_err());
        assert!(prepare_job(&mut json!({})).is_err());

        let mut cj = json!({"spec": {"schedule": "0 * * * *", "successfulJobsHistoryLimit": 3, "failedJobsHistoryLimit": 1, "jobTemplate": {"spec": {"template": {"spec": {"containers": [{"name": "c"}]}}}}}});
        assert!(prepare_cronjob(&mut cj).is_ok());
        assert_eq!(cj.pointer("/spec/concurrencyPolicy"), Some(&json!("Allow")));
        assert!(prepare_cronjob(&mut json!({"spec": {"schedule": "", "jobTemplate": {"spec": {"template": {"spec": {"containers": [{"name": "c"}]}}}}}})).is_err());
        assert!(prepare_cronjob(&mut json!({"spec": {"schedule": "* * * * *", "concurrencyPolicy": "Bad", "jobTemplate": {"spec": {"template": {"spec": {"containers": [{"name": "c"}]}}}}}})).is_err());
        assert!(prepare_cronjob(&mut json!({"spec": {"schedule": "* * * * *", "failedJobsHistoryLimit": -1, "jobTemplate": {"spec": {"template": {"spec": {"containers": [{"name": "c"}]}}}}}})).is_err());
        assert!(prepare_cronjob(&mut json!({})).is_err());
    }

    /// # Panics
    /// Panics when NetworkPolicy policyTypes defaults or ipBlock validation drift.
    #[test]
    fn network_policy_defaults_and_ip_block_validation() {
        let mut ingress_only = json!({"spec": {"podSelector": {}}});
        assert!(prepare_network_policy(&mut ingress_only).is_ok());
        assert_eq!(
            ingress_only.pointer("/spec/policyTypes"),
            Some(&json!(["Ingress"]))
        );

        let mut with_egress = json!({"spec": {"egress": [{"to": [{"ipBlock": {"cidr": "10.0.0.0/8", "except": ["10.1.0.0/16"]}}]}]}});
        assert!(prepare_network_policy(&mut with_egress).is_ok());
        assert_eq!(
            with_egress.pointer("/spec/policyTypes"),
            Some(&json!(["Ingress", "Egress"]))
        );

        let mut explicit = json!({"spec": {"policyTypes": ["Egress"], "egress": [{}]}});
        assert!(prepare_network_policy(&mut explicit).is_ok());
        assert_eq!(
            explicit.pointer("/spec/policyTypes"),
            Some(&json!(["Egress"]))
        );

        assert!(prepare_network_policy(&mut json!({"spec": {"policyTypes": ["Bad"]}})).is_err());
        assert!(prepare_network_policy(&mut json!({})).is_err());
        assert!(validate_ip_block(&json!({})).is_err());
        assert!(validate_ip_block(&json!({"cidr": "not-a-cidr"})).is_err());
        assert!(validate_ip_block(&json!({"cidr": "10.0.0.0/24", "except": ["bad"]})).is_err());
        assert!(
            validate_ip_block(&json!({"cidr": "10.0.0.0/24", "except": ["192.168.0.0/24"]}))
                .is_err()
        );
        assert!(
            validate_ip_block(&json!({"cidr": "fd00::/48", "except": ["fd00:0:0:1::/64"]})).is_ok()
        );
    }

    /// # Panics
    /// Panics when workload or network policy helper validation guards drift.
    #[test]
    fn workload_and_netpol_helper_guards_reject_invalid_inputs() {
        assert!(require_nonneg_opt(&json!({"n": 0}), "n").is_ok());
        assert!(require_containers_at(&json!({}), &["containers"]).is_err());
        let no_sel = json!({"template": {"spec": {"containers": [{"name": "c"}]}}});
        assert!(require_selector_and_containers(&no_sel).is_err());
        let bad_peer = json!([{"from": [{"ipBlock": {"cidr": "bad"}}]}]);
        assert!(validate_policy_peers(&bad_peer, "from").is_err());
        let null_peer = json!([{"from": [{"ipBlock": null}]}]);
        assert!(validate_policy_peers(&null_peer, "from").is_ok());
        assert!(prepare_network("NetworkPolicy", &mut json!({})).is_err());
    }
    /// # Panics
    /// Panics when Event namespace validation accepts a mismatched involved object.
    #[test]
    fn event_preparation_rejects_mismatched_involved_namespace() {
        let matching = json!({
            "metadata": {"namespace": "team-a"},
            "involvedObject": {"namespace": "team-a"}
        });
        assert!(prepare_event(&matching).is_ok());
        let cluster_scoped = json!({
            "metadata": {"namespace": "team-a"},
            "involvedObject": {}
        });
        assert!(prepare_event(&cluster_scoped).is_ok());
        let mismatched = json!({
            "metadata": {"namespace": "team-a"},
            "involvedObject": {"namespace": "team-b"}
        });
        let err = prepare_event(&mismatched).expect_err("namespace mismatch");
        assert_eq!(err.code, 422);
    }
    /// # Panics
    /// Panics when IngressClass controller validation or immutability drifts.
    #[test]
    fn ingress_class_validates_controller_and_rejects_updates() {
        let valid = json!({"spec": {"controller": "k8s.io/ingress-nginx"}});
        assert!(
            prepare_ingress_class(&valid, None).is_ok(),
            "valid controller accepted"
        );
        for controller in ["", "no-slash", "/path", "k8s.io/", "bad_domain/foo"] {
            let bad = json!({"spec": {"controller": controller}});
            let err = prepare_ingress_class(&bad, None).expect_err("invalid controller");
            assert_eq!(err.code, 422, "controller={controller}");
        }
        let long = format!("k8s.io/{}", "a".repeat(244));
        assert!(
            prepare_ingress_class(&json!({"spec": {"controller": long}}), None).is_err(),
            "overlong controller rejected"
        );
        let changed = json!({"spec": {"controller": "k8s.io/other"}});
        let err = prepare_ingress_class(&changed, Some(&valid)).expect_err("immutable update");
        assert_eq!(err.code, 422, "immutable controller update");
        let same = json!({
            "spec": {
                "controller": "k8s.io/ingress-nginx",
                "parameters": {"kind": "IngressParameters", "name": "p"}
            }
        });
        assert!(
            prepare_ingress_class(&same, Some(&valid)).is_ok(),
            "same controller with parameters accepted"
        );
    }

    /// # Panics
    /// Panics when status metadata merge assertions fail.
    fn assert_status_metadata_merge(kind: &str) {
        let old = json!({"metadata":{"labels":{"old":"1"},"annotations":{"old":"a"}}});
        let mut value = json!({"metadata":{"labels":{"new":"2"},"annotations":{"new":"b"}}});
        prepare_status_metadata(&mut value, &old, kind);
        assert_eq!(
            crate::json_at(&value, &["metadata", "labels"]),
            &json!({"new":"2"}),
            "{kind} status labels"
        );
        assert_eq!(
            crate::json_at(&value, &["metadata", "annotations"]),
            &json!({"new":"b"}),
            "{kind} status annotations"
        );
    }

    /// # Panics
    /// Panics when status metadata merge kinds or Pod freezing drift.
    #[test]
    fn status_metadata_merges_allowed_kinds_and_freezes_pod() {
        for kind in [
            "Service",
            "Ingress",
            "CronJob",
            "Job",
            "DaemonSet",
            "StatefulSet",
            "Deployment",
            "ReplicaSet",
            "PersistentVolume",
            "PersistentVolumeClaim",
            "CertificateSigningRequest",
        ] {
            assert_status_metadata_merge(kind);
        }
        let old = json!({"metadata":{"labels":{"a":"1"},"annotations":{"a":"old"}}});
        let mut pod = json!({"metadata":{"labels":{"a":"2"},"annotations":{"forged":"yes"}}});
        prepare_status_metadata(&mut pod, &old, "Pod");
        assert_eq!(
            crate::json_at(&pod, &["metadata", "labels"]),
            &json!({"a":"1"}),
            "Pod labels frozen"
        );
        assert_eq!(
            crate::json_at(&pod, &["metadata", "annotations"]),
            &json!({"a":"old"}),
            "Pod annotations frozen"
        );
        let mut other = json!({"metadata":{"labels":{"a":"2"}}});
        prepare_status_metadata(&mut other, &old, "ConfigMap");
        assert_eq!(
            crate::json_at(&other, &["metadata", "labels"]),
            &json!({"a":"1"}),
            "unlisted kind frozen"
        );
    }

    /// # Panics
    /// Panics when events.k8s.io Event regarding namespace validation drifts.
    #[test]
    fn event_preparation_rejects_mismatched_regarding_namespace() {
        let matching = json!({
            "metadata": {"namespace": "team-a"},
            "regarding": {"namespace": "team-a"}
        });
        assert!(
            prepare_event(&matching).is_ok(),
            "matching regarding namespace accepted"
        );
        let empty = json!({"metadata": {"namespace": "team-a"}, "regarding": {}});
        assert!(
            prepare_event(&empty).is_ok(),
            "empty regarding namespace accepted"
        );
        let mismatched = json!({
            "metadata": {"namespace": "team-a"},
            "regarding": {"namespace": "team-b"}
        });
        let err = prepare_event(&mismatched).expect_err("mismatched regarding namespace rejected");
        assert_eq!(err.code, 422, "regarding mismatch status");
    }
}
