//! In-process admission at the API write boundary. Kubernetes v1.34 policy
//! reference: https://v1-34.docs.kubernetes.io/docs/concepts/security/pod-security-standards/
use crate::{Failure, Result};
use h3s_api::pod_profile::PodRuntimeProfile;
use serde_json::Value;

const PREFIX: &str = "pod-security.kubernetes.io/";
#[derive(Clone, Copy, PartialEq)]
enum Level {
    Privileged,
    Baseline,
    Restricted,
}

fn forbidden(message: impl Into<String>) -> Failure {
    Failure::new(403, "Forbidden", message)
}

fn valid_psa_setting(setting: &str, value: &Value) -> bool {
    match setting {
        "enforce" | "audit" | "warn" => matches!(
            value.as_str(),
            Some("privileged" | "baseline" | "restricted")
        ),
        "enforce-version" | "audit-version" | "warn-version" => {
            matches!(value.as_str(), Some("latest" | "v1.34"))
        }
        _ => false,
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// Accept standard PodSecurity Admission labels while only enforcing `enforce`.
pub fn namespace(value: &Value) -> Result<()> {
    let Some(labels) = value.pointer("/metadata/labels").and_then(Value::as_object) else {
        return Ok(());
    };
    for (key, value) in labels {
        let Some(setting) = key.strip_prefix(PREFIX) else {
            continue;
        };
        if !valid_psa_setting(setting, value) {
            return Err(Failure::new(
                422,
                "Invalid",
                format!(
                    "unsupported Pod Security setting {key}; supported: enforce, audit, warn, and -version (levels privileged, baseline, restricted; versions latest or v1.34)"
                ),
            ));
        }
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
pub fn lifecycle(namespace: &Value, create: bool) -> Result<()> {
    if create
        && (namespace["status"]["phase"] == "Terminating"
            || !namespace["metadata"]["deletionTimestamp"].is_null())
    {
        return Err(forbidden(
            "cannot create new content in a terminating namespace",
        ));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// The runtime profile is not a Pod Security level: no namespace label can
/// admit a Pod the node cannot execute, and nothing forbidden is persisted.
pub fn runtime(pod: &Value) -> Result<()> {
    PodRuntimeProfile.check(&pod["spec"]).map_err(|e| {
        Failure::new(
            422,
            "Invalid",
            format!(
                "Pod cannot run under the {} runtime profile ({}): {e}",
                PodRuntimeProfile::NAME,
                PodRuntimeProfile::CONTRACT_SET
            ),
        )
    })
}

/// # Errors
/// Returns an error when the operation or validation fails.
pub fn pod(namespace: &Value, pod: &Value) -> Result<()> {
    let name = namespace["metadata"]["name"].as_str().unwrap_or("");
    let default = if matches!(name, "kube-system" | "kube-public" | "kube-node-lease") {
        "privileged"
    } else {
        "restricted"
    };
    let policy = namespace["metadata"]["labels"][format!("{PREFIX}enforce")]
        .as_str()
        .unwrap_or(default);
    let level = match policy {
        "privileged" => Level::Privileged,
        "baseline" => Level::Baseline,
        "restricted" => Level::Restricted,
        _ => return Err(forbidden("invalid stored namespace Pod Security policy")),
    };
    let version = namespace["metadata"]["labels"][format!("{PREFIX}enforce-version")].as_str();
    if !matches!(version, None | Some("latest" | "v1.34")) {
        return Err(forbidden("unsupported stored Pod Security policy version"));
    }
    check(pod, level)
        .map_err(|field| forbidden(format!("violates PodSecurity {policy}:v1.34: {field}")))
}

fn items(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}
fn nonempty(value: &Value) -> bool {
    value.as_str().is_some_and(|v| !v.is_empty())
}
fn allowed(value: &Value, values: &[&str]) -> bool {
    value.is_null() || value.as_str().is_some_and(|v| values.contains(&v))
}
fn profile(context: &Value, profile: &str) -> bool {
    context[profile].is_null()
        || allowed(&context[profile]["type"], &["RuntimeDefault", "Localhost"])
}
const RESTRICTED_VOLUMES: &[&str] = &[
    "configMap",
    "csi",
    "downwardAPI",
    "emptyDir",
    "ephemeral",
    "persistentVolumeClaim",
    "projected",
    "secret",
];
const BASELINE_CAPABILITIES: &[&str] = &[
    "AUDIT_WRITE",
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "FSETID",
    "KILL",
    "MKNOD",
    "NET_BIND_SERVICE",
    "SETFCAP",
    "SETGID",
    "SETPCAP",
    "SETUID",
    "SYS_CHROOT",
];
const SAFE_SYSCTLS: &[&str] = &[
    "kernel.shm_rmid_forced",
    "net.ipv4.ip_local_port_range",
    "net.ipv4.ip_unprivileged_port_start",
    "net.ipv4.tcp_syncookies",
    "net.ipv4.ping_group_range",
    "net.ipv4.ip_local_reserved_ports",
    "net.ipv4.tcp_keepalive_time",
    "net.ipv4.tcp_fin_timeout",
    "net.ipv4.tcp_keepalive_intvl",
    "net.ipv4.tcp_keepalive_probes",
    "net.ipv4.tcp_rmem",
    "net.ipv4.tcp_wmem",
];

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_host_fields(spec: &Value) -> std::result::Result<(), String> {
    if !allowed(&spec["os"]["name"], &["linux"]) {
        return Err("spec.os.name must be linux for the supported worker".into());
    }
    for field in ["hostNetwork", "hostPID", "hostIPC"] {
        if spec[field] == true {
            return Err(format!("spec.{field} is forbidden"));
        }
    }
    Ok(())
}

fn restricted_volume(volume: &Value) -> bool {
    let sources: Vec<_> = volume
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(key, value)| key.as_str() != "name" && !value.is_null())
        .collect();
    sources.len() == 1
        && sources
            .first()
            .is_some_and(|source| RESTRICTED_VOLUMES.contains(&source.0.as_str()))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_volumes(spec: &Value, restricted: bool) -> std::result::Result<(), String> {
    for volume in items(&spec["volumes"]) {
        if !volume["hostPath"].is_null() {
            return Err("hostPath volumes are forbidden".into());
        }
        if restricted && !restricted_volume(volume) {
            return Err("restricted volume type is required".into());
        }
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_sysctls(pc: &Value) -> std::result::Result<(), String> {
    for sysctl in items(&pc["sysctls"]) {
        let name = sysctl["name"].as_str().unwrap_or("").replace('/', ".");
        if !SAFE_SYSCTLS.contains(&name.as_str()) {
            return Err("unsafe sysctl is forbidden".into());
        }
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_annotations(pod: &Value) -> std::result::Result<(), String> {
    if let Some(annotations) = pod["metadata"]["annotations"].as_object() {
        for (key, value) in annotations {
            if key.starts_with("container.apparmor.security.beta.kubernetes.io/")
                && !value
                    .as_str()
                    .is_some_and(|v| v == "runtime/default" || v.starts_with("localhost/"))
            {
                return Err("unconfined AppArmor annotation is forbidden".into());
            }
        }
    }
    Ok(())
}

fn container_contexts(spec: &Value) -> Vec<(String, &Value)> {
    ["containers", "initContainers", "ephemeralContainers"]
        .into_iter()
        .flat_map(|field| {
            items(&spec[field])
                .enumerate()
                .map(move |(i, c)| (format!("spec.{field}[{i}]"), c))
        })
        .collect()
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_selinux(context: &Value, path: &str) -> std::result::Result<(), String> {
    let selinux = &context["seLinuxOptions"];
    if nonempty(&selinux["user"])
        || nonempty(&selinux["role"])
        || !allowed(
            &selinux["type"],
            &[
                "",
                "container_t",
                "container_init_t",
                "container_kvm_t",
                "container_engine_t",
            ],
        )
    {
        return Err(format!("{path}.seLinuxOptions is forbidden"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_one_context(
    context: &Value,
    path: &str,
    restricted: bool,
) -> std::result::Result<(), String> {
    if context
        .pointer("/windowsOptions/hostProcess")
        .and_then(Value::as_bool)
        == Some(true)
    {
        return Err(format!("{path}.windowsOptions.hostProcess is forbidden"));
    }
    if !profile(context, "appArmorProfile") || !profile(context, "seccompProfile") {
        return Err(format!(
            "{path} requires RuntimeDefault or Localhost profiles"
        ));
    }
    check_selinux(context, path)?;
    check_context_root(context, path, restricted)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_context_root(
    context: &Value,
    path: &str,
    restricted: bool,
) -> std::result::Result<(), String> {
    if !restricted {
        return Ok(());
    }
    if context["runAsNonRoot"] == false || context["runAsUser"] == 0 {
        return Err(format!("{path} must not request root"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_context(
    pc: &Value,
    containers: &[(String, &Value)],
    restricted: bool,
) -> std::result::Result<(), String> {
    for (path, context) in std::iter::once(("spec.securityContext".into(), pc)).chain(
        containers
            .iter()
            .map(|(p, c)| (format!("{p}.securityContext"), &c["securityContext"])),
    ) {
        check_one_context(context, &path, restricted)?;
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_probe_hosts(container: &Value, path: &str) -> std::result::Result<(), String> {
    for pointer in [
        "/livenessProbe",
        "/readinessProbe",
        "/startupProbe",
        "/lifecycle/postStart",
        "/lifecycle/preStop",
    ] {
        let handler = container.pointer(pointer).unwrap_or(&Value::Null);
        if ["httpGet", "tcpSocket"]
            .iter()
            .any(|probe| nonempty(crate::json_at(handler, &[probe, "host"])))
        {
            return Err(format!("{path}{pointer} must not set a host"));
        }
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_capabilities(
    context: &Value,
    path: &str,
    restricted: bool,
) -> std::result::Result<(), String> {
    let capabilities = &context["capabilities"];
    for cap in items(&capabilities["add"]) {
        let allowed = if restricted {
            cap == "NET_BIND_SERVICE"
        } else {
            allowed(cap, BASELINE_CAPABILITIES)
        };
        if !allowed {
            return Err(format!("{path} adds forbidden capabilities"));
        }
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_restricted_root(
    context: &Value,
    pc: &Value,
    path: &str,
) -> std::result::Result<(), String> {
    if context
        .get("allowPrivilegeEscalation")
        .and_then(Value::as_bool)
        != Some(false)
    {
        return Err(format!("{path} requires allowPrivilegeEscalation=false"));
    }
    let drops = context
        .get("capabilities")
        .and_then(|capabilities| capabilities.get("drop"));
    if !items(drops.unwrap_or(&Value::Null)).any(|cap| cap == "ALL") {
        return Err(format!("{path} must drop ALL capabilities"));
    }
    let context_non_root = context.get("runAsNonRoot").and_then(Value::as_bool) == Some(true);
    let pod_non_root = pc.get("runAsNonRoot").and_then(Value::as_bool) == Some(true);
    if !context_non_root && !pod_non_root {
        return Err(format!("{path} requires runAsNonRoot=true"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_restricted_seccomp(
    context: &Value,
    pc: &Value,
    path: &str,
) -> std::result::Result<(), String> {
    let seccomp = if context["seccompProfile"].is_null() {
        &pc["seccompProfile"]
    } else {
        &context["seccompProfile"]
    };
    if !matches!(
        seccomp["type"].as_str(),
        Some("RuntimeDefault" | "Localhost")
    ) {
        return Err(format!("{path} requires an explicit seccomp profile"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_restricted_container(
    context: &Value,
    pc: &Value,
    path: &str,
) -> std::result::Result<(), String> {
    check_restricted_root(context, pc, path)?;
    check_restricted_seccomp(context, pc, path)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_container_basics(container: &Value, path: &str) -> std::result::Result<(), String> {
    let context = &container["securityContext"];
    if context["privileged"] == true {
        return Err(format!("{path} must not be privileged"));
    }
    if !allowed(&context["procMount"], &["Default"]) {
        return Err(format!("{path} must use default procMount"));
    }
    if items(&container["ports"])
        .any(|port| port["hostPort"].as_i64().is_some_and(|value| value != 0))
    {
        return Err(format!("{path} must not use host ports"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_container_extras(
    container: &Value,
    path: &str,
    restricted: bool,
    pc: &Value,
) -> std::result::Result<(), String> {
    let context = &container["securityContext"];
    check_probe_hosts(container, path)?;
    check_capabilities(context, path, restricted)?;
    if restricted {
        check_restricted_container(context, pc, path)?;
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_container(
    container: &Value,
    path: &str,
    restricted: bool,
    pc: &Value,
) -> std::result::Result<(), String> {
    check_container_basics(container, path)?;
    check_container_extras(container, path, restricted, pc)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_posture(
    pod: &Value,
    spec: &Value,
    pc: &Value,
    restricted: bool,
) -> std::result::Result<(), String> {
    check_host_fields(spec)?;
    check_volumes(spec, restricted)?;
    check_sysctls(pc)?;
    check_annotations(pod)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check_containers(spec: &Value, pc: &Value, restricted: bool) -> std::result::Result<(), String> {
    let containers = container_contexts(spec);
    check_context(pc, &containers, restricted)?;
    for (path, container) in &containers {
        check_container(container, path, restricted, pc)?;
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn check(pod: &Value, level: Level) -> std::result::Result<(), String> {
    if level == Level::Privileged {
        return Ok(());
    }
    let spec = &pod["spec"];
    let pc = &spec["securityContext"];
    let restricted = level == Level::Restricted;
    check_posture(pod, spec, pc, restricted)?;
    check_containers(spec, pc, restricted)
}
