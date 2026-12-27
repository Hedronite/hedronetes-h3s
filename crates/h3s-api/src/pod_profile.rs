//! The one Pod subset the native runtime executes. The API server defaults
//! and admits Pods against it and refuses workload templates that leave it;
//! the kubelet validates with it and translates to CRI from it. Nothing else
//! may name what a Pod can or cannot do at runtime.
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// A Pod field or value the runtime does not execute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unsupported(pub &'static str);
impl std::fmt::Display for Unsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Unsupported {}
pub type Result<T> = std::result::Result<T, Unsupported>;

/// The `restricted-v1` profile: one non-root container set, ConfigMap and
/// Secret volumes, readiness probes, and nothing the node cannot honour yet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PodRuntimeProfile;

/// The identity a container runs with. CRI translation uses exactly this.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContainerExecution {
    pub run_as_user: i64,
    pub run_as_group: i64,
    pub read_only_root_filesystem: bool,
}

const MAX_UID: i64 = u32::MAX as i64;

impl PodRuntimeProfile {
    pub const NAME: &'static str = "restricted-v1";
    /// The `hedron-ncl` release overlay this profile is generated from. Bumps
    /// with the h3s minor; admission quotes it so blame can be traced back.
    pub const CONTRACT_SET: &'static str = crate::pod_profile_gen::CONTRACT_SET;

    /// API-side defaults that match what the node executes. Until
    /// TokenRequest and bearer authentication exist, a projected token would
    /// only be refused with 401, so neither it nor Service links are enabled.
    pub fn defaults(&self, spec: &mut Value) {
        if let Some(spec) = spec.as_object_mut() {
            for field in ["automountServiceAccountToken", "enableServiceLinks"] {
                if !spec.get(field).is_some_and(Value::is_boolean) {
                    spec.insert(field.into(), json!(false));
                }
            }
        }
    }

    /// Whether the runtime can execute this Pod spec exactly as written. The
    /// generated overlay is the contract; the execution paths it predates — a
    /// node-local claim mount and an explicit bound-token request — are
    /// validated here and removed from the copy the overlay reads.
    /// # Errors
    /// Returns `Unsupported` when `spec` violates the restricted-v1 runtime profile.
    pub fn check(&self, spec: &Value) -> Result<()> {
        let cleaned = strip_dns_fields(spec)?;
        let target = cleaned.as_ref().unwrap_or(spec);
        match extension(target)? {
            None => crate::pod_profile_gen::check(self, target),
            Some(probe) => crate::pod_profile_gen::check(self, &probe),
        }
    }

    /// The identity a container executes with, after every security check
    /// the runtime relies on. Validation and CRI translation share this.
    pub fn container(&self, spec: &Value, c: &Value) -> Result<ContainerExecution> {
        let sc = &c["securityContext"];
        let ps = &spec["securityContext"];
        let uid = resolve_uid(sc, ps)?;
        let gid = resolve_gid(sc, ps, uid)?;
        check_container_security(sc, ps)?;
        let read_only_root_filesystem = resolve_read_only_root(sc)?;
        Ok(ContainerExecution {
            run_as_user: uid,
            // youki/CRI treat a missing GID as 0; that fails OCI create for a
            // non-root UID, so the UID doubles as the GID.
            run_as_group: gid,
            read_only_root_filesystem,
        })
    }
}

/// # Errors
fn resolve_uid(sc: &Value, ps: &Value) -> Result<i64> {
    sc["runAsUser"]
        .as_i64()
        .or_else(|| ps["runAsUser"].as_i64())
        .filter(|u| (1..=MAX_UID).contains(u))
        .ok_or(Unsupported("runtime requires an explicit non-root UID"))
}

/// # Errors
fn resolve_gid(sc: &Value, ps: &Value, uid: i64) -> Result<i64> {
    let gid = sc["runAsGroup"]
        .as_i64()
        .or_else(|| ps["runAsGroup"].as_i64());
    if gid.is_some_and(|g| !(1..=MAX_UID).contains(&g)) {
        return Err(Unsupported("runtime requires a non-root GID"));
    }
    Ok(gid.unwrap_or(uid))
}

/// # Errors
fn check_capabilities(sc: &Value) -> Result<()> {
    let caps = &sc["capabilities"];
    fields(caps, &["add", "drop"])?;
    let added = caps["add"].as_array().is_some_and(|a| !a.is_empty());
    let dropped_all = caps["drop"]
        .as_array()
        .is_some_and(|a| a.iter().any(|v| v == "ALL"));
    if added || !dropped_all {
        return Err(Unsupported("runtime requires all capabilities dropped"));
    }
    Ok(())
}

/// # Errors
fn check_seccomp(sc: &Value, ps: &Value) -> Result<()> {
    let seccomp = if sc["seccompProfile"].is_null() {
        &ps["seccompProfile"]
    } else {
        &sc["seccompProfile"]
    };
    if seccomp["type"] != "RuntimeDefault" || fields(seccomp, &["type"]).is_err() {
        return Err(Unsupported("runtime-default seccomp is required"));
    }
    Ok(())
}

/// # Errors
fn check_container_security(sc: &Value, ps: &Value) -> Result<()> {
    if sc["allowPrivilegeEscalation"] != false {
        return Err(Unsupported(
            "runtime requires allowPrivilegeEscalation=false",
        ));
    }
    check_capabilities(sc)?;
    check_seccomp(sc, ps)
}

/// # Errors
fn resolve_read_only_root(sc: &Value) -> Result<bool> {
    let value = &sc["readOnlyRootFilesystem"];
    if !value.is_null() && !value.is_boolean() {
        return Err(Unsupported("readOnlyRootFilesystem must be a boolean"));
    }
    Ok(value.as_bool().unwrap_or(false))
}

/// Volume names the runtime mounts from a node-local claim.
fn claims(spec: &Value) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for volume in spec["volumes"].as_array().into_iter().flatten() {
        if volume["persistentVolumeClaim"].is_null() {
            continue;
        }
        let name = volume["name"]
            .as_str()
            .filter(|n| safe_component(n))
            .ok_or(Unsupported("invalid claim volume name"))?
            .to_owned();
        let source = &volume["persistentVolumeClaim"];
        fields(source, &["claimName", "readOnly", "subPath"])?;
        if !text(source, "claimName").is_ok_and(safe_component) {
            return Err(Unsupported("invalid claimName"));
        }
        if !source["readOnly"].is_null() && !source["readOnly"].is_boolean() {
            return Err(Unsupported("readOnly must be a boolean"));
        }
        names.push(name);
    }
    Ok(names)
}
#[derive(Default)]
struct ProjectedCounts {
    token: u8,
    ca: u8,
    namespace: u8,
}

/// # Errors
fn check_projected_mode(projected: &Value) -> Result<()> {
    let mode = &projected["defaultMode"];
    if !mode.is_null() && mode.as_u64().is_none_or(|m| m > 0o777) {
        return Err(Unsupported(
            "projected volume mode must be within 0000-0777",
        ));
    }
    Ok(())
}

/// # Errors
fn check_token_lifetime_and_audience(source: &Value) -> Result<()> {
    if source["expirationSeconds"]
        .as_i64()
        .is_some_and(|v| !(600..=86_400).contains(&v))
    {
        return Err(Unsupported("token lifetime must be 600..86400 seconds"));
    }
    if source["audience"]
        .as_str()
        .is_some_and(|a| a.is_empty() || a.len() > 256)
    {
        return Err(Unsupported("invalid token audience"));
    }
    Ok(())
}

/// # Errors
fn check_token_source(source: &Value) -> Result<()> {
    fields(source, &["audience", "expirationSeconds", "path"])?;
    if text(source, "path")? != "token" {
        return Err(Unsupported("the bound token projects at `token`"));
    }
    check_token_lifetime_and_audience(source)
}

/// # Errors
fn check_ca_source(source: &Value) -> Result<()> {
    fields(source, &["name", "items", "optional"])?;
    if text(source, "name")? != "kube-root-ca.crt" || source["optional"] == true {
        return Err(Unsupported("the cluster CA projects from kube-root-ca.crt"));
    }
    Ok(())
}

/// # Errors
fn single_downward_item(source: &Value) -> Result<&Value> {
    source["items"]
        .as_array()
        .filter(|i| i.len() == 1)
        .and_then(|i| i.first())
        .ok_or(Unsupported("only the namespace is projected"))
}

/// # Errors
fn check_downward_item(item: &Value) -> Result<()> {
    fields(item, &["path", "fieldRef"])?;
    let field_path = item
        .get("fieldRef")
        .and_then(|field_ref| field_ref.get("fieldPath"))
        .and_then(Value::as_str);
    if text(item, "path")? != "namespace" || field_path != Some("metadata.namespace") {
        return Err(Unsupported("only the namespace is projected"));
    }
    Ok(())
}

/// # Errors
fn check_downward_api_source(source: &Value) -> Result<()> {
    fields(source, &["items"])?;
    let item = single_downward_item(source)?;
    check_downward_item(item)
}

/// # Errors
fn record_projected_source(source: &Value, counts: &mut ProjectedCounts) -> Result<()> {
    if !source["serviceAccountToken"].is_null() {
        counts.token += 1;
        check_token_source(&source["serviceAccountToken"])
    } else if !source["configMap"].is_null() {
        counts.ca += 1;
        check_ca_source(&source["configMap"])
    } else if !source["downwardAPI"].is_null() {
        counts.namespace += 1;
        check_downward_api_source(&source["downwardAPI"])
    } else {
        Err(Unsupported("unsupported projected volume source"))
    }
}

/// # Errors
fn check_projected_sources(projected: &Value) -> Result<()> {
    let sources = projected["sources"]
        .as_array()
        .filter(|s| s.len() == 3)
        .ok_or(Unsupported(
        "a projected volume must carry the service-account token, the cluster CA and the namespace",
    ))?;
    let mut counts = ProjectedCounts::default();
    for source in sources {
        record_projected_source(source, &mut counts)?;
    }
    if (counts.token, counts.ca, counts.namespace) != (1, 1, 1) {
        return Err(Unsupported(
            "a projected volume must carry the service-account token, the cluster CA and the namespace",
        ));
    }
    Ok(())
}

/// The projected service-account volume the API injects: exactly the bound
/// token, the cluster CA and the namespace, and nothing else.
///
/// # Errors
/// Returns `Unsupported` when projected mode or sources do not match the contract.
fn projection(volume: &Value) -> Result<bool> {
    if volume["projected"].is_null() {
        return Ok(false);
    }
    let projected = &volume["projected"];
    fields(projected, &["defaultMode", "sources"])?;
    check_projected_mode(projected)?;
    check_projected_sources(projected)?;
    Ok(true)
}
/// # Errors
/// Rejects an invalid projected volume name or projection source.
fn collect_projected(spec: &Value) -> Result<Vec<String>> {
    let mut projected = Vec::new();
    for volume in spec["volumes"].as_array().into_iter().flatten() {
        if projection(volume)? {
            let name = volume["name"]
                .as_str()
                .filter(|n| safe_component(n))
                .ok_or(Unsupported("invalid projected volume name"))?
                .to_owned();
            projected.push(name);
        }
    }
    Ok(projected)
}
fn retain_named(values: &mut Vec<Value>, stripped: &[String]) {
    values.retain(|value| {
        !stripped
            .iter()
            .any(|name| value["name"].as_str() == Some(name.as_str()))
    });
}
fn strip_mounts(probe: &mut Value, stripped: &[String]) {
    for field in ["containers", "initContainers"] {
        if let Some(containers) = probe[field].as_array_mut() {
            for container in containers {
                if let Some(mounts) = container["volumeMounts"].as_array_mut() {
                    retain_named(mounts, stripped);
                }
            }
        }
    }
}
fn strip_probe(probe: &mut Value, stripped: &[String]) {
    if stripped.is_empty() {
        return;
    }
    if let Some(volumes) = probe["volumes"].as_array_mut() {
        retain_named(volumes, stripped);
    }
    strip_mounts(probe, stripped);
}
/// The spec the generated overlay reads: volumes and mounts it predates are
/// removed, an explicit bound-token request becomes the profile default, and
/// a validated runtimeClassName is stripped before the overlay sees it.
fn has_extension(claims: &[String], projected: &[String], automount: bool, rc: bool) -> bool {
    !claims.is_empty() || !projected.is_empty() || automount || rc
}

/// Validates and removes `spec.setHostnameAsFQDN` when present.
///
/// # Errors
/// Returns `Unsupported` when `spec.setHostnameAsFQDN` is not a boolean or null.
fn strip_fqdn_flag(spec: &Value) -> Result<Option<Value>> {
    let Some(val) = spec.get("setHostnameAsFQDN") else {
        return Ok(None);
    };
    if !val.is_null() && !val.is_boolean() {
        return Err(Unsupported("invalid Pod setHostnameAsFQDN"));
    }
    let mut copy = spec.clone();
    if let Some(map) = copy.as_object_mut() {
        map.remove("setHostnameAsFQDN");
    }
    Ok(Some(copy))
}

/// Validates and removes `spec.subdomain` and `spec.setHostnameAsFQDN`.
///
/// # Errors
/// Returns `Unsupported` when either field has an invalid type or value.
fn strip_dns_fields(spec: &Value) -> Result<Option<Value>> {
    let sub = strip_subdomain(spec)?;
    let cur = sub.as_ref().unwrap_or(spec);
    let fqdn = strip_fqdn_flag(cur)?;
    Ok(fqdn.or(sub))
}

/// Validates and removes `spec.subdomain` before the generated overlay runs.
///
/// # Errors
/// Returns `Unsupported` when `spec.subdomain` is not a valid DNS label.
fn strip_subdomain(spec: &Value) -> Result<Option<Value>> {
    let Some(val) = spec.get("subdomain") else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let valid = val
        .as_str()
        .is_some_and(|s| safe_component(s) && s.len() <= 63);
    if !valid {
        return Err(Unsupported("invalid Pod subdomain"));
    }
    let mut copy = spec.clone();
    if let Some(map) = copy.as_object_mut() {
        map.remove("subdomain");
    }
    Ok(Some(copy))
}

fn extension(spec: &Value) -> Result<Option<Value>> {
    let claims = claims(spec)?;
    let automount = spec["automountServiceAccountToken"] == true;
    let projected = collect_projected(spec)?;
    let runtime_class = crate::runtime_class::name(spec)?.is_some();
    if !has_extension(&claims, &projected, automount, runtime_class) {
        return Ok(None);
    }
    let stripped: Vec<String> = claims.into_iter().chain(projected).collect();
    let mut probe = spec.clone();
    probe["automountServiceAccountToken"] = json!(false);
    crate::runtime_class::strip(&mut probe);
    strip_probe(&mut probe, &stripped);
    Ok(Some(probe))
}

/// # Errors
fn check_probe_timings(v: &Value) -> Result<()> {
    for (field, min) in [
        ("initialDelaySeconds", 0),
        ("periodSeconds", 1),
        ("timeoutSeconds", 1),
        ("successThreshold", 1),
        ("failureThreshold", 1),
    ] {
        if !v[field].is_null() && !v[field].as_i64().is_some_and(|n| n >= min) {
            return Err(Unsupported("invalid readiness timing or threshold"));
        }
    }
    Ok(())
}

/// # Errors
fn check_probe_handlers(v: &Value) -> Result<()> {
    let present = ["exec", "httpGet", "tcpSocket"]
        .iter()
        .filter(|k| !v[**k].is_null())
        .count();
    if present != 1 {
        return Err(Unsupported("invalid readiness probe"));
    }
    fields(&v["exec"], &["command"])?;
    fields(&v["httpGet"], &["path", "port", "scheme"])?;
    fields(&v["tcpSocket"], &["port"])
}

/// # Errors
fn check_probe_http(http: &Value) -> Result<()> {
    if http["scheme"].as_str().is_some_and(|s| s != "HTTP") {
        return Err(Unsupported("only HTTP readiness is supported"));
    }
    if http["path"]
        .as_str()
        .is_some_and(|s| !s.starts_with('/') || s.starts_with("//"))
    {
        return Err(Unsupported("invalid readiness path"));
    }
    Ok(())
}

/// ConfigMap and Secret volumes only; returns the declared volume names.
/// Readiness only: exec, HTTP without a host, or a TCP port.
///
/// # Errors
/// Returns `Unsupported` when probe timings, handler fields, or HTTP settings are invalid.
pub fn probe(v: &Value) -> Result<()> {
    check_probe_timings(v)?;
    fields(
        v,
        &[
            "exec",
            "httpGet",
            "tcpSocket",
            "initialDelaySeconds",
            "periodSeconds",
            "timeoutSeconds",
            "successThreshold",
            "failureThreshold",
        ],
    )?;
    check_probe_handlers(v)?;
    check_probe_http(&v["httpGet"])
}

/// A required, non-empty string field.
pub fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v[key]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or(Unsupported("required Pod field missing"))
}
/// Safe as a single path component or identity label.
pub fn safe_component(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        && s != "."
        && s != ".."
}
/// An object may only carry the listed members (null members are ignored).
pub fn fields(v: &Value, allowed: &[&str]) -> Result<()> {
    if v.as_object().is_some_and(|m| {
        m.iter()
            .any(|(k, v)| !v.is_null() && !allowed.contains(&k.as_str()))
    }) {
        return Err(Unsupported("Pod contains an unsupported execution field"));
    }
    Ok(())
}
pub(crate) fn array(v: &Value) -> Result<&[Value]> {
    if v.is_null() {
        Ok(&[])
    } else {
        v.as_array()
            .map(Vec::as_slice)
            .ok_or(Unsupported("Pod list field must be an array"))
    }
}
pub(crate) fn mode(v: &Value, default: u32) -> Result<u32> {
    if v.is_null() {
        Ok(default)
    } else {
        v.as_u64()
            .filter(|n| *n <= 0o777)
            .map(|n| n as u32)
            .ok_or(Unsupported("volume file mode must be within 0000-0777"))
    }
}
pub(crate) fn relative(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 4096
        && !path.contains('\0')
        && path.split('/').count() <= 32
        && path
            .split('/')
            .all(|s| !s.is_empty() && s.len() <= 255 && s != "." && s != "..")
        && !path.starts_with("..")
        && !path.starts_with('/')
}
pub(crate) fn paths<'a>(paths: impl Iterator<Item = &'a str>) -> Result<()> {
    let mut seen = BTreeSet::new();
    for path in paths {
        if !relative(path) || !seen.insert(path) {
            return Err(Unsupported("invalid or duplicate projected file path"));
        }
    }
    for path in &seen {
        let mut prefix = *path;
        while let Some((parent, _)) = prefix.rsplit_once('/') {
            if seen.contains(parent) {
                return Err(Unsupported("projected file conflicts with a directory"));
            }
            prefix = parent;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn spec() -> Value {
        json!({"nodeName":"worker","automountServiceAccountToken":false,"enableServiceLinks":false,"dnsPolicy":"Default",
            "volumes":[
                {"name":"config","configMap":{"name":"settings","defaultMode":292,"items":[{"key":"mode","path":"nested/mode","mode":256}]}},
                {"name":"secret","secret":{"secretName":"credentials"}}
            ],
            "containers":[{"name":"web","image":"busybox:1.37.0",
                "volumeMounts":[{"name":"config","mountPath":"/etc/project/config"},{"name":"secret","mountPath":"/etc/project/secret","readOnly":false}],
                "securityContext":{"runAsUser":65534,"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"seccompProfile":{"type":"RuntimeDefault"}}}]})
    }
    fn set(spec: &mut Value, pointer: &str, value: Value) {
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        spec.pointer_mut(parent)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert(key.into(), value);
    }
    #[test]
    fn defaults_disable_token_projection_and_service_links_unless_stated() {
        let mut spec = json!({"containers":[]});
        PodRuntimeProfile.defaults(&mut spec);
        assert_eq!(spec["automountServiceAccountToken"], false);
        assert_eq!(spec["enableServiceLinks"], false);
        let mut stated = json!({"automountServiceAccountToken":true,"enableServiceLinks":null});
        PodRuntimeProfile.defaults(&mut stated);
        assert_eq!(stated["automountServiceAccountToken"], true);
        assert_eq!(stated["enableServiceLinks"], false);
        let mut scalar = json!("not a spec");
        PodRuntimeProfile.defaults(&mut scalar);
        assert_eq!(scalar, "not a spec");
    }
    #[test]
    fn executable_spec_passes_and_resolves_container_identity() {
        let spec = spec();
        PodRuntimeProfile.check(&spec).unwrap();
        let identity = PodRuntimeProfile
            .container(&spec, &spec["containers"][0])
            .unwrap();
        assert_eq!(identity.run_as_user, 65534);
        assert_eq!(identity.run_as_group, 65534);
        assert!(!identity.read_only_root_filesystem);
        let mut grouped = spec.clone();
        set(
            &mut grouped,
            "/containers/0/securityContext/runAsGroup",
            json!(1000),
        );
        set(
            &mut grouped,
            "/containers/0/securityContext/readOnlyRootFilesystem",
            json!(true),
        );
        let identity = PodRuntimeProfile
            .container(&grouped, &grouped["containers"][0])
            .unwrap();
        assert_eq!(identity.run_as_group, 1000);
        assert!(identity.read_only_root_filesystem);
        let mut inherited = spec;
        set(
            &mut inherited,
            "/containers/0/securityContext/runAsUser",
            Value::Null,
        );
        set(
            &mut inherited,
            "/securityContext",
            json!({"runAsUser":1000,"runAsGroup":2000}),
        );
        let identity = PodRuntimeProfile
            .container(&inherited, &inherited["containers"][0])
            .unwrap();
        assert_eq!((identity.run_as_user, identity.run_as_group), (1000, 2000));
    }
    #[test]
    fn unimplemented_semantics_are_refused() {
        for (pointer, value) in [
            ("/hostNetwork", json!(true)),
            (
                "/initContainers",
                json!([{"name":"init","image":"busybox"}]),
            ),
            ("/enableServiceLinks", json!(true)),
            ("/imagePullSecrets", json!([{"name":"registry"}])),
            ("/terminationGracePeriodSeconds", json!(31)),
            ("/restartPolicy", json!("Sometimes")),
            ("/dnsPolicy", json!("ClusterFirstWithHostNet")),
            ("/hostname", json!("has_underscore")),
            (
                "/securityContext",
                json!({"sysctls":[{"name":"net.ipv4.tcp_rmem","value":"1"}]}),
            ),
            ("/containers/0/securityContext/privileged", json!(true)),
            ("/containers/0/securityContext/runAsUser", json!(0)),
            ("/containers/0/securityContext/runAsGroup", json!(0)),
            (
                "/containers/0/securityContext/allowPrivilegeEscalation",
                json!(true),
            ),
            (
                "/containers/0/securityContext/seccompProfile",
                json!({"type":"Unconfined"}),
            ),
            (
                "/containers/0/securityContext/seccompProfile",
                json!({"type":"Localhost","localhostProfile":"x.json"}),
            ),
            (
                "/containers/0/securityContext/capabilities/add",
                json!(["NET_BIND_SERVICE"]),
            ),
            ("/containers/0/securityContext/capabilities/drop", json!([])),
            ("/containers/0/securityContext/procMount", json!("Unmasked")),
            (
                "/containers/0/livenessProbe",
                json!({"httpGet":{"port":80}}),
            ),
            (
                "/containers/0/readinessProbe",
                json!({"httpGet":{"port":80,"host":"metadata.internal"}}),
            ),
            (
                "/containers/0/readinessProbe",
                json!({"httpGet":{"port":80},"exec":{"command":["true"]}}),
            ),
            (
                "/containers/0/terminationMessagePolicy",
                json!("FallbackToLogsOnError"),
            ),
            ("/containers/0/workingDir", json!("relative")),
            (
                "/containers/0/env",
                json!([{"name":"X","valueFrom":{"resourceFieldRef":{"resource":"limits.cpu"}}}]),
            ),
            (
                "/containers/0/env",
                json!([{"name":"X","valueFrom":{"fieldRef":{"fieldPath":"status.podIP"}}}]),
            ),
            (
                "/containers/0/envFrom",
                json!([{"secretRef":{"name":"s"},"optional":true}]),
            ),
            (
                "/containers/0/volumeMounts",
                json!([{"name":"missing","mountPath":"/x"}]),
            ),
            (
                "/containers/0/volumeMounts",
                json!([{"name":"config","mountPath":"/x","subPath":"a"}]),
            ),
            (
                "/containers/0/volumeMounts",
                json!([{"name":"config","mountPath":"/etc/a"},{"name":"secret","mountPath":"/etc/a/b"}]),
            ),
            ("/volumes", json!([{"name":"host","hostPath":{"path":"/"}}])),
            ("/volumes", json!([{"name":"scratch","emptyDir":{}}])),
            (
                "/volumes",
                json!([{"name":"both","configMap":{"name":"a"},"secret":{"secretName":"b"}}]),
            ),
            ("/volumes", json!([{"name":"..","configMap":{"name":"a"}}])),
            (
                "/volumes",
                json!([{"name":"a","configMap":{"name":"x"}},{"name":"a","secret":{"secretName":"y"}}]),
            ),
        ] {
            let mut bad = spec();
            set(&mut bad, pointer, value);
            assert!(PodRuntimeProfile.check(&bad).is_err(), "{pointer}");
        }
        for path in [
            "",
            "../escape",
            "/absolute",
            "..data",
            "a/../b",
            "a/./b",
            "a//b",
            "a/",
            "x\0y",
        ] {
            let mut bad = spec();
            bad["volumes"][0]["configMap"]["items"][0]["path"] = json!(path);
            assert!(PodRuntimeProfile.check(&bad).is_err(), "{path:?}");
        }
        for path in [
            "/",
            "/proc",
            "/sys/a",
            "/dev/shm",
            "/etc/../proc",
            "relative",
        ] {
            let mut bad = spec();
            bad["containers"][0]["volumeMounts"][0]["mountPath"] = json!(path);
            assert!(PodRuntimeProfile.check(&bad).is_err(), "{path}");
        }
        for value in [json!(-1), json!(512), json!("0444"), json!(true)] {
            let mut bad = spec();
            bad["volumes"][0]["configMap"]["defaultMode"] = value;
            assert!(PodRuntimeProfile.check(&bad).is_err());
        }
        let mut bad = spec();
        bad["volumes"][0]["configMap"]["items"] =
            json!([{"key":"a","path":"nested"},{"key":"b","path":"nested/mode"}]);
        assert!(PodRuntimeProfile.check(&bad).is_err());
        // A bound token request and a node-local claim are executed paths.
        let mut token = spec();
        token["automountServiceAccountToken"] = json!(true);
        PodRuntimeProfile.check(&token).unwrap();
        let mut claim = spec();
        claim["volumes"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name":"data","persistentVolumeClaim":{"claimName":"web-data"}}));
        PodRuntimeProfile.check(&claim).unwrap();
        for bad in ["../escape", "", "a/b"] {
            let mut refused = claim.clone();
            refused["volumes"][2]["persistentVolumeClaim"]["claimName"] = json!(bad);
            assert!(PodRuntimeProfile.check(&refused).is_err(), "{bad}");
        }
        assert!(PodRuntimeProfile.check(&json!({"containers":[]})).is_err());
        assert!(PodRuntimeProfile.check(&Value::Null).is_err());
        assert_eq!(
            PodRuntimeProfile.check(&json!({"containers":[{"name":"w","image":"i"}]})),
            Err(Unsupported(
                "service-account token projection is not implemented"
            ))
        );
    }
    #[test]
    fn probes_cannot_choose_a_host_or_add_arbitrary_credentials() {
        probe(&json!({"httpGet":{"port":8080,"path":"/ready"}})).unwrap();
        probe(&json!({"tcpSocket":{"port":8080},"periodSeconds":5})).unwrap();
        for p in [
            json!({"httpGet":{"port":8080,"host":"metadata.internal"}}),
            json!({"httpGet":{"port":8080,"httpHeaders":[{"name":"Authorization","value":"secret"}]}}),
            json!({"httpGet":{"port":8080,"path":"//outside"}}),
            json!({"httpGet":{"port":8080,"scheme":"HTTPS"}}),
            json!({"httpGet":{"port":8080},"exec":{"command":["true"]}}),
            json!({"tcpSocket":{"port":8080},"periodSeconds":0}),
        ] {
            assert!(probe(&p).is_err(), "{p}");
        }
    }
    #[test]
    /// # Panics
    /// Panics when optional runtimeClassName handling differs from the profile contract.
    fn runtime_class_name_extension_and_profile_checks() {
        for pointer in ["/runtimeClassName"] {
            for value in [json!("kata-clh"), json!("a.b-c"), Value::Null, json!(null)] {
                let mut spec = spec();
                set(&mut spec, pointer, value.clone());
                assert!(PodRuntimeProfile.check(&spec).is_ok(), "{value}");
            }
        }
        let mut absent = spec();
        PodRuntimeProfile.check(&absent).unwrap();
        set(&mut absent, "/runtimeClassName", json!("kata-clh"));
        let probe = extension(&absent).unwrap().unwrap();
        assert!(probe.get("runtimeClassName").is_none());
        let mut projected = spec();
        set(&mut projected, "/automountServiceAccountToken", json!(true));
        set(&mut projected, "/runtimeClassName", json!("kata-clh"));
        PodRuntimeProfile.check(&projected).unwrap();
        let probe = extension(&projected).unwrap().unwrap();
        assert_eq!(
            probe.get("automountServiceAccountToken"),
            Some(&json!(false))
        );
        assert!(probe.get("runtimeClassName").is_none());
    }

    #[test]
    /// # Panics
    /// Panics when invalid runtimeClassName or overhead is accepted.
    fn runtime_class_and_overhead_fail_closed() {
        for invalid in [
            json!(""),
            json!(1),
            json!(["kata-clh"]),
            json!({"name": "kata-clh"}),
            json!("Upper"),
            json!("bad_name"),
            json!("-leading"),
            json!("a..b"),
            json!("a".repeat(254)),
        ] {
            let mut spec = spec();
            set(&mut spec, "/runtimeClassName", invalid.clone());
            assert!(PodRuntimeProfile.check(&spec).is_err(), "{invalid}");
        }
        let mut claim = spec();
        set(
            &mut claim,
            "/volumes",
            json!([
                {"name":"config","configMap":{"name":"settings","defaultMode":292,"items":[{"key":"mode","path":"nested/mode","mode":256}]}},
                {"name":"secret","secret":{"secretName":"credentials"}},
                {"name":"data","persistentVolumeClaim":{"claimName":"web-data"}}
            ]),
        );
        set(&mut claim, "/runtimeClassName", json!("kata-clh"));
        PodRuntimeProfile.check(&claim).unwrap();
        let mut overhead = spec();
        set(&mut overhead, "/overhead", json!({"cpu":"10m"}));
        assert!(PodRuntimeProfile.check(&overhead).is_err());
    }
    #[test]
    /// # Panics
    /// Panics when a valid projected volume or its mount is not validated and stripped.
    fn projected_volume_and_mount_are_stripped_before_overlay() {
        let mut spec = spec();
        set(
            &mut spec,
            "/volumes",
            json!([
                {"name":"config","configMap":{"name":"settings"}},
                {"name":"secret","secret":{"secretName":"credentials"}},
                {"name":"token","projected":{"sources":[
                    {"serviceAccountToken":{"path":"token","expirationSeconds":3600}},
                    {"configMap":{"name":"kube-root-ca.crt"}},
                    {"downwardAPI":{"items":[{"path":"namespace","fieldRef":{"fieldPath":"metadata.namespace"}}]}}
                ]}}
            ]),
        );
        set(
            &mut spec,
            "/containers/0/volumeMounts",
            json!([
                {"name":"config","mountPath":"/etc/project/config"},
                {"name":"secret","mountPath":"/etc/project/secret"},
                {"name":"token","mountPath":"/var/run/secrets/kubernetes.io/serviceaccount","readOnly":true}
            ]),
        );
        PodRuntimeProfile.check(&spec).unwrap();
        let probe = extension(&spec).unwrap().unwrap();
        assert_eq!(
            probe.get("volumes").and_then(Value::as_array).map(Vec::len),
            Some(2)
        );
        let mounts = probe
            .get("containers")
            .and_then(Value::as_array)
            .and_then(|containers| containers.first())
            .and_then(|container| container.get("volumeMounts"))
            .and_then(Value::as_array)
            .map(Vec::len);
        assert_eq!(mounts, Some(2));
    }

    fn base_projected_volume() -> Value {
        json!({
            "name": "token",
            "projected": {
                "sources": [
                    {"serviceAccountToken": {"path": "token", "expirationSeconds": 3600}},
                    {"configMap": {"name": "kube-root-ca.crt"}},
                    {"downwardAPI": {"items": [{"path": "namespace", "fieldRef": {"fieldPath": "metadata.namespace"}}]}}
                ]
            }
        })
    }

    fn projected_with(pointer: &str, value: Value) -> Value {
        let mut volume = base_projected_volume();
        set(&mut volume, pointer, value);
        volume
    }

    /// # Panics
    #[test]
    fn projected_volume_mode_and_token_bounds() {
        assert_eq!(
            projection(&projected_with("/projected/defaultMode", json!(0o777))),
            Ok(true)
        );
        assert!(projection(&projected_with("/projected/defaultMode", json!(0o1000))).is_err());
        let tok = "/projected/sources/0/serviceAccountToken";
        assert_eq!(
            projection(&projected_with(
                &format!("{tok}/audience"),
                json!("a".repeat(256))
            )),
            Ok(true)
        );
        for (field, val) in [
            ("audience", json!("a".repeat(257))),
            ("audience", json!("")),
            ("expirationSeconds", json!(599)),
        ] {
            assert!(projection(&projected_with(&format!("{tok}/{field}"), val)).is_err());
        }
    }

    /// # Panics
    #[test]
    fn projected_volume_rejects_invalid_sources() {
        for (ptr, val) in [
            (
                "/projected/sources/0/serviceAccountToken/path",
                json!("other"),
            ),
            ("/projected/sources/1/configMap/name", json!("other")),
            ("/projected/sources/1/configMap/optional", json!(true)),
            (
                "/projected/sources/2/downwardAPI/items/0/path",
                json!("other"),
            ),
            (
                "/projected/sources/2/downwardAPI/items/0/fieldRef/fieldPath",
                json!("metadata.name"),
            ),
            ("/projected/sources/2/downwardAPI/extra", json!(true)),
            (
                "/projected/sources",
                json!([
                    {"serviceAccountToken": {"path": "token"}},
                    {"serviceAccountToken": {"path": "token"}},
                    {"configMap": {"name": "kube-root-ca.crt"}}
                ]),
            ),
        ] {
            assert!(projection(&projected_with(ptr, val)).is_err(), "{ptr}");
        }
    }
    /// # Panics
    /// Panics if `strip_subdomain` accepts invalid labels or drops valid ones.
    #[test]
    fn strip_subdomain_validates_dns_label() {
        assert!(strip_subdomain(&json!({})).unwrap().is_none(), "absent");
        assert!(
            strip_subdomain(&json!({"subdomain": null}))
                .unwrap()
                .is_none(),
            "null"
        );
        let ok = strip_subdomain(&json!({"subdomain": "db-hs"})).unwrap();
        assert!(
            ok.is_some() && ok.as_ref().and_then(|v| v.get("subdomain")).is_none(),
            "stripped"
        );
        assert!(
            strip_subdomain(&json!({"subdomain": "Bad_Label"})).is_err(),
            "invalid chars"
        );
        assert!(
            strip_subdomain(&json!({"subdomain": "a".repeat(64)})).is_err(),
            "too long"
        );
        assert!(
            strip_subdomain(&json!({"subdomain": 123})).is_err(),
            "non-string"
        );
        let both = strip_dns_fields(&json!({"subdomain": "db-hs", "setHostnameAsFQDN": true}))
            .unwrap()
            .unwrap();
        assert!(both.get("subdomain").is_none() && both.get("setHostnameAsFQDN").is_none());
        assert!(strip_fqdn_flag(&json!({"setHostnameAsFQDN": null}))
            .unwrap()
            .is_some());
        assert!(strip_fqdn_flag(&json!({"setHostnameAsFQDN": "yes"})).is_err());
    }
}
