use k8s_openapi::api::{
    apps::v1::{DaemonSet, Deployment, ReplicaSet, StatefulSet},
    authentication::v1::TokenReview,
    authorization::v1::{LocalSubjectAccessReview, SubjectAccessReview},
    batch::v1::{CronJob, Job},
    certificates::v1::CertificateSigningRequest,
    coordination::v1::Lease,
    core::v1::{
        ConfigMap, Endpoints, Event, Namespace, Node, PersistentVolume, PersistentVolumeClaim, Pod,
        PodTemplate, Secret, Service, ServiceAccount,
    },
    discovery::v1::EndpointSlice,
    networking::v1::{IPAddress, Ingress, IngressClass, NetworkPolicy, ServiceCIDR},
    node::v1::RuntimeClass,
    policy::v1::PodDisruptionBudget,
    rbac::v1::{ClusterRole, ClusterRoleBinding, Role, RoleBinding},
    storage::v1::StorageClass,
};
use serde_json::Value;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Resource {
    pub group: &'static str,
    pub version: &'static str,
    pub plural: &'static str,
    pub kind: &'static str,
    pub namespaced: bool,
    convert: fn(Value) -> Result<Value, serde_json::Error>,
}
/// # Errors
/// Returns an error when the operation or validation fails.
fn convert<T: serde::de::DeserializeOwned + serde::Serialize>(
    value: Value,
) -> Result<Value, serde_json::Error> {
    serde_json::to_value(serde_json::from_value::<T>(value)?)
}
/// Virtual create-only TokenReview resource used for RBAC; never persisted.
pub(crate) const TOKEN_REVIEW: Resource = Resource {
    group: "authentication.k8s.io",
    version: "v1",
    plural: "tokenreviews",
    kind: "TokenReview",
    namespaced: false,
    convert: convert::<TokenReview>,
};
/// Virtual create-only SubjectAccessReview resource used for RBAC; never persisted.
pub(crate) const SUBJECT_ACCESS_REVIEW: Resource = Resource {
    group: "authorization.k8s.io",
    version: "v1",
    plural: "subjectaccessreviews",
    kind: "SubjectAccessReview",
    namespaced: false,
    convert: convert::<SubjectAccessReview>,
};
/// Virtual create-only namespaced LocalSubjectAccessReview used for RBAC; never persisted.
pub(crate) const LOCAL_SUBJECT_ACCESS_REVIEW: Resource = Resource {
    group: "authorization.k8s.io",
    version: "v1",
    plural: "localsubjectaccessreviews",
    kind: "LocalSubjectAccessReview",
    namespaced: true,
    convert: convert::<LocalSubjectAccessReview>,
};
pub(crate) const RESOURCES: &[Resource] = &[
    Resource {
        group: "",
        version: "v1",
        plural: "namespaces",
        kind: "Namespace",
        namespaced: false,
        convert: convert::<Namespace>,
    },
    Resource {
        group: "",
        version: "v1",
        plural: "configmaps",
        kind: "ConfigMap",
        namespaced: true,
        convert: convert::<ConfigMap>,
    },
    Resource {
        group: "",
        version: "v1",
        plural: "secrets",
        kind: "Secret",
        namespaced: true,
        convert: convert::<Secret>,
    },
    Resource {
        group: "",
        version: "v1",
        plural: "pods",
        kind: "Pod",
        namespaced: true,
        convert: convert::<Pod>,
    },
    Resource {
        group: "",
        version: "v1",
        plural: "podtemplates",
        kind: "PodTemplate",
        namespaced: true,
        convert: convert::<PodTemplate>,
    },
    Resource {
        group: "",
        version: "v1",
        plural: "nodes",
        kind: "Node",
        namespaced: false,
        convert: convert::<Node>,
    },
    Resource {
        group: "",
        version: "v1",
        plural: "services",
        kind: "Service",
        namespaced: true,
        convert: convert::<Service>,
    },
    Resource {
        group: "",
        version: "v1",
        plural: "serviceaccounts",
        kind: "ServiceAccount",
        namespaced: true,
        convert: convert::<ServiceAccount>,
    },
    Resource {
        group: "apps",
        version: "v1",
        plural: "deployments",
        kind: "Deployment",
        namespaced: true,
        convert: convert::<Deployment>,
    },
    Resource {
        group: "apps",
        version: "v1",
        plural: "replicasets",
        kind: "ReplicaSet",
        namespaced: true,
        convert: convert::<ReplicaSet>,
    },
    Resource {
        group: "",
        version: "v1",
        plural: "endpoints",
        kind: "Endpoints",
        namespaced: true,
        convert: convert::<Endpoints>,
    },
    Resource {
        group: "discovery.k8s.io",
        version: "v1",
        plural: "endpointslices",
        kind: "EndpointSlice",
        namespaced: true,
        convert: convert::<EndpointSlice>,
    },
    Resource {
        group: "coordination.k8s.io",
        version: "v1",
        plural: "leases",
        kind: "Lease",
        namespaced: true,
        convert: convert::<Lease>,
    },
    Resource {
        group: "",
        version: "v1",
        plural: "events",
        kind: "Event",
        namespaced: true,
        convert: convert::<Event>,
    },
    Resource {
        group: "events.k8s.io",
        version: "v1",
        plural: "events",
        kind: "Event",
        namespaced: true,
        convert: convert::<k8s_openapi::api::events::v1::Event>,
    },
    Resource {
        group: "rbac.authorization.k8s.io",
        version: "v1",
        plural: "roles",
        kind: "Role",
        namespaced: true,
        convert: convert::<Role>,
    },
    Resource {
        group: "rbac.authorization.k8s.io",
        version: "v1",
        plural: "rolebindings",
        kind: "RoleBinding",
        namespaced: true,
        convert: convert::<RoleBinding>,
    },
    Resource {
        group: "rbac.authorization.k8s.io",
        version: "v1",
        plural: "clusterroles",
        kind: "ClusterRole",
        namespaced: false,
        convert: convert::<ClusterRole>,
    },
    Resource {
        group: "rbac.authorization.k8s.io",
        version: "v1",
        plural: "clusterrolebindings",
        kind: "ClusterRoleBinding",
        namespaced: false,
        convert: convert::<ClusterRoleBinding>,
    },
    Resource {
        group: "",
        version: "v1",
        plural: "persistentvolumes",
        kind: "PersistentVolume",
        namespaced: false,
        convert: convert::<PersistentVolume>,
    },
    Resource {
        group: "",
        version: "v1",
        plural: "persistentvolumeclaims",
        kind: "PersistentVolumeClaim",
        namespaced: true,
        convert: convert::<PersistentVolumeClaim>,
    },
    Resource {
        group: "storage.k8s.io",
        version: "v1",
        plural: "storageclasses",
        kind: "StorageClass",
        namespaced: false,
        convert: convert::<StorageClass>,
    },
    Resource {
        group: "networking.k8s.io",
        version: "v1",
        plural: "ingresses",
        kind: "Ingress",
        namespaced: true,
        convert: convert::<Ingress>,
    },
    Resource {
        group: "node.k8s.io",
        version: "v1",
        plural: "runtimeclasses",
        kind: "RuntimeClass",
        namespaced: false,
        convert: convert::<RuntimeClass>,
    },
    Resource {
        group: "apps",
        version: "v1",
        plural: "daemonsets",
        kind: "DaemonSet",
        namespaced: true,
        convert: convert::<DaemonSet>,
    },
    Resource {
        group: "apps",
        version: "v1",
        plural: "statefulsets",
        kind: "StatefulSet",
        namespaced: true,
        convert: convert::<StatefulSet>,
    },
    Resource {
        group: "batch",
        version: "v1",
        plural: "jobs",
        kind: "Job",
        namespaced: true,
        convert: convert::<Job>,
    },
    Resource {
        group: "batch",
        version: "v1",
        plural: "cronjobs",
        kind: "CronJob",
        namespaced: true,
        convert: convert::<CronJob>,
    },
    Resource {
        group: "networking.k8s.io",
        version: "v1",
        plural: "networkpolicies",
        kind: "NetworkPolicy",
        namespaced: true,
        convert: convert::<NetworkPolicy>,
    },
    Resource {
        group: "networking.k8s.io",
        version: "v1",
        plural: "ingressclasses",
        kind: "IngressClass",
        namespaced: false,
        convert: convert::<IngressClass>,
    },
    Resource {
        group: "certificates.k8s.io",
        version: "v1",
        plural: "certificatesigningrequests",
        kind: "CertificateSigningRequest",
        namespaced: false,
        convert: convert::<CertificateSigningRequest>,
    },
    Resource {
        group: "networking.k8s.io",
        version: "v1",
        plural: "servicecidrs",
        kind: "ServiceCIDR",
        namespaced: false,
        convert: convert::<ServiceCIDR>,
    },
    Resource {
        group: "networking.k8s.io",
        version: "v1",
        plural: "ipaddresses",
        kind: "IPAddress",
        namespaced: false,
        convert: convert::<IPAddress>,
    },
    Resource {
        group: "policy",
        version: "v1",
        plural: "poddisruptionbudgets",
        kind: "PodDisruptionBudget",
        namespaced: true,
        convert: convert::<PodDisruptionBudget>,
    },
];
impl Resource {
    pub fn valid_name(&self, name: &str) -> bool {
        if self.group == "rbac.authorization.k8s.io" {
            (1..=253).contains(&name.len())
                && !matches!(name, "." | "..")
                && name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-._:".contains(&c))
        } else if matches!(self.kind, "Service" | "Namespace") {
            valid_label_name(name)
        } else if self.kind == "IPAddress" {
            name.parse::<std::net::IpAddr>().is_ok()
        } else {
            valid_name(name)
        }
    }
    pub fn has_status(&self) -> bool {
        matches!(
            self.kind,
            "Pod"
                | "Node"
                | "Service"
                | "Namespace"
                | "Deployment"
                | "ReplicaSet"
                | "DaemonSet"
                | "StatefulSet"
                | "Job"
                | "CronJob"
                | "PersistentVolumeClaim"
                | "Ingress"
                | "CertificateSigningRequest"
                | "ServiceCIDR"
                | "PodDisruptionBudget"
        )
    }
    pub fn has_generation(&self) -> bool {
        matches!(
            self.kind,
            "Pod"
                | "Deployment"
                | "ReplicaSet"
                | "DaemonSet"
                | "StatefulSet"
                | "Job"
                | "CronJob"
                | "PodDisruptionBudget"
        )
    }
    pub(crate) fn has_scale(&self) -> bool {
        matches!(self.kind, "Deployment" | "ReplicaSet" | "StatefulSet")
    }
    pub fn api_version(&self) -> String {
        if self.group.is_empty() {
            self.version.into()
        } else {
            format!("{}/{}", self.group, self.version)
        }
    }
    /// # Errors
    /// Returns an error when the operation or validation fails.
    pub fn normalize(&self, value: Value) -> Result<Value, serde_json::Error> {
        (self.convert)(value)
    }
}
#[derive(Clone, Debug)]
pub(crate) struct Target {
    pub resource: Resource,
    pub namespace: Option<String>,
    pub name: Option<String>,
    pub subresource: Option<&'static str>,
}
impl Target {
    pub fn parse(path: &str) -> Option<Self> {
        if let Some(base) = path.strip_suffix("/finalize") {
            let mut target = Self::parse_resource(base, None)?;
            if let ("Namespace", Some(_)) = (target.resource.kind, target.name.as_ref()) {
                target.subresource = Some("finalize");
                return Some(target);
            }
            return None;
        }
        Self::parse_resource(path, None)
            .or_else(|| Self::parse_resource(path.strip_suffix("/status")?, Some("status")))
            .or_else(|| Self::parse_resource(path.strip_suffix("/approval")?, Some("approval")))
            .or_else(|| Self::parse_resource(path.strip_suffix("/binding")?, Some("binding")))
            .or_else(|| Self::parse_resource(path.strip_suffix("/eviction")?, Some("eviction")))
            .or_else(|| Self::parse_resource(path.strip_suffix("/log")?, Some("log")))
            .or_else(|| Self::parse_resource(path.strip_suffix("/exec")?, Some("exec")))
            .or_else(|| Self::parse_resource(path.strip_suffix("/token")?, Some("token")))
            .or_else(|| Self::parse_resource(path.strip_suffix("/scale")?, Some("scale")))
    }
    fn parse_resource(path: &str, subresource: Option<&'static str>) -> Option<Self> {
        let (resource, namespace, name) = parse_target_parts(path)?;
        if !validate_target(
            &resource,
            namespace.as_deref(),
            name.as_deref(),
            subresource,
        ) {
            return None;
        }
        Some(Self {
            subresource,
            resource,
            namespace,
            name,
        })
    }
    pub fn prefix(&self) -> String {
        let group = if self.resource.group.starts_with("events.k8s.io") {
            "events.k8s.io/"
        } else {
            ""
        };
        match &self.namespace {
            Some(ns) => format!("/registry/{group}{}/{ns}/", self.resource.plural),
            None => format!("/registry/{group}{}/", self.resource.plural),
        }
    }
}
fn split_api_path<'a>(parts: &'a [&'a str]) -> Option<(&'a str, &'a str, &'a [&'a str])> {
    match parts {
        ["api", version, tail @ ..] => Some(("", *version, tail)),
        ["apis", group, version, tail @ ..] => Some((*group, *version, tail)),
        _ => None,
    }
}

fn parse_target_parts(path: &str) -> Option<(Resource, Option<String>, Option<String>)> {
    let parts: Vec<_> = path.strip_prefix('/')?.split('/').collect();
    let (group, version, tail) = split_api_path(&parts)?;
    let (namespace, plural, name) = split_resource_tail(tail)?;
    Some((find_resource(group, version, plural)?, namespace, name))
}

fn split_named_tail<'a>(tail: &'a [&'a str]) -> Option<(&'a str, Option<String>)> {
    match tail {
        [plural] => Some((*plural, None)),
        [plural, name] => Some((*plural, Some((*name).to_owned()))),
        _ => None,
    }
}

fn split_resource_tail<'a>(
    tail: &'a [&'a str],
) -> Option<(Option<String>, &'a str, Option<String>)> {
    if let ["namespaces", ns, rest @ ..] = tail {
        if !rest.is_empty() {
            let (plural, name) = split_named_tail(rest)?;
            return Some((Some((*ns).to_owned()), plural, name));
        }
    }
    let (plural, name) = split_named_tail(tail)?;
    Some((None, plural, name))
}

fn find_resource(group: &str, version: &str, plural: &str) -> Option<Resource> {
    RESOURCES
        .iter()
        .find(|r| r.group == group && r.version == version && r.plural == plural)
        .copied()
}

fn valid_target_names(resource: &Resource, namespace: Option<&str>, name: Option<&str>) -> bool {
    if namespace.is_some() && !resource.namespaced {
        return false;
    }
    !name.is_some_and(|n| !resource.valid_name(n))
        && !namespace.is_some_and(|n| !valid_label_name(n))
}

fn is_pod_subresource(sub: &str) -> bool {
    matches!(sub, "binding" | "log" | "exec" | "eviction")
}

fn lifecycle_subresource_allowed(resource: &Resource, sub: &str) -> Option<bool> {
    match sub {
        "status" => Some(resource.has_status()),
        "scale" => Some(resource.has_scale()),
        _ => None,
    }
}

fn subresource_matches_kind(resource: &Resource, sub: &str) -> bool {
    if is_pod_subresource(sub) {
        return resource.kind == "Pod";
    }
    lifecycle_subresource_allowed(resource, sub)
        .or((sub == "approval").then_some(resource.kind == "CertificateSigningRequest"))
        .unwrap_or(sub == "token" && resource.kind == "ServiceAccount")
}

fn valid_subresource(
    resource: &Resource,
    name: Option<&str>,
    subresource: Option<&'static str>,
) -> bool {
    match subresource {
        None => true,
        Some(sub) => name.is_some() && subresource_matches_kind(resource, sub),
    }
}

fn validate_target(
    resource: &Resource,
    namespace: Option<&str>,
    name: Option<&str>,
    subresource: Option<&'static str>,
) -> bool {
    valid_target_names(resource, namespace, name) && valid_subresource(resource, name, subresource)
}

pub(crate) fn valid_label_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name.as_bytes()[name.len() - 1].is_ascii_alphanumeric()
}
const SUBDOMAIN_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-";
const SUBDOMAIN_EDGE: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
fn valid_subdomain_segment(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    bytes.iter().all(|byte| SUBDOMAIN_CHARS.contains(byte))
        && bytes
            .first()
            .is_some_and(|byte| SUBDOMAIN_EDGE.contains(byte))
        && bytes
            .last()
            .is_some_and(|byte| SUBDOMAIN_EDGE.contains(byte))
}
pub(crate) fn valid_name(name: &str) -> bool {
    name.len() <= 253 && name.split('.').all(valid_subdomain_segment)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// # Panics
    /// Panics when a registered resource fails typed normalization.
    fn assert_normalized_resource(resource: &Resource) {
        let api_version = resource.api_version();
        let input = json!({
            "apiVersion": api_version,
            "kind": resource.kind,
            "metadata": {"name": "probe"},
            "handler": "kata-clh",
            "unknownField": true
        });
        let normalized = resource.normalize(input).unwrap();
        assert_eq!(
            normalized.get("apiVersion").and_then(Value::as_str),
            Some(api_version.as_str()),
            "{}",
            resource.kind
        );
        assert_eq!(
            normalized.get("kind").and_then(Value::as_str),
            Some(resource.kind),
            "{}",
            resource.kind
        );
        assert!(
            normalized.get("unknownField").is_none(),
            "{}",
            resource.kind
        );
        if resource.kind == "RuntimeClass" {
            assert_eq!(
                normalized.get("handler").and_then(Value::as_str),
                Some("kata-clh")
            );
        }
    }

    /// # Panics
    /// Panics when IPAddress name validation or status capability drifts.
    #[test]
    fn ipaddress_valid_name_and_status_capability() {
        let ip = RESOURCES
            .iter()
            .find(|r| r.kind == "IPAddress")
            .expect("IPAddress resource");
        for name in ["255.255.255.255", "fe80::42:1dff:fe84:f9e2", "10.43.0.1"] {
            assert!(ip.valid_name(name), "accepts IP address {name}");
        }
        for name in ["not-an-ip", "999.1.1.1", "fe80::zzzz", ""] {
            assert!(!ip.valid_name(name), "rejects invalid IP address {name}");
        }
        let pod = RESOURCES
            .iter()
            .find(|r| r.kind == "Pod")
            .expect("Pod resource");
        assert!(
            !pod.valid_name("fe80::42:1dff:fe84:f9e2"),
            "Pod rejects colons"
        );
        let service_cidr = RESOURCES
            .iter()
            .find(|r| r.kind == "ServiceCIDR")
            .expect("ServiceCIDR resource");
        assert!(
            service_cidr.valid_name("kubernetes"),
            "ServiceCIDR DNS name"
        );
        assert!(service_cidr.has_status(), "ServiceCIDR has status");
        assert!(!ip.has_status(), "IPAddress has no status");
    }

    /// # Panics
    /// Panics when RBAC name validation drifts from its length or charset contract.
    #[test]
    fn rbac_valid_name_contract() {
        let role = RESOURCES
            .iter()
            .find(|r| r.kind == "Role")
            .expect("Role resource");
        assert!(
            role.valid_name("system:Admin"),
            "allows uppercase and colon"
        );
        let max = "a".repeat(253);
        assert!(role.valid_name(&max), "allows 253 characters");
        let too_long = "a".repeat(254);
        for name in ["", ".", "..", "bad/name", too_long.as_str()] {
            assert!(!role.valid_name(name), "rejects {name:?}");
        }
    }

    #[test]
    /// # Panics
    /// Panics when a registered resource fails typed normalization or bad metadata is accepted.
    fn normalize_converts_every_registered_resource_and_rejects_bad_metadata() {
        for resource in RESOURCES {
            assert_normalized_resource(resource);
        }
        let pod = RESOURCES.iter().find(|r| r.kind == "Pod").unwrap();
        assert!(pod.normalize(json!({"metadata": "not-an-object"})).is_err());
    }

    /// # Panics
    /// Panics when `valid_target_names` accepts invalid namespaces or resource names.
    #[test]
    fn valid_target_names_rejects_cluster_ns_and_invalid_names() {
        let pod = RESOURCES.iter().find(|r| r.kind == "Pod").unwrap();
        let node = RESOURCES.iter().find(|r| r.kind == "Node").unwrap();
        assert!(
            !valid_target_names(node, Some("default"), None),
            "cluster-scoped rejects ns"
        );
        assert!(
            !valid_target_names(pod, Some("BAD"), None),
            "invalid ns rejected"
        );
        assert!(
            !valid_target_names(pod, Some("default"), Some("BAD")),
            "invalid name rejected"
        );
        assert!(
            valid_target_names(pod, Some("default"), Some("ok")),
            "valid ns and name accepted"
        );
    }

    /// # Panics
    /// Panics when `has_status` or `has_generation` disagrees for workload/netpol kinds.
    #[test]
    fn workload_and_netpol_status_and_generation_flags() {
        for kind in ["DaemonSet", "StatefulSet", "Job", "CronJob"] {
            let res = RESOURCES.iter().find(|r| r.kind == kind).unwrap();
            assert!(res.has_status(), "{kind} has status");
            assert!(res.has_generation(), "{kind} has generation");
        }
        let netpol = RESOURCES
            .iter()
            .find(|r| r.kind == "NetworkPolicy")
            .unwrap();
        assert!(!netpol.has_status(), "NetworkPolicy has no status");
        assert!(!netpol.has_generation(), "NetworkPolicy has no generation");
    }

    /// # Panics
    /// Panics when `has_scale` or `/scale` target parsing disagrees with supported kinds.
    #[test]
    fn scale_subresource_matches_only_scalable_kinds() {
        for kind in ["Deployment", "ReplicaSet", "StatefulSet"] {
            let r = RESOURCES.iter().find(|r| r.kind == kind).unwrap();
            assert!(r.has_scale(), "{kind} supports scale");
        }
        for kind in ["DaemonSet", "Job", "CronJob", "NetworkPolicy"] {
            let r = RESOURCES.iter().find(|r| r.kind == kind).unwrap();
            assert!(!r.has_scale(), "{kind} does not support scale");
        }
        assert_eq!(
            Target::parse("/apis/apps/v1/namespaces/default/deployments/web/scale")
                .and_then(|t| t.subresource),
            Some("scale")
        );
        assert!(Target::parse("/apis/apps/v1/namespaces/default/daemonsets/ds/scale").is_none());
        let sa = RESOURCES
            .iter()
            .find(|r| r.kind == "ServiceAccount")
            .unwrap();
        let pod = RESOURCES.iter().find(|r| r.kind == "Pod").unwrap();
        assert!(subresource_matches_kind(sa, "token"));
        assert!(!subresource_matches_kind(sa, "other"));
        assert!(!subresource_matches_kind(pod, "token"));
        assert!(subresource_matches_kind(pod, "eviction"));
        assert_eq!(
            Target::parse("/api/v1/namespaces/default/pods/web/eviction")
                .and_then(|target| target.subresource),
            Some("eviction")
        );
        assert!(
            Target::parse("/api/v1/namespaces/default/configmaps/foo/eviction").is_none(),
            "eviction only applies to Pods"
        );
    }

    /// # Panics
    /// Panics when Event storage prefixes collide or drift by group.
    #[test]
    fn event_group_storage_prefixes_are_isolated() {
        let core = RESOURCES
            .iter()
            .find(|r| r.group.is_empty() && r.kind == "Event")
            .expect("core Event resource");
        let events = RESOURCES
            .iter()
            .find(|r| r.group == "events.k8s.io" && r.kind == "Event")
            .expect("events.k8s.io Event resource");
        let target = |resource: &Resource| Target {
            resource: *resource,
            namespace: Some("team-a".into()),
            name: None,
            subresource: None,
        };
        assert_eq!(
            target(core).prefix(),
            "/registry/events/team-a/",
            "core/v1 namespaced prefix"
        );
        assert_eq!(
            target(events).prefix(),
            "/registry/events.k8s.io/events/team-a/",
            "events.k8s.io namespaced prefix"
        );
        for (resource, expected) in [
            (core, "/registry/events/"),
            (events, "/registry/events.k8s.io/events/"),
        ] {
            let mut cluster = target(resource);
            cluster.namespace = None;
            assert_eq!(
                cluster.prefix(),
                expected,
                "cluster prefix {}",
                resource.group
            );
        }
    }
}
