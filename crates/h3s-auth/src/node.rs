//! Node authorizer policy for the implemented M1 resources. The API supplies
//! current Pod relationships; an unverified username is never an identity.
use crate::{ResourceRequest, User};

/// `related` means the API verified an assigned Pod or a namespaced reference
/// from one. `selected_node` is a parsed exact spec.nodeName field requirement.
/// A false decision grants nothing, and node identities remain default-deny
/// even when additive RBAC grants another resource.
pub fn node_allows(
    user: &User,
    request: &ResourceRequest<'_>,
    selected_node: Option<&str>,
    related: bool,
) -> bool {
    let Some(node) = user.node_name() else {
        return false;
    };
    let read = matches!(request.verb, "get" | "list" | "watch");
    if node_event_allows(request) {
        return true;
    }
    if let Some(allowed) = node_allowlisted_read_or_token(request, read, related) {
        return allowed;
    }
    if let Some(allowed) = node_core_or_lease_allows(request, node, read) {
        return allowed;
    }
    node_pod_allows(request, node, selected_node, related)
}

fn node_core_or_lease_allows(r: &ResourceRequest<'_>, node: &str, read: bool) -> Option<bool> {
    match (r.group, r.resource, r.subresource) {
        ("", "nodes", None) => Some(own_node_allows(r.verb, r.name, node, read)),
        ("", "nodes", Some("status")) => Some(own_node_status_allows(r.verb, r.name, node)),
        ("coordination.k8s.io", "leases", None) => Some(lease_allows(r, node)),
        _ => None,
    }
}

fn node_pod_allows(
    r: &ResourceRequest<'_>,
    node: &str,
    selected_node: Option<&str>,
    related: bool,
) -> bool {
    match (r.group, r.resource, r.subresource) {
        ("", "pods", None) => pod_allows(r, node, selected_node, related),
        ("", "pods", Some("status")) => matches!(r.verb, "update" | "patch") && related,
        ("", "pods", Some("eviction")) => false,
        _ => false,
    }
}

fn is_node_event(r: &ResourceRequest<'_>) -> bool {
    matches!((r.group, r.resource, r.subresource), ("", "events", None)) && r.namespace.is_some()
}

fn node_event_allows(r: &ResourceRequest<'_>) -> bool {
    is_node_event(r) && matches!(r.verb, "create" | "patch" | "update")
}

fn is_allowlisted_node_read(r: &ResourceRequest<'_>) -> bool {
    matches!(
        (r.group, r.resource, r.subresource),
        (
            "",
            "services" | "persistentvolumes" | "persistentvolumeclaims",
            None
        ) | ("discovery.k8s.io", "endpointslices", None)
            | ("node.k8s.io", "runtimeclasses", None)
    )
}
fn node_allowlisted_read_or_token(
    r: &ResourceRequest<'_>,
    read: bool,
    related: bool,
) -> Option<bool> {
    if is_allowlisted_node_read(r) {
        return Some(read);
    }
    match (r.group, r.resource, r.subresource) {
        ("", "configmaps" | "secrets", None) => Some(read && related),
        ("", "serviceaccounts", Some("token")) => Some(r.verb == "create"),
        _ => None,
    }
}

fn own_node_allows(verb: &str, name: Option<&str>, node: &str, read: bool) -> bool {
    (read && name == Some(node)) || matches!(verb, "create" | "update" | "patch")
}

fn own_node_status_allows(verb: &str, name: Option<&str>, node: &str) -> bool {
    matches!(verb, "update" | "patch") && name == Some(node)
}

fn pod_allows(
    r: &ResourceRequest<'_>,
    node: &str,
    selected_node: Option<&str>,
    related: bool,
) -> bool {
    match r.verb {
        "get" | "delete" => related,
        "list" | "watch" => selected_node == Some(node) || related,
        _ => false,
    }
}

fn lease_allows(r: &ResourceRequest<'_>, node: &str) -> bool {
    r.namespace == Some("kube-node-lease")
        && (r.verb == "create"
            || (r.name == Some(node) && matches!(r.verb, "get" | "update" | "patch" | "delete")))
}

fn domain_is(domain: &str, suffix: &str) -> bool {
    domain == suffix
        || domain
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

/// Kubernetes v1.34 kubelet label namespaces and well-known exceptions.
/// Administrative isolation labels cannot be set, changed, or removed by nodes.
pub fn node_label_allowed(key: &str) -> bool {
    let Some((domain, _)) = key.split_once('/') else {
        return true;
    };
    if domain_is(domain, "node-restriction.kubernetes.io") {
        return false;
    }
    if ["kubelet.kubernetes.io", "node.kubernetes.io"]
        .iter()
        .any(|d| domain_is(domain, d))
    {
        return true;
    }
    if matches!(
        key,
        "kubernetes.io/hostname"
            | "kubernetes.io/arch"
            | "kubernetes.io/os"
            | "beta.kubernetes.io/arch"
            | "beta.kubernetes.io/os"
            | "beta.kubernetes.io/instance-type"
            | "node.kubernetes.io/instance-type"
            | "failure-domain.beta.kubernetes.io/zone"
            | "failure-domain.beta.kubernetes.io/region"
            | "topology.kubernetes.io/zone"
            | "topology.kubernetes.io/region"
    ) {
        return true;
    }
    !["kubernetes.io", "k8s.io"]
        .iter()
        .any(|d| domain_is(domain, d))
}

/// Administrative and isolation annotations are protected on Node objects.
/// Kubelet-owned namespaces and the standard volume attach annotation remain
/// usable; custom domains such as Flannel annotations are allowed.
pub fn node_annotation_allowed(key: &str) -> bool {
    if key == "volumes.kubernetes.io/controller-managed-attach-detach" {
        return true;
    }
    let Some((domain, _)) = key.split_once('/') else {
        return true;
    };
    if domain_is(domain, "node-restriction.kubernetes.io") {
        return false;
    }
    let kubelet = ["kubelet.kubernetes.io", "node.kubernetes.io"]
        .iter()
        .any(|d| domain_is(domain, d));
    let admin = ["kubernetes.io", "k8s.io"]
        .iter()
        .any(|d| domain_is(domain, d));
    kubelet || !admin
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics when a node identity is allowed to evict a Pod.
    #[test]
    fn node_eviction_is_default_denied() {
        let user = User {
            name: "system:node:worker".into(),
            groups: vec!["system:nodes".into(), "system:authenticated".into()],
        };
        let request = ResourceRequest {
            verb: "create",
            group: "",
            resource: "pods",
            subresource: Some("eviction"),
            namespace: Some("team-a"),
            name: Some("web"),
        };
        assert!(
            !node_allows(&user, &request, Some("worker"), true),
            "node eviction must be denied even when the Pod is related"
        );
        assert!(
            !node_allows(&user, &request, Some("worker"), false),
            "node eviction must be denied for unrelated Pods"
        );
    }

    /// # Panics
    /// Panics when node Pod read or status update policy drifts.
    #[test]
    fn node_pod_subresources_keep_only_related_status_updates() {
        let user = User {
            name: "system:node:worker".into(),
            groups: vec!["system:nodes".into(), "system:authenticated".into()],
        };
        let request = |verb, subresource| ResourceRequest {
            verb,
            group: "",
            resource: "pods",
            subresource,
            namespace: Some("team-a"),
            name: Some("web"),
        };
        assert!(
            node_allows(&user, &request("get", None), Some("worker"), true),
            "related Pod get allowed"
        );
        assert!(
            node_allows(&user, &request("list", None), Some("worker"), false),
            "selected-node Pod list allowed"
        );
        assert!(
            node_allows(&user, &request("update", Some("status")), None, true),
            "related status update allowed"
        );
        assert!(
            !node_allows(&user, &request("update", Some("status")), None, false),
            "unrelated status update denied"
        );
    }
}
