//! X.509 identity extraction and Kubernetes v1.34 RBAC evaluation.
//!
//! The API supplies an authorization snapshot read through its storage boundary.
//! This crate neither reads the database nor grants permissions from HTTP headers.
pub mod bootstrap;
mod node;
pub use node::{node_allows, node_annotation_allowed, node_label_allowed};

use k8s_openapi::api::rbac::v1::{
    ClusterRole, ClusterRoleBinding, PolicyRule, Role, RoleBinding, Subject,
};
use x509_parser::prelude::{FromDer, X509Certificate};

pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");
const RBAC_GROUP: &str = "rbac.authorization.k8s.io";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User {
    pub name: String,
    pub groups: Vec<String>,
}
#[derive(Debug, thiserror::Error)]
#[error("client certificate must contain one nonempty CN and valid organization names")]
pub struct InvalidIdentity;
impl User {
    /// Only call after rustls has verified the certificate chain, validity,
    /// ClientAuth EKU, and proof of possession during the TLS handshake.
    pub fn from_verified_certificate(der: &[u8]) -> Result<Self, InvalidIdentity> {
        let (remaining, certificate) =
            X509Certificate::from_der(der).map_err(|_| InvalidIdentity)?;
        if !remaining.is_empty() {
            return Err(InvalidIdentity);
        }
        let name = parse_single_cn(&certificate)?;
        let groups = parse_org_groups(&certificate)?;
        Ok(Self { name, groups })
    }
    pub fn is_superuser(&self) -> bool {
        self.groups.iter().any(|g| g == "system:masters")
    }
    pub fn node_name(&self) -> Option<&str> {
        self.groups
            .iter()
            .any(|g| g == "system:nodes")
            .then(|| self.name.strip_prefix("system:node:"))
            .flatten()
            .filter(|s| !s.is_empty())
    }
}

#[derive(Clone, Debug)]
pub struct ResourceRequest<'a> {
    pub verb: &'a str,
    pub group: &'a str,
    pub resource: &'a str,
    pub subresource: Option<&'a str>,
    pub namespace: Option<&'a str>,
    pub name: Option<&'a str>,
}
#[derive(Clone, Debug)]
pub enum Request<'a> {
    Resource(ResourceRequest<'a>),
    NonResource { verb: &'a str, path: &'a str },
}

/// Immutable per-request view. Missing/invalid role references yield no grant.
#[derive(Default)]
pub struct Rbac {
    pub roles: Vec<Role>,
    pub cluster_roles: Vec<ClusterRole>,
    pub role_bindings: Vec<RoleBinding>,
    pub cluster_role_bindings: Vec<ClusterRoleBinding>,
}
/// Validates a single non-empty DN attribute without control characters.
///
/// # Errors
/// Returns `InvalidIdentity` when empty or containing control characters.
fn valid_dn_text(value: &str) -> Result<&str, InvalidIdentity> {
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(InvalidIdentity);
    }
    Ok(value)
}
/// Extracts the single required CN string from a certificate subject.
///
/// # Errors
/// Returns `InvalidIdentity` when CN count != 1 or text is invalid.
fn parse_single_cn(certificate: &X509Certificate<'_>) -> Result<String, InvalidIdentity> {
    let mut names = certificate.subject().iter_common_name();
    let Some(first) = names.next() else {
        return Err(InvalidIdentity);
    };
    if names.next().is_some() {
        return Err(InvalidIdentity);
    }
    let name = first.as_str().map_err(|_| InvalidIdentity)?;
    Ok(valid_dn_text(name)?.to_owned())
}
fn push_unique_group(groups: &mut Vec<String>, group: &str) {
    if !groups.iter().any(|g| g == group) {
        groups.push(group.to_owned());
    }
}
/// Extracts deduplicated organization groups, always including `system:authenticated`.
///
/// # Errors
/// Returns `InvalidIdentity` when an organization attribute is invalid.
fn parse_org_groups(certificate: &X509Certificate<'_>) -> Result<Vec<String>, InvalidIdentity> {
    let mut groups = Vec::new();
    for org in certificate.subject().iter_organization() {
        let org = valid_dn_text(org.as_str().map_err(|_| InvalidIdentity)?)?;
        push_unique_group(&mut groups, org);
    }
    push_unique_group(&mut groups, "system:authenticated");
    Ok(groups)
}
fn request_namespace<'a>(request: &'a Request<'_>) -> Option<&'a str> {
    match request {
        Request::Resource(r) => r.namespace.filter(|s| !s.is_empty()),
        Request::NonResource { .. } => None,
    }
}
impl Rbac {
    pub fn allows(&self, user: &User, request: &Request<'_>) -> bool {
        if user.is_superuser() {
            return true;
        }
        if self
            .cluster_role_bindings
            .iter()
            .any(|b| self.cluster_binding_allows(b, user, request))
        {
            return true;
        }
        // RoleBindings cannot authorize cluster-scoped resources/nonresource URLs.
        let Some(namespace) = request_namespace(request) else {
            return false;
        };
        self.role_bindings
            .iter()
            .any(|b| self.role_binding_allows(b, namespace, user, request))
    }
    fn cluster_role_rules(&self, name: &str) -> Option<&[PolicyRule]> {
        self.cluster_roles
            .iter()
            .find(|r| r.metadata.name.as_deref() == Some(name))
            .and_then(|r| r.rules.as_deref())
    }
    fn role_rules(&self, namespace: &str, name: &str) -> Option<&[PolicyRule]> {
        self.roles
            .iter()
            .find(|r| {
                r.metadata.namespace.as_deref() == Some(namespace)
                    && r.metadata.name.as_deref() == Some(name)
            })
            .and_then(|r| r.rules.as_deref())
    }
    fn binding_rules(&self, binding: &RoleBinding, namespace: &str) -> Option<&[PolicyRule]> {
        match binding.role_ref.kind.as_str() {
            "Role" => self.role_rules(namespace, &binding.role_ref.name),
            "ClusterRole" => self.cluster_role_rules(&binding.role_ref.name),
            _ => None,
        }
    }
    fn cluster_binding_allows(
        &self,
        binding: &ClusterRoleBinding,
        user: &User,
        request: &Request<'_>,
    ) -> bool {
        let subjects = binding.subjects.as_deref().unwrap_or_default();
        binding.role_ref.api_group == RBAC_GROUP
            && binding.role_ref.kind == "ClusterRole"
            && subjects_match(subjects, user, None)
            && rules_allow(self.cluster_role_rules(&binding.role_ref.name), request)
    }
    fn role_binding_allows(
        &self,
        binding: &RoleBinding,
        namespace: &str,
        user: &User,
        request: &Request<'_>,
    ) -> bool {
        let subjects = binding.subjects.as_deref().unwrap_or_default();
        binding.metadata.namespace.as_deref() == Some(namespace)
            && binding.role_ref.api_group == RBAC_GROUP
            && subjects_match(subjects, user, Some(namespace))
            && rules_allow(self.binding_rules(binding, namespace), request)
    }
}
fn subjects_match(subjects: &[Subject], user: &User, binding_ns: Option<&str>) -> bool {
    subjects.iter().any(|s| match s.kind.as_str() {
        "User" => s.api_group.as_deref() == Some(RBAC_GROUP) && s.name == user.name,
        "Group" => s.api_group.as_deref() == Some(RBAC_GROUP) && user.groups.contains(&s.name),
        "ServiceAccount" => {
            s.api_group.as_deref().unwrap_or("").is_empty()
                && s.namespace
                    .as_deref()
                    .or(binding_ns)
                    .filter(|ns| !ns.is_empty())
                    .is_some_and(|ns| user.name == format!("system:serviceaccount:{ns}:{}", s.name))
        }
        _ => false,
    })
}
fn rules_allow(rules: Option<&[PolicyRule]>, request: &Request<'_>) -> bool {
    rules
        .unwrap_or_default()
        .iter()
        .any(|r| rule_allows(r, request))
}
fn contains(values: Option<&[String]>, value: &str) -> bool {
    values
        .unwrap_or_default()
        .iter()
        .any(|v| v == "*" || v == value)
}
fn nonresource_url_matches(url: &str, path: &str) -> bool {
    url == "*"
        || url == path
        || url
            .strip_suffix('*')
            .is_some_and(|prefix| path.starts_with(prefix))
}
fn nonresource_rule_allows(rule: &PolicyRule, path: &str) -> bool {
    rule.non_resource_urls
        .as_deref()
        .unwrap_or_default()
        .iter()
        .any(|url| nonresource_url_matches(url, path))
}
fn resource_name_allows(rule: &PolicyRule, target: Option<&str>) -> bool {
    rule.resource_names
        .as_deref()
        .filter(|names| !names.is_empty())
        .is_none_or(|names| target.is_some_and(|name| names.iter().any(|n| n == name)))
}
fn resource_pattern_matches(pattern: &str, resource: &str, subresource: Option<&str>) -> bool {
    pattern == "*"
        || pattern == resource
        || subresource.is_some_and(|sub| pattern == format!("*/{sub}"))
}
fn resource_rule_allows(rule: &PolicyRule, r: &ResourceRequest<'_>) -> bool {
    if !contains(rule.api_groups.as_deref(), r.group) {
        return false;
    }
    let subresource = r.subresource.filter(|s| !s.is_empty());
    let resource = match subresource {
        Some(sub) => format!("{}/{sub}", r.resource),
        None => r.resource.into(),
    };
    let matches = rule
        .resources
        .as_deref()
        .unwrap_or_default()
        .iter()
        .any(|v| resource_pattern_matches(v, &resource, subresource));
    matches && resource_name_allows(rule, r.name)
}
fn request_verb<'a>(request: &'a Request<'_>) -> &'a str {
    match request {
        Request::Resource(r) => r.verb,
        Request::NonResource { verb, .. } => verb,
    }
}
/// Mirrors Kubernetes v1.34 RBAC matching: wildcard group/verb/resource,
/// exact resource names, */subresource, and trailing-star nonresource URLs.
/// No inferred "pods/*" wildcard and no resourceName wildcard.
pub fn rule_allows(rule: &PolicyRule, request: &Request<'_>) -> bool {
    if !contains(Some(&rule.verbs), request_verb(request)) {
        return false;
    }
    match request {
        Request::NonResource { path, .. } => nonresource_rule_allows(rule, path),
        Request::Resource(r) => resource_rule_allows(rule, r),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics when DN text validation allows empty/control input or rejects valid names.
    #[test]
    fn valid_dn_text_rejects_empty_and_control_separately() {
        assert!(valid_dn_text("").is_err(), "empty rejected");
        assert!(valid_dn_text("a\nb").is_err(), "control char rejected");
        assert_eq!(
            valid_dn_text("alice").expect("valid"),
            "alice",
            "plain name ok"
        );
    }

    /// # Panics
    /// Panics when role lookup matches partial namespace or name independently.
    #[test]
    fn role_rules_requires_both_namespace_and_name() {
        let mut wrong_name = Role::default();
        wrong_name.metadata.namespace = Some("team-a".into());
        wrong_name.metadata.name = Some("other".into());
        wrong_name.rules = Some(vec![PolicyRule::default()]);
        let mut wrong_ns = Role::default();
        wrong_ns.metadata.namespace = Some("team-b".into());
        wrong_ns.metadata.name = Some("reader".into());
        wrong_ns.rules = Some(vec![PolicyRule::default()]);
        let rbac = Rbac {
            roles: vec![wrong_name, wrong_ns],
            ..Default::default()
        };
        assert!(
            rbac.role_rules("team-a", "reader").is_none(),
            "partial namespace or name must not match"
        );
    }
}
