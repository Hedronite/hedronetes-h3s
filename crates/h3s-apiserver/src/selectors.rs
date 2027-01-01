//! Kubernetes label and field selectors, shared by LIST and WATCH.
use super::{bad, Result};
use serde_json::Value;

#[derive(Clone, Debug, Default)]
pub(crate) struct Selection {
    labels: Vec<Requirement>,
    fields: Vec<Requirement>,
}
#[derive(Clone, Debug)]
struct Requirement {
    key: String,
    op: Op,
}
#[derive(Clone, Debug)]
enum Op {
    In(Vec<String>),
    NotIn(Vec<String>),
    Exists,
    Absent,
    Greater(i64),
    Less(i64),
}
impl Requirement {
    fn matches(&self, value: Option<&str>) -> bool {
        match &self.op {
            Op::In(values) => value.is_some_and(|v| values.iter().any(|wanted| wanted == v)),
            Op::NotIn(values) => value.is_none_or(|v| !values.iter().any(|wanted| wanted == v)),
            Op::Exists => value.is_some(),
            Op::Absent => value.is_none(),
            Op::Greater(n) => value
                .and_then(|v| v.parse::<i64>().ok())
                .is_some_and(|v| v > *n),
            Op::Less(n) => value
                .and_then(|v| v.parse::<i64>().ok())
                .is_some_and(|v| v < *n),
        }
    }
}
impl Selection {
    /// # Errors
    /// Returns an error when the operation or validation fails.
    pub fn parse(labels: &str, fields: &str, kind: &str) -> Result<Self> {
        let labels = split_labels(labels)?
            .into_iter()
            .map(parse_label)
            .collect::<Result<_>>()?;
        let fields = split_fields(fields)?
            .into_iter()
            .map(|s| parse_field(&s, kind))
            .collect::<Result<_>>()?;
        Ok(Self { labels, fields })
    }
    pub fn exact_name(&self) -> Option<&str> {
        self.exact_field("metadata.name")
    }
    pub fn exact_field(&self, field: &str) -> Option<&str> {
        self.fields.iter().find_map(|r| match &r.op {
            Op::In(values) if r.key == field && values.len() == 1 => Some(values[0].as_str()),
            _ => None,
        })
    }
    pub fn matches(&self, value: &Value) -> bool {
        self.labels
            .iter()
            .all(|r| r.matches(value["metadata"]["labels"][&r.key].as_str()))
            && self
                .fields
                .iter()
                .all(|r| r.matches(Some(&field_value(value, &r.key))))
    }
    pub fn with_field(mut self, field: &str, value: &str) -> Self {
        self.fields.push(Requirement {
            key: field.into(),
            op: Op::In(vec![value.into()]),
        });
        self
    }
    pub fn with_name(mut self, name: Option<&str>) -> Self {
        if let Some(name) = name {
            self.fields.push(Requirement {
                key: "metadata.name".into(),
                op: Op::In(vec![name.into()]),
            });
        }
        self
    }
}
fn field_value(value: &Value, path: &str) -> String {
    let mut current = value;
    for segment in path.split('.') {
        current = &current[segment];
    }
    if current.is_null() && path == "spec.unschedulable" {
        return "false".into();
    }
    if matches!(path, "source") {
        if let Value::Object(map) = current {
            return scalar_field_value(map.get("component").unwrap_or(&Value::Null));
        }
    }
    scalar_field_value(current)
}

fn scalar_field_value(current: &Value) -> String {
    match current {
        Value::String(s) => s.clone(),
        Value::Bool(v) => v.to_string(),
        Value::Number(v) => v.to_string(),
        _ => String::new(),
    }
}
/// # Errors
/// Returns an error on nested or unmatched selector parentheses.
fn toggle_label_paren(depth: &mut usize, open: bool) -> Result<()> {
    match (open, *depth) {
        (true, 0) => *depth = 1,
        (true, _) => return Err(bad("nested label selector set")),
        (false, 1) => *depth = 0,
        (false, _) => return Err(bad("unmatched selector parenthesis")),
    }
    Ok(())
}

/// # Errors
/// Returns an error when selector parentheses are nested, unmatched, or unclosed.
fn push_label_segment<'a>(
    s: &'a str,
    i: usize,
    state: &mut (usize, usize),
    out: &mut Vec<&'a str>,
) {
    if state.0 == 0 {
        out.push(s[state.1..i].trim());
        state.1 = i + 1;
    }
}

/// # Errors
/// Returns an error on nested or unmatched selector parentheses.
fn step_label_delimiter<'a>(
    s: &'a str,
    i: usize,
    c: char,
    state: &mut (usize, usize),
    out: &mut Vec<&'a str>,
) -> Result<()> {
    if matches!(c, '(' | ')') {
        return toggle_label_paren(&mut state.0, c == '(');
    }
    if c == ',' {
        push_label_segment(s, i, state, out);
    }
    Ok(())
}

/// # Errors
/// Returns an error when selector parentheses are invalid or a requirement is empty.
fn split_label_requirements(s: &str) -> Result<Vec<&str>> {
    let mut out = Vec::new();
    let mut state = (0usize, 0usize);
    for (i, c) in s.char_indices() {
        step_label_delimiter(s, i, c, &mut state, &mut out)?;
    }
    if state.0 != 0 {
        return Err(bad("unclosed selector set"));
    }
    out.push(s[state.1..].trim());
    if out.iter().any(|part| part.is_empty()) {
        return Err(bad("empty selector requirement"));
    }
    Ok(out)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn split_labels(s: &str) -> Result<Vec<&str>> {
    if s.trim().is_empty() {
        return Ok(vec![]);
    }
    if s.len() > 8192 {
        return Err(bad("label selector exceeds limit"));
    }
    split_label_requirements(s)
}
fn label_part(s: &str, empty: bool) -> bool {
    (empty && s.is_empty())
        || (!s.is_empty()
            && s.len() <= 63
            && s.as_bytes()[0].is_ascii_alphanumeric()
            && s.as_bytes()[s.len() - 1].is_ascii_alphanumeric()
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c)))
}
fn label_key(key: &str) -> bool {
    match key.split_once('/') {
        Some((prefix, name)) => {
            !prefix.is_empty()
                && prefix.len() <= 253
                && prefix.split('.').all(|s| {
                    !s.is_empty()
                        && s.len() <= 63
                        && s.as_bytes()[0].is_ascii_alphanumeric()
                        && s.as_bytes()[s.len() - 1].is_ascii_alphanumeric()
                        && s.bytes()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
                })
                && label_part(name, false)
        }
        None => label_part(key, false),
    }
}
fn split_label_requirement(s: &str) -> (&str, &str, bool) {
    if let Some(s) = s.strip_prefix('!') {
        return (s.trim(), "", true);
    }
    let end = s
        .find(|c: char| c.is_whitespace() || "=!<>()".contains(c))
        .unwrap_or(s.len());
    (&s[..end], s[end..].trim(), false)
}

/// # Errors
/// Returns an error when a comparison value is not a valid integer.
fn parse_int_value(value: &str) -> Result<i64> {
    parse_value(value)?
        .parse()
        .map_err(|error| bad(format!("selector comparison needs an integer: {error}")))
}

/// # Errors
/// Returns an error when an ordering operator has a non-integer operand.
fn parse_cmp_op(rest: &str) -> Result<Op> {
    if let Some(value) = rest.strip_prefix('>') {
        return Ok(Op::Greater(parse_int_value(value)?));
    }
    if let Some(value) = rest.strip_prefix('<') {
        return Ok(Op::Less(parse_int_value(value)?));
    }
    Err(bad("invalid label selector operator"))
}

/// # Errors
/// Returns an error when the label selector operator or value is invalid.
fn parse_equality_or_cmp(rest: &str) -> Result<Op> {
    if let Some(value) = rest.strip_prefix("!=") {
        return Ok(Op::NotIn(vec![parse_value(value)?]));
    }
    if let Some(value) = rest.strip_prefix("==").or_else(|| rest.strip_prefix('=')) {
        return Ok(Op::In(vec![parse_value(value)?]));
    }
    parse_cmp_op(rest)
}

/// # Errors
/// Returns an error when a set operator (`in` / `notin`) is malformed.
fn parse_set_op(rest: &str) -> Option<Result<Op>> {
    if let Some(values) = rest.strip_prefix("notin") {
        return Some(parse_set(values).map(Op::NotIn));
    }
    if let Some(values) = rest.strip_prefix("in") {
        return Some(parse_set(values).map(Op::In));
    }
    None
}

/// # Errors
/// Returns an error when the label selector operator or operand is invalid.
fn parse_label_op(rest: &str, absent: bool) -> Result<Op> {
    if absent {
        return Ok(Op::Absent);
    }
    if rest.is_empty() {
        return Ok(Op::Exists);
    }
    if let Some(op) = parse_set_op(rest) {
        return op;
    }
    parse_equality_or_cmp(rest)
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn parse_label(s: &str) -> Result<Requirement> {
    let (key, rest, absent) = split_label_requirement(s);
    if !label_key(key) {
        return Err(bad("invalid label selector key"));
    }
    Ok(Requirement {
        key: key.into(),
        op: parse_label_op(rest, absent)?,
    })
}
/// # Errors
/// Returns an error when the operation or validation fails.
fn parse_value(value: &str) -> Result<String> {
    let value = value.trim();
    if !label_part(value, true) {
        return Err(bad("invalid label selector value"));
    }
    Ok(value.into())
}
/// # Errors
/// Returns an error when the operation or validation fails.
fn parse_set(value: &str) -> Result<Vec<String>> {
    let inside = value
        .trim()
        .strip_prefix('(')
        .and_then(|v| v.strip_suffix(')'))
        .ok_or_else(|| bad("selector in/notin requires parentheses"))?;
    inside.split(',').map(parse_value).collect()
}
/// # Errors
/// Returns an error on an invalid field selector escape sequence.
fn push_escaped_char(c: char, current: &mut String) -> Result<()> {
    if !matches!(c, ',' | '=' | '\\') {
        return Err(bad("invalid field selector escape"));
    }
    current.push('\\');
    current.push(c);
    Ok(())
}

/// # Errors
/// Returns an error on invalid escape sequences.
fn step_field_char(
    c: char,
    escaped: &mut bool,
    current: &mut String,
    parts: &mut Vec<String>,
) -> Result<()> {
    if *escaped {
        push_escaped_char(c, current)?;
        *escaped = false;
    } else if c == '\\' {
        *escaped = true;
    } else if c == ',' {
        parts.push(std::mem::take(current));
    } else {
        current.push(c);
    }
    Ok(())
}

/// # Errors
/// Returns an error when a field selector exceeds 8192 bytes.
fn check_field_selector_bounds(s: &str) -> Result<bool> {
    if s.trim().is_empty() {
        return Ok(true);
    }
    if s.len() > 8192 {
        return Err(bad("field selector exceeds limit"));
    }
    Ok(false)
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// # Errors
/// Returns an error when a field selector exceeds limits or has invalid escapes.
fn split_fields(s: &str) -> Result<Vec<String>> {
    if check_field_selector_bounds(s)? {
        return Ok(vec![]);
    }
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut escaped = false;
    for c in s.chars() {
        step_field_char(c, &mut escaped, &mut current, &mut parts)?;
    }
    finish_field_parts(escaped, current, parts)
}

/// # Errors
/// Returns an error when a field selector ends with a trailing escape.
fn finish_field_parts(
    escaped: bool,
    current: String,
    mut parts: Vec<String>,
) -> Result<Vec<String>> {
    if escaped {
        return Err(bad("trailing selector escape"));
    }
    parts.push(current);
    Ok(parts)
}
/// # Panics
/// Panics when a precondition or fixture check fails.
fn unescape(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        out.push(if c == '\\' { chars.next().unwrap() } else { c });
    }
    out
}
fn field_operator_at(s: &str, i: usize, c: char) -> Option<(usize, usize, bool)> {
    if s.get(i..).is_some_and(|tail| tail.starts_with("!=")) {
        return Some((i, 2, true));
    }
    if c == '=' {
        let len = if s.get(i..).is_some_and(|tail| tail.starts_with("==")) {
            2
        } else {
            1
        };
        return Some((i, len, false));
    }
    None
}

/// # Errors
/// Returns an error when no `=`, `==`, or `!=` operator is present.
fn find_field_operator(s: &str) -> Result<(usize, usize, bool)> {
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if c == '\\' {
            escaped = true;
            continue;
        }
        if let Some(op) = field_operator_at(s, i, c) {
            return Ok(op);
        }
    }
    Err(bad("field selector requires =, == or !="))
}

fn supported_field_selector(kind: &str, key: &str) -> bool {
    const COMMON: &[&str] = &["metadata.name", "metadata.namespace"];
    const PAIRS: &[(&str, &str)] = &[
        ("Pod", "spec.nodeName"),
        ("Pod", "spec.restartPolicy"),
        ("Pod", "spec.schedulerName"),
        ("Pod", "spec.serviceAccountName"),
        ("Pod", "status.phase"),
        ("Pod", "status.podIP"),
        ("Pod", "status.nominatedNodeName"),
        ("Node", "spec.unschedulable"),
        ("Namespace", "status.phase"),
        ("Secret", "type"),
        ("Service", "spec.clusterIP"),
        ("Service", "spec.type"),
        ("ReplicaSet", "status.replicas"),
        ("Event", "involvedObject.kind"),
        ("Event", "involvedObject.namespace"),
        ("Event", "involvedObject.name"),
        ("Event", "involvedObject.uid"),
        ("Event", "involvedObject.apiVersion"),
        ("Event", "involvedObject.resourceVersion"),
        ("Event", "involvedObject.fieldPath"),
        ("Event", "reason"),
        ("Event", "reportingComponent"),
        ("Event", "source"),
        ("Event", "type"),
        ("Event", "regarding.kind"),
        ("Event", "regarding.namespace"),
        ("Event", "regarding.name"),
        ("Event", "regarding.uid"),
        ("Event", "regarding.apiVersion"),
        ("Event", "regarding.resourceVersion"),
        ("Event", "regarding.fieldPath"),
        ("Event", "reportingController"),
        ("Event", "note"),
        ("CertificateSigningRequest", "spec.signerName"),
    ];
    COMMON.contains(&key) || PAIRS.contains(&(kind, key))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn parse_field(s: &str, kind: &str) -> Result<Requirement> {
    let s = s.trim();
    let (pos, len, negated) = find_field_operator(s)?;
    let key = unescape(s[..pos].trim());
    let value = unescape(s[pos + len..].trim());
    if !supported_field_selector(kind, &key) {
        return Err(bad("unsupported field selector for this resource"));
    }
    let op = if negated {
        Op::NotIn(vec![value])
    } else {
        Op::In(vec![value])
    };
    Ok(Requirement { key, op })
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    /// # Panics
    /// Panics when a precondition or fixture check fails.
    #[test]
    fn label_set_absence_empty_values_and_numeric_comparisons() {
        let obj = json!({"metadata":{"labels":{"app":"web","tier":"","version":"12","example.org/role":"api"}}});
        for (expr, expected) in [
            ("app=web", true),
            ("app==web", true),
            ("app!=worker", true),
            ("missing!=x", true),
            ("missing notin (x)", true),
            ("missing in (x)", false),
            ("app in (web,worker),!disabled", true),
            ("tier in ()", true),
            ("tier notin ()", false),
            ("example.org/role,version>10", true),
            ("version<12", false),
            ("!app", false),
        ] {
            assert_eq!(
                Selection::parse(expr, "", "ConfigMap")
                    .unwrap()
                    .matches(&obj),
                expected,
                "{expr}"
            );
        }
        for invalid in [
            "a in (x",
            "a in ((x))",
            "a,,b",
            "a,",
            "a===b",
            "bad/key/extra=x",
            "!a=x",
            "a in (bad value)",
        ] {
            assert!(
                Selection::parse(invalid, "", "ConfigMap").is_err(),
                "{invalid}"
            );
        }
    }
    /// # Panics
    /// Panics when a precondition or fixture check fails.
    #[test]
    fn field_equality_escaping_and_resource_boundaries() {
        let obj =
            json!({"metadata":{"name":"web","namespace":"demo"},"spec":{"nodeName":"node-a"}});
        let selected =
            Selection::parse("", "metadata.name=web,spec.nodeName==node-a", "Pod").unwrap();
        assert!(selected.matches(&obj));
        assert_eq!(selected.exact_name(), Some("web"));
        assert!(!Selection::parse("", "metadata.namespace!=demo", "Pod")
            .unwrap()
            .matches(&obj));
        assert!(Selection::parse("", "spec.nodeName=node-a", "ConfigMap").is_err());
        assert!(Selection::parse("", "metadata.name=bad\\q", "Pod").is_err());
        assert_eq!(
            Selection::parse("", "metadata.name=a\\,b\\=c", "Pod")
                .unwrap()
                .exact_name(),
            Some("a,b=c")
        );
    }

    /// # Panics
    /// Panics when Node spec.unschedulable selector defaults do not match Kubernetes semantics.
    #[test]
    fn node_unschedulable_absent_matches_false_and_not_true() {
        let absent = json!({"metadata":{"name":"node-a"},"spec":{}});
        let null = json!({"metadata":{"name":"node-b"},"spec":{"unschedulable":null}});
        let unschedulable = json!({"metadata":{"name":"node-c"},"spec":{"unschedulable":true}});
        for node in [&absent, &null] {
            assert!(Selection::parse("", "spec.unschedulable=false", "Node")
                .unwrap()
                .matches(node));
            assert!(Selection::parse("", "spec.unschedulable!=true", "Node")
                .unwrap()
                .matches(node));
            assert!(!Selection::parse("", "spec.unschedulable=true", "Node")
                .unwrap()
                .matches(node));
        }
        assert!(Selection::parse("", "spec.unschedulable=true", "Node")
            .unwrap()
            .matches(&unschedulable));
        assert!(!Selection::parse("", "spec.unschedulable=false", "Node")
            .unwrap()
            .matches(&unschedulable));
        let replica_set = json!({"metadata":{"name":"rs"},"status":{"replicas":3}});
        assert!(Selection::parse("", "status.replicas=3", "ReplicaSet")
            .unwrap()
            .matches(&replica_set));
        let empty = json!({"metadata":{}});
        assert!(!Selection::parse("", "metadata.name=missing", "ConfigMap")
            .unwrap()
            .matches(&empty));
    }

    /// # Panics
    /// Panics if label length boundary or integer comparison parsing differs.
    #[test]
    fn split_labels_length_limit_and_parse_int_value() {
        let at_limit = "a".repeat(8192);
        assert!(split_labels(&at_limit).is_ok(), "8192 allowed");
        let over_limit = "a".repeat(8193);
        assert!(split_labels(&over_limit).is_err(), "8193 rejected");
        assert_eq!(parse_int_value("42").ok(), Some(42), "exact integer parsed");
    }
    /// # Panics
    /// Panics when Event field selectors do not match involved object fields.
    #[test]
    fn event_field_selectors_match_involved_object_and_event_fields() {
        let event = json!({
            "metadata": {"name": "ev-1", "namespace": "team-a"},
            "involvedObject": {
                "kind": "Pod",
                "name": "web",
                "uid": "uid-1",
                "namespace": "team-a"
            },
            "reason": "Scheduled",
            "type": "Normal",
            "reportingComponent": "scheduler"
        });
        for selector in [
            "involvedObject.name=web",
            "involvedObject.kind=Pod",
            "involvedObject.uid=uid-1",
            "reason=Scheduled",
            "type=Normal",
            "reportingComponent=scheduler",
        ] {
            let selected = Selection::parse("", selector, "Event").unwrap();
            assert!(selected.matches(&event), "{selector}");
        }
        let miss = Selection::parse("", "involvedObject.name=other", "Event").unwrap();
        assert!(!miss.matches(&event));
    }

    /// # Panics
    /// Panics when CertificateSigningRequest signerName field selectors are unsupported.
    #[test]
    fn csr_signer_name_field_selector_is_supported() {
        let csr = json!({"spec":{"signerName":"kubernetes.io/kube-apiserver-client"}});
        let selected = Selection::parse(
            "",
            "spec.signerName=kubernetes.io/kube-apiserver-client",
            "CertificateSigningRequest",
        )
        .unwrap();
        assert!(selected.matches(&csr), "matching signer");
        assert!(
            !Selection::parse("", "spec.signerName=other", "CertificateSigningRequest")
                .unwrap()
                .matches(&csr),
            "non-matching signer"
        );
        assert!(
            Selection::parse("", "spec.signerName=other", "Pod").is_err(),
            "kind-scoped selector"
        );
    }

    /// # Panics
    /// Panics when events.k8s.io Event regarding or note selectors do not match.
    #[test]
    fn events_v1_event_field_selectors_match_regarding_and_note() {
        let event = json!({
            "metadata": {"name": "ev-1", "namespace": "team-a"},
            "regarding": {
                "kind": "Pod",
                "namespace": "team-a",
                "name": "web",
                "uid": "uid-1",
                "apiVersion": "v1",
                "resourceVersion": "7",
                "fieldPath": "metadata.name"
            },
            "reportingController": "scheduler",
            "note": "observed"
        });
        for selector in [
            "regarding.kind=Pod",
            "regarding.namespace=team-a",
            "regarding.name=web",
            "regarding.uid=uid-1",
            "regarding.apiVersion=v1",
            "regarding.resourceVersion=7",
            "regarding.fieldPath=metadata.name",
            "reportingController=scheduler",
            "note=observed",
        ] {
            let selected = Selection::parse("", selector, "Event").unwrap();
            assert!(selected.matches(&event), "{selector}");
        }
        let miss = Selection::parse("", "regarding.name=other", "Event").unwrap();
        assert!(
            !miss.matches(&event),
            "non-matching regarding name rejected"
        );
    }

    /// # Panics
    /// Panics when Event source component selectors stop matching core Source objects.
    #[test]
    fn event_source_selector_matches_component() {
        let projected = json!({"source":{"component":"test-controller","host":"node-1"}});
        let selected = Selection::parse("", "source=test-controller", "Event").unwrap();
        assert!(selected.matches(&projected), "source selector matches");
        assert!(
            !Selection::parse("", "source=other", "Event")
                .unwrap()
                .matches(&projected),
            "other source rejected"
        );
        assert_eq!(
            field_value(&json!({"source":{"component":"kubelet"}}), "source"),
            "kubelet",
            "nested source component"
        );
        assert_eq!(
            field_value(&json!({"other":{"component":"x"}}), "other"),
            "",
            "non-source object stays scalar"
        );
        assert_eq!(
            field_value(&json!({"source":"literal"}), "source"),
            "literal",
            "plain source string"
        );
        assert!(
            Selection::parse("", "source=test-controller", "ConfigMap").is_err(),
            "source selector is Event-only"
        );
    }
}
