//! Pure deterministic Kubernetes `NetworkPolicy` planner and atomic `ip h3s_netpol` renderer.
use crate::{Error, Result, MAX_RULESET};
use ipnet::Ipv4Net;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    net::Ipv4Addr,
};

/// Dedicated nftables table name for `NetworkPolicy` enforcement.
pub const NETPOL_TABLE: &str = "h3s_netpol";
const NETPOL_OWNER_PREFIX: &str = "hedronetes.io/netpol/v1:";

/// Container port metadata from the sanitized `/v1-h3s/netpol` projection.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PodPort {
    /// Optional port name used by named `NetworkPolicy` port rules.
    pub name: Option<String>,
    /// Numeric container port.
    pub port: u16,
    /// Protocol (`TCP`, `UDP`, or `SCTP`).
    pub protocol: String,
}

/// Sanitized local Pod entry running on the current node.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct LocalPod {
    /// Pod namespace.
    pub namespace: String,
    /// Pod name.
    pub name: String,
    /// Pod IPv4 address.
    pub ip: Ipv4Addr,
    /// Pod labels.
    pub labels: BTreeMap<String, String>,
    /// Container and initContainer ports.
    pub ports: Vec<PodPort>,
}

/// Sanitized peer Pod entry from any node in the cluster.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PeerPod {
    /// Pod namespace.
    pub namespace: String,
    /// Pod IPv4 address.
    pub ip: Ipv4Addr,
    /// Pod labels.
    pub labels: BTreeMap<String, String>,
    /// Container and initContainer ports.
    pub ports: Vec<PodPort>,
}

/// Sanitized Namespace metadata for `namespaceSelector` evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NsInfo {
    /// Namespace name.
    pub name: String,
    /// Namespace labels.
    pub labels: BTreeMap<String, String>,
}

/// Node-bound projection returned by `GET /v1-h3s/netpol`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NetpolSnapshot {
    /// Projection resource version.
    pub resource_version: String,
    /// Node name this snapshot belongs to.
    pub node_name: String,
    /// Local non-hostNetwork IPv4 Pods on this node.
    pub local_pods: Vec<LocalPod>,
    /// Peer IPv4 Pods on other nodes.
    pub peer_pods: Vec<PeerPod>,
    /// Cluster namespaces and their labels.
    pub namespaces: Vec<NsInfo>,
    /// Sanitized `networking.k8s.io/v1` `NetworkPolicy` objects.
    pub network_policies: Vec<Value>,
}

/// One isolated local Pod chain with ordered allow rules (terminated by `drop`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PodChain {
    /// Local Pod IPv4 address.
    pub ip: Ipv4Addr,
    /// Ordered nftables allow rules (without the trailing `drop`).
    pub rules: Vec<String>,
}

/// Planned ingress and egress chains for isolated local Pods.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct NetpolPlan {
    /// Per-Pod ingress filter chains.
    pub ingress: Vec<PodChain>,
    /// Per-Pod egress filter chains.
    pub egress: Vec<PodChain>,
}

impl NetpolPlan {
    /// Returns `true` when no local Pod is selected for ingress or egress isolation.
    pub fn is_empty(&self) -> bool {
        self.ingress.is_empty() && self.egress.is_empty()
    }
}

fn parse_labels(val: Option<&Value>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(map) = val.and_then(Value::as_object) else {
        return out;
    };
    for (k, v) in map {
        if let Some(s) = v.as_str() {
            out.insert(k.clone(), s.to_owned());
        }
    }
    out
}

fn parse_ports(val: Option<&Value>) -> Vec<PodPort> {
    let mut out = Vec::new();
    for item in val.and_then(Value::as_array).into_iter().flatten() {
        let Some(port) = item
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|n| u16::try_from(n).ok())
        else {
            continue;
        };
        let protocol = item
            .get("protocol")
            .and_then(Value::as_str)
            .unwrap_or("TCP")
            .to_owned();
        let name = item.get("name").and_then(Value::as_str).map(str::to_owned);
        out.push(PodPort {
            name,
            port,
            protocol,
        });
    }
    out
}

/// # Errors
fn parse_ipv4(item: &Value) -> Result<Ipv4Addr> {
    item.get("ip")
        .and_then(Value::as_str)
        .ok_or(Error::Invalid("netpol pod missing ip"))?
        .parse()
        .map_err(|err| Error::Nft(format!("invalid IPv4 pod ip: {err}")))
}

/// # Errors
fn parse_local_pod(item: &Value) -> Result<LocalPod> {
    let namespace = req_str(item, "namespace")?;
    let name = req_str(item, "name")?;
    Ok(LocalPod {
        namespace,
        name,
        ip: parse_ipv4(item)?,
        labels: parse_labels(item.get("labels")),
        ports: parse_ports(item.get("ports")),
    })
}

/// # Errors
fn parse_peer_pod(item: &Value) -> Result<PeerPod> {
    Ok(PeerPod {
        namespace: req_str(item, "namespace")?,
        ip: parse_ipv4(item)?,
        labels: parse_labels(item.get("labels")),
        ports: parse_ports(item.get("ports")),
    })
}

/// # Errors
fn parse_ns(item: &Value) -> Result<NsInfo> {
    Ok(NsInfo {
        name: req_str(item, "name")?,
        labels: parse_labels(item.get("labels")),
    })
}

/// # Errors
fn req_str(obj: &Value, field: &str) -> Result<String> {
    obj.get(field)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or(Error::Invalid("netpol snapshot missing string field"))
}

/// # Errors
fn parse_array<T>(val: &Value, field: &str, f: fn(&Value) -> Result<T>) -> Result<Vec<T>> {
    let Some(items) = val.get(field).and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    items.iter().map(f).collect()
}

impl NetpolSnapshot {
    /// Parses a sanitized `/v1-h3s/netpol` JSON payload into typed structures.
    ///
    /// # Errors
    /// Returns `Error::Invalid` when required string or IPv4 address fields are missing or invalid.
    pub fn from_json(value: &Value) -> Result<Self> {
        Ok(Self {
            resource_version: req_str(value, "resourceVersion")?,
            node_name: req_str(value, "nodeName")?,
            local_pods: parse_array(value, "localPods", parse_local_pod)?,
            peer_pods: parse_array(value, "peerPods", parse_peer_pod)?,
            namespaces: parse_array(value, "namespaces", parse_ns)?,
            network_policies: value
                .get("networkPolicies")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
        })
    }
}

#[derive(Clone, Copy)]
enum Direction {
    Ingress,
    Egress,
}

impl Direction {
    fn addr_key(self) -> &'static str {
        match self {
            Self::Ingress => "saddr",
            Self::Egress => "daddr",
        }
    }
}

fn expr_values(expr: &Value) -> Vec<&str> {
    expr.get("values")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

fn match_expr(expr: &Value, labels: &BTreeMap<String, String>) -> bool {
    let Some(key) = expr.get("key").and_then(Value::as_str) else {
        return false;
    };
    let vals = expr_values(expr);
    let actual = labels.get(key).map(String::as_str);
    match expr.get("operator").and_then(Value::as_str) {
        Some("In") => actual.is_some_and(|v| vals.contains(&v)),
        Some("NotIn") => actual.is_none_or(|v| !vals.contains(&v)),
        Some("Exists") => actual.is_some(),
        Some("DoesNotExist") => actual.is_none(),
        _ => false,
    }
}

fn selector_matches(selector: &Value, labels: &BTreeMap<String, String>) -> bool {
    let labels_ok = selector
        .get("matchLabels")
        .and_then(Value::as_object)
        .is_none_or(|map| {
            map.iter().all(|(k, v)| {
                v.as_str()
                    .is_some_and(|s| labels.get(k).map(String::as_str) == Some(s))
            })
        });
    let exprs_ok = selector
        .get("matchExpressions")
        .and_then(Value::as_array)
        .is_none_or(|arr| arr.iter().all(|e| match_expr(e, labels)));
    labels_ok && exprs_ok
}

fn policy_selects_dir(spec: &Value, dir: Direction) -> bool {
    let wanted = match dir {
        Direction::Ingress => "Ingress",
        Direction::Egress => "Egress",
    };
    if let Some(types) = spec.get("policyTypes").and_then(Value::as_array) {
        return types.iter().any(|t| t.as_str() == Some(wanted));
    }
    match dir {
        Direction::Ingress => true,
        Direction::Egress => spec.get("egress").is_some(),
    }
}

struct PodView<'a> {
    namespace: &'a str,
    ip: Ipv4Addr,
    labels: &'a BTreeMap<String, String>,
    ports: &'a [PodPort],
}

fn all_pods(snap: &NetpolSnapshot) -> Vec<PodView<'_>> {
    let local = snap.local_pods.iter().map(|p| PodView {
        namespace: &p.namespace,
        ip: p.ip,
        labels: &p.labels,
        ports: &p.ports,
    });
    let peers = snap.peer_pods.iter().map(|p| PodView {
        namespace: &p.namespace,
        ip: p.ip,
        labels: &p.labels,
        ports: &p.ports,
    });
    local.chain(peers).collect()
}

fn ns_matches(ns_sel: &Value, ns_name: &str, namespaces: &[NsInfo]) -> bool {
    namespaces
        .iter()
        .find(|n| n.name == ns_name)
        .is_some_and(|n| selector_matches(ns_sel, &n.labels))
}

fn peer_matches_pod(
    peer: &Value,
    policy_ns: &str,
    pod: &PodView<'_>,
    namespaces: &[NsInfo],
) -> bool {
    let ns_sel = peer.get("namespaceSelector");
    let pod_sel = peer.get("podSelector");
    let ns_ok = match ns_sel {
        Some(sel) => ns_matches(sel, pod.namespace, namespaces),
        None => pod.namespace == policy_ns,
    };
    let pod_ok = pod_sel.is_none_or(|sel| selector_matches(sel, pod.labels));
    ns_ok && pod_ok
}

fn proto_token(raw: Option<&str>) -> Option<&'static str> {
    match raw.unwrap_or("TCP") {
        "TCP" => Some("tcp"),
        "UDP" => Some("udp"),
        "SCTP" => Some("sctp"),
        _ => None,
    }
}

fn format_port_range(proto: &str, start: u16, end: Option<u16>) -> String {
    match end.filter(|&e| e > start) {
        Some(e) => format!("{proto} dport {start}-{e}"),
        None => format!("{proto} dport {start}"),
    }
}

fn resolve_named_ports(
    name: &str,
    proto_name: &str,
    proto_tok: &str,
    ports: &[PodPort],
) -> Vec<String> {
    ports
        .iter()
        .filter(|p| p.name.as_deref() == Some(name) && p.protocol.eq_ignore_ascii_case(proto_name))
        .map(|p| format!("{proto_tok} dport {}", p.port))
        .collect()
}

fn resolve_port_entry(entry: &Value, target_ports: &[PodPort]) -> Vec<String> {
    let raw_proto = entry.get("protocol").and_then(Value::as_str);
    let Some(tok) = proto_token(raw_proto) else {
        return Vec::new();
    };
    let Some(port_val) = entry.get("port") else {
        return vec![format!("meta l4proto {tok}")];
    };
    if let Some(num) = port_val.as_u64().and_then(|n| u16::try_from(n).ok()) {
        let end = entry
            .get("endPort")
            .and_then(Value::as_u64)
            .and_then(|n| u16::try_from(n).ok());
        return vec![format_port_range(tok, num, end)];
    }
    match port_val.as_str() {
        Some(name) => resolve_named_ports(name, raw_proto.unwrap_or("TCP"), tok, target_ports),
        None => Vec::new(),
    }
}

fn port_clauses(ports_val: Option<&Value>, target_ports: &[PodPort]) -> Vec<String> {
    let Some(arr) = ports_val.and_then(Value::as_array) else {
        return vec![String::new()];
    };
    if arr.is_empty() {
        return vec![String::new()];
    }
    arr.iter()
        .flat_map(|e| resolve_port_entry(e, target_ports))
        .collect()
}

fn format_allow_rule(addr_clause: &str, port: &str) -> String {
    if addr_clause.is_empty() && port.is_empty() {
        "return".to_owned()
    } else if addr_clause.is_empty() {
        format!("{port} return")
    } else if port.is_empty() {
        format!("{addr_clause} return")
    } else {
        format!("{addr_clause} {port} return")
    }
}

fn push_with_ports(out: &mut Vec<String>, addr_clause: &str, ports: &[String]) {
    for port in ports {
        out.push(format_allow_rule(addr_clause, port));
    }
}

fn ip_block_clause(block: &Value, dir: Direction) -> Option<String> {
    let cidr: Ipv4Net = block.get("cidr")?.as_str()?.parse().ok()?;
    let key = dir.addr_key();
    let mut clause = format!("ip {key} {cidr}");
    for ex in block
        .get("except")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(ex_net) = ex.as_str().and_then(|s| s.parse::<Ipv4Net>().ok()) {
            drop(write!(clause, " ip {key} != {ex_net}"));
        }
    }
    Some(clause)
}

struct RuleCtx<'a> {
    policy_ns: &'a str,
    dir: Direction,
    local_ports: &'a [PodPort],
    snap: &'a NetpolSnapshot,
    all: &'a [PodView<'a>],
}

fn append_pod_peer_rules(
    peer: &Value,
    ports_val: Option<&Value>,
    ctx: &RuleCtx<'_>,
    out: &mut Vec<String>,
) {
    let key = ctx.dir.addr_key();
    for cand in ctx.all {
        if peer_matches_pod(peer, ctx.policy_ns, cand, &ctx.snap.namespaces) {
            let target_ports = match ctx.dir {
                Direction::Ingress => ctx.local_ports,
                Direction::Egress => cand.ports,
            };
            let addr = format!("ip {key} {}", cand.ip);
            push_with_ports(out, &addr, &port_clauses(ports_val, target_ports));
        }
    }
}

fn append_peer_rules(
    peer: &Value,
    ports_val: Option<&Value>,
    ctx: &RuleCtx<'_>,
    out: &mut Vec<String>,
) {
    if let Some(block) = peer.get("ipBlock") {
        if let Some(clause) = ip_block_clause(block, ctx.dir) {
            let target_ports = match ctx.dir {
                Direction::Ingress => ctx.local_ports,
                Direction::Egress => &[],
            };
            push_with_ports(out, &clause, &port_clauses(ports_val, target_ports));
        }
        return;
    }
    append_pod_peer_rules(peer, ports_val, ctx, out);
}

fn append_rule_entries(rule: &Value, ctx: &RuleCtx<'_>, out: &mut Vec<String>) {
    let peer_field = match ctx.dir {
        Direction::Ingress => "from",
        Direction::Egress => "to",
    };
    let ports_val = rule.get("ports");
    let peers = rule.get(peer_field).and_then(Value::as_array);
    if peers.is_none_or(Vec::is_empty) {
        let target_ports = match ctx.dir {
            Direction::Ingress => ctx.local_ports,
            Direction::Egress => &[],
        };
        push_with_ports(out, "", &port_clauses(ports_val, target_ports));
        return;
    }
    for peer in peers.into_iter().flatten() {
        append_peer_rules(peer, ports_val, ctx, out);
    }
}

fn collect_policy_rules(
    np: &Value,
    local: &LocalPod,
    dir: Direction,
    snap: &NetpolSnapshot,
    all: &[PodView<'_>],
    rules: &mut Vec<String>,
) -> bool {
    let ns = np
        .pointer("/metadata/namespace")
        .and_then(Value::as_str)
        .unwrap_or("");
    let Some(spec) = np.get("spec").filter(|_| ns == local.namespace) else {
        return false;
    };
    let sel = spec.get("podSelector").unwrap_or(&Value::Null);
    if !selector_matches(sel, &local.labels) || !policy_selects_dir(spec, dir) {
        return false;
    }
    let rules_field = match dir {
        Direction::Ingress => "ingress",
        Direction::Egress => "egress",
    };
    let ctx = RuleCtx {
        policy_ns: ns,
        dir,
        local_ports: &local.ports,
        snap,
        all,
    };
    for entry in spec
        .get(rules_field)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        append_rule_entries(entry, &ctx, rules);
    }
    true
}

fn plan_pod_dir(
    local: &LocalPod,
    dir: Direction,
    snap: &NetpolSnapshot,
    all: &[PodView<'_>],
) -> Option<PodChain> {
    let mut selected = false;
    let mut rules = Vec::new();
    for np in &snap.network_policies {
        selected |= collect_policy_rules(np, local, dir, snap, all, &mut rules);
    }
    selected.then(|| {
        let mut seen = BTreeSet::new();
        rules.retain(|r| seen.insert(r.clone()));
        PodChain {
            ip: local.ip,
            rules,
        }
    })
}

/// Computes deterministic per-Pod ingress and egress isolation chains for a node snapshot.
pub fn plan_netpol(snapshot: &NetpolSnapshot) -> NetpolPlan {
    let all = all_pods(snapshot);
    let mut ingress = Vec::new();
    let mut egress = Vec::new();
    for local in &snapshot.local_pods {
        if let Some(chain) = plan_pod_dir(local, Direction::Ingress, snapshot, &all) {
            ingress.push(chain);
        }
        if let Some(chain) = plan_pod_dir(local, Direction::Egress, snapshot, &all) {
            egress.push(chain);
        }
    }
    NetpolPlan { ingress, egress }
}

fn valid_owner_comment(owner: &str) -> bool {
    !owner.is_empty()
        && owner.len() <= 128
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'/' | b'.' | b'_' | b'-'))
}

fn write_pod_chain(out: &mut String, prefix: &str, idx: usize, chain: &PodChain) {
    drop(writeln!(out, "    chain {prefix}_{idx} {{"));
    for rule in &chain.rules {
        drop(writeln!(out, "        {rule}"));
    }
    drop(writeln!(out, "        drop"));
    drop(writeln!(out, "    }}"));
}

fn write_base_chain(
    out: &mut String,
    name: &str,
    extra_lo: Option<&str>,
    jumps: &[(String, String)],
) {
    drop(writeln!(out, "    chain {name} {{"));
    drop(writeln!(
        out,
        "        type filter hook {name} priority 0; policy accept;"
    ));
    if let Some(lo) = extra_lo {
        drop(writeln!(out, "        {lo} \"lo\" accept"));
    }
    drop(writeln!(out, "        ct state established,related accept"));
    for (matcher, target) in jumps {
        drop(writeln!(out, "        {matcher} jump {target}"));
    }
    drop(writeln!(out, "    }}"));
}

fn jumps_for(chains: &[PodChain], key: &str, prefix: &str) -> Vec<(String, String)> {
    chains
        .iter()
        .enumerate()
        .map(|(i, c)| (format!("ip {key} {}", c.ip), format!("{prefix}_{i}")))
        .collect()
}

/// Renders an atomic, idempotent `ip h3s_netpol` nftables ruleset from a `NetpolPlan`.
///
/// # Errors
/// Returns `Error::Invalid` when `owner_comment` contains unsafe characters or the rendered
/// ruleset exceeds `MAX_RULESET`.
pub fn render_netpol(plan: &NetpolPlan, owner_comment: &str) -> Result<String> {
    if !valid_owner_comment(owner_comment) {
        return Err(Error::Invalid("invalid netpol owner comment"));
    }
    let mut out = String::with_capacity(512);
    drop(writeln!(out, "table ip {NETPOL_TABLE}"));
    drop(writeln!(out, "delete table ip {NETPOL_TABLE}"));
    drop(writeln!(out, "table ip {NETPOL_TABLE} {{"));
    drop(writeln!(
        out,
        "    comment \"{NETPOL_OWNER_PREFIX}{owner_comment}\""
    ));
    for (idx, chain) in plan.ingress.iter().enumerate() {
        write_pod_chain(&mut out, "in", idx, chain);
    }
    for (idx, chain) in plan.egress.iter().enumerate() {
        write_pod_chain(&mut out, "eg", idx, chain);
    }
    let in_jumps = jumps_for(&plan.egress, "saddr", "eg");
    let out_jumps = jumps_for(&plan.ingress, "daddr", "in");
    let mut fwd_jumps = out_jumps.clone();
    fwd_jumps.extend(in_jumps.iter().cloned());
    write_base_chain(&mut out, "forward", None, &fwd_jumps);
    write_base_chain(&mut out, "input", Some("iifname"), &in_jumps);
    write_base_chain(&mut out, "output", Some("oifname"), &out_jumps);
    drop(writeln!(out, "}}"));
    if out.len() > MAX_RULESET {
        return Err(Error::Invalid("netpol ruleset exceeds MAX_RULESET"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_snapshot(policies: Vec<Value>) -> NetpolSnapshot {
        NetpolSnapshot {
            resource_version: "10".into(),
            node_name: "w1".into(),
            local_pods: vec![LocalPod {
                namespace: "app".into(),
                name: "web-0".into(),
                ip: Ipv4Addr::new(10, 42, 0, 5),
                labels: BTreeMap::from([("app".into(), "web".into())]),
                ports: vec![PodPort {
                    name: Some("http".into()),
                    port: 8080,
                    protocol: "TCP".into(),
                }],
            }],
            peer_pods: vec![PeerPod {
                namespace: "db".into(),
                ip: Ipv4Addr::new(10, 42, 1, 9),
                labels: BTreeMap::from([("role".into(), "db".into())]),
                ports: vec![PodPort {
                    name: Some("pg".into()),
                    port: 5432,
                    protocol: "TCP".into(),
                }],
            }],
            namespaces: vec![
                NsInfo {
                    name: "app".into(),
                    labels: BTreeMap::from([("env".into(), "prod".into())]),
                },
                NsInfo {
                    name: "db".into(),
                    labels: BTreeMap::from([("tier".into(), "data".into())]),
                },
            ],
            network_policies: policies,
        }
    }

    /// # Panics
    /// Panics if NetworkPolicy planning or rendering diverges.
    #[test]
    fn unselected_pods_stay_open_and_empty_ingress_denies() {
        let open = plan_netpol(&sample_snapshot(vec![]));
        assert!(open.is_empty(), "no policies means no chains");
        let np = json!({
            "metadata": {"name": "deny-all", "namespace": "app"},
            "spec": {"podSelector": {"matchLabels": {"app": "web"}}}
        });
        let deny = plan_netpol(&sample_snapshot(vec![np]));
        assert_eq!(deny.ingress.len(), 1, "ingress isolated");
        assert!(deny.egress.is_empty(), "egress untouched when omitted");
        assert!(
            deny.ingress.first().is_some_and(|c| c.rules.is_empty()),
            "deny all"
        );
    }

    /// # Panics
    /// Panics if NetworkPolicy planning or rendering diverges.
    #[test]
    fn ingress_egress_selectors_ipblock_named_ports_and_endport() {
        let np = json!({
            "metadata": {"name": "rules", "namespace": "app"},
            "spec": {
                "podSelector": {},
                "policyTypes": ["Ingress", "Egress"],
                "ingress": [{
                    "from": [
                        {"ipBlock": {"cidr": "10.0.0.0/8", "except": ["10.0.1.0/24", "fd00::/8"]}},
                        {"namespaceSelector": {"matchExpressions": [{"key": "tier", "operator": "In", "values": ["data"]}]}}
                    ],
                    "ports": [{"port": "http"}, {"port": 9000, "endPort": 9002, "protocol": "UDP"}]
                }],
                "egress": [{
                    "to": [{
                        "namespaceSelector": {"matchLabels": {"tier": "data"}},
                        "podSelector": {"matchLabels": {"role": "db"}}
                    }],
                    "ports": [{"port": "pg", "protocol": "TCP"}]
                }]
            }
        });
        let plan = plan_netpol(&sample_snapshot(vec![np]));
        let rendered = render_netpol(&plan, "abc123").unwrap_or_default();
        assert!(rendered.contains("table ip h3s_netpol"), "table present");
        assert!(
            rendered.contains("ip saddr 10.0.0.0/8 ip saddr != 10.0.1.0/24 tcp dport 8080 return"),
            "ipBlock except + named port"
        );
        assert!(
            rendered.contains("udp dport 9000-9002 return"),
            "endPort range"
        );
        assert!(
            rendered.contains("ip daddr 10.42.1.9 tcp dport 5432 return"),
            "egress AND peer + named port"
        );
        assert!(
            rendered.contains("oifname \"lo\" accept"),
            "loopback preserved"
        );
    }

    /// # Panics
    /// Panics if NetworkPolicy planning or rendering diverges.
    #[test]
    fn snapshot_json_roundtrip_and_validation_hold() {
        let raw = json!({
            "resourceVersion": "7",
            "nodeName": "worker-1",
            "localPods": [{"namespace": "app", "name": "p1", "ip": "10.42.0.5", "labels": {"a": "b"}, "ports": [{"name": "http", "port": 80, "protocol": "TCP"}]}],
            "peerPods": [{"namespace": "db", "ip": "10.42.1.9", "labels": {}, "ports": []}],
            "namespaces": [{"name": "app", "labels": {"env": "prod"}}],
            "networkPolicies": []
        });
        let snap = NetpolSnapshot::from_json(&raw);
        assert!(snap.is_ok(), "valid snapshot parses");
        if let Ok(s) = snap {
            let local_ok = s.local_pods.first().is_some_and(|p| {
                p.labels.get("a").map(String::as_str) == Some("b") && p.ports.len() == 1
            });
            let peer_ok = s.peer_pods.first().is_some_and(|p| p.labels.is_empty());
            assert!(local_ok && peer_ok, "labels and ports preserved");
        }
        assert!(
            render_netpol(&NetpolPlan::default(), "bad quote\"").is_err(),
            "bad comment rejected"
        );
        assert!(
            render_netpol(&NetpolPlan::default(), "").is_err(),
            "empty comment rejected"
        );
        let bad_ip = json!({"resourceVersion":"1","nodeName":"w1","localPods":[{"namespace":"a","name":"p","ip":"bad"}]});
        assert!(
            NetpolSnapshot::from_json(&bad_ip).is_err(),
            "invalid IPv4 rejected"
        );
        let missing = json!({"nodeName":"w1"});
        assert!(
            NetpolSnapshot::from_json(&missing).is_err(),
            "missing rv rejected"
        );
    }

    /// # Panics
    /// Panics if matchExpression operators diverge.
    #[test]
    fn expr_operators_match_expected_labels() {
        let labels = BTreeMap::from([("env".into(), "prod".into())]);
        let ops = [
            (json!({"key":"env","operator":"In","values":["prod"]}), true),
            (
                json!({"key":"env","operator":"NotIn","values":["dev"]}),
                true,
            ),
            (
                json!({"key":"env","operator":"NotIn","values":["prod"]}),
                false,
            ),
            (json!({"key":"env","operator":"Exists"}), true),
            (json!({"key":"missing","operator":"Exists"}), false),
            (json!({"key":"missing","operator":"DoesNotExist"}), true),
            (json!({"key":"env","operator":"DoesNotExist"}), false),
            (json!({"key":"env","operator":"Unknown"}), false),
            (json!({"operator":"Exists"}), false),
        ];
        for (expr, want) in ops {
            assert_eq!(match_expr(&expr, &labels), want, "expr {expr}");
        }
    }

    /// # Panics
    /// Panics if inferred egress, SCTP/UDP protocol rules, or namespace isolation diverge.
    #[test]
    fn default_egress_protocols_and_other_namespace_hold() {
        let np = json!({
            "metadata": {"name": "eg", "namespace": "app"},
            "spec": {
                "podSelector": {"matchLabels": {"app": "web"}},
                "egress": [{"ports": [{"protocol": "SCTP", "port": 3868}, {"protocol": "UDP"}]}]
            }
        });
        let plan = plan_netpol(&sample_snapshot(vec![np]));
        assert_eq!(
            plan.egress.len(),
            1,
            "egress inferred when policyTypes omitted"
        );
        assert!(
            plan.egress
                .first()
                .is_some_and(|c| c.rules.contains(&"sctp dport 3868 return".to_owned())),
            "sctp port"
        );
        assert!(
            plan.egress
                .first()
                .is_some_and(|c| c.rules.contains(&"meta l4proto udp return".to_owned())),
            "proto only"
        );
        let wrong_ns = json!({
            "metadata": {"name": "other", "namespace": "db"},
            "spec": {"podSelector": {}}
        });
        assert!(
            plan_netpol(&sample_snapshot(vec![wrong_ns])).is_empty(),
            "other namespace ignored"
        );
    }

    /// # Panics
    /// Panics if NetworkPolicy planning or rendering diverges.
    #[test]
    fn peer_pod_selector_same_namespace_and_missing_named_port() {
        let mut snap = sample_snapshot(vec![json!({
            "metadata": {"name": "same-ns", "namespace": "app"},
            "spec": {
                "podSelector": {"matchLabels": {"app": "web"}},
                "ingress": [{
                    "from": [{"podSelector": {"matchLabels": {"app": "web"}}}],
                    "ports": [{"port": "nonexistent", "protocol": "TCP"}, {"port": "http", "protocol": "UDP"}]
                }]
            }
        })]);
        let plan = plan_netpol(&snap);
        assert!(
            plan.ingress.first().is_some_and(|c| c.rules.is_empty()),
            "unmatched named port emits no allow"
        );
        snap.network_policies = vec![json!({
            "metadata": {"name": "allow-self", "namespace": "app"},
            "spec": {
                "podSelector": {"matchLabels": {"app": "web"}},
                "ingress": [{"from": [{"podSelector": {"matchLabels": {"app": "web"}}}]}]
            }
        })];
        let p2 = plan_netpol(&snap);
        assert!(
            p2.ingress
                .first()
                .is_some_and(|c| c.rules == ["ip saddr 10.42.0.5 return"]),
            "same-ns pod allowed"
        );
        assert!(
            render_netpol(&p2, &"a".repeat(129)).is_err(),
            "overlong comment rejected"
        );
    }

    /// # Panics
    /// Panics if `is_empty`, `selector_matches`, or `policy_selects_dir` drift.
    #[test]
    fn selectors_policy_types_and_is_empty_hold() {
        let chain = PodChain {
            ip: Ipv4Addr::new(10, 42, 0, 5),
            rules: vec![],
        };
        assert!(NetpolPlan::default().is_empty(), "empty plan");
        assert!(
            !NetpolPlan {
                ingress: vec![chain.clone()],
                egress: vec![]
            }
            .is_empty(),
            "ingress"
        );
        assert!(
            !NetpolPlan {
                ingress: vec![],
                egress: vec![chain]
            }
            .is_empty(),
            "egress"
        );
        let lbl = BTreeMap::from([("app".into(), "web".into())]);
        let bad_expr = json!({"matchLabels":{"app":"web"},"matchExpressions":[{"key":"app","operator":"NotIn","values":["web"]}]});
        assert!(!selector_matches(&bad_expr, &lbl), "label ok expr fails");
        let bad_lbl = json!({"matchLabels":{"app":"db"},"matchExpressions":[{"key":"app","operator":"Exists"}]});
        assert!(!selector_matches(&bad_lbl, &lbl), "expr ok label fails");
        let only_in = json!({"policyTypes":["Ingress"]});
        assert!(policy_selects_dir(&only_in, Direction::Ingress), "Ingress");
        assert!(!policy_selects_dir(&only_in, Direction::Egress), "Egress");
    }

    /// # Panics
    /// Panics if `ns_matches` or `peer_matches_pod` allow non-matching peers.
    #[test]
    fn peer_matches_pod_and_ns_matches_reject_mismatches() {
        let lbl = BTreeMap::from([("app".into(), "web".into())]);
        let snap = sample_snapshot(vec![]);
        let view = PodView {
            namespace: "db",
            ip: Ipv4Addr::new(10, 42, 1, 9),
            labels: &lbl,
            ports: &[],
        };
        let no_ns = json!({"namespaceSelector":{"matchLabels":{"tier":"none"}}});
        assert!(
            !ns_matches(
                &json!({"matchLabels":{"tier":"none"}}),
                "db",
                &snap.namespaces
            ),
            "ns"
        );
        assert!(
            !peer_matches_pod(&no_ns, "app", &view, &snap.namespaces),
            "peer ns"
        );
        let half = json!({"namespaceSelector":{"matchLabels":{"tier":"data"}},"podSelector":{"matchLabels":{"role":"other"}}});
        assert!(
            !peer_matches_pod(&half, "app", &view, &snap.namespaces),
            "half"
        );
    }

    /// # Panics
    /// Panics if `format_port_range`, `jumps_for`, or `MAX_RULESET` boundary checks drift.
    #[test]
    fn port_range_jumps_and_ruleset_size_boundaries_hold() {
        assert_eq!(
            format_port_range("tcp", 80, Some(80)),
            "tcp dport 80",
            "single"
        );
        assert_eq!(
            format_port_range("tcp", 80, Some(82)),
            "tcp dport 80-82",
            "range"
        );
        let chain = PodChain {
            ip: Ipv4Addr::new(10, 42, 0, 5),
            rules: vec![],
        };
        let plan = NetpolPlan {
            ingress: vec![chain.clone()],
            egress: vec![chain],
        };
        assert!(jumps_for(&[], "daddr", "in").is_empty(), "empty jumps");
        let rendered = render_netpol(&plan, "abc").unwrap_or_default();
        assert!(rendered.contains("ip daddr 10.42.0.5 jump in_0"), "in_0");
        assert!(rendered.contains("ip saddr 10.42.0.5 jump eg_0"), "eg_0");
        let mk = |rule: String| NetpolPlan {
            ingress: vec![PodChain {
                ip: Ipv4Addr::new(10, 42, 0, 5),
                rules: vec![rule],
            }],
            egress: vec![],
        };
        let probe = render_netpol(&mk(String::new()), "abc").map_or(0, |s| s.len());
        assert!(
            render_netpol(&mk("x".repeat(MAX_RULESET - probe)), "abc").is_ok(),
            "exact"
        );
        assert!(
            render_netpol(&mk("x".repeat(MAX_RULESET - probe + 1)), "abc").is_err(),
            "over"
        );
    }

    /// # Panics
    /// Panics if subchains emit `accept` or egress `ipBlock`/empty-`to` resolve local named ports.
    #[test]
    fn subchains_use_return_and_egress_ipblock_skips_local_named_ports() {
        let mut snap = sample_snapshot(vec![
            json!({
                "metadata": {"name": "deny-eg", "namespace": "app"},
                "spec": {
                    "podSelector": {"matchLabels": {"app": "web"}},
                    "policyTypes": ["Egress"],
                    "egress": [
                        {"to": [{"ipBlock": {"cidr": "1.1.1.1/32"}}], "ports": [{"port": "http", "protocol": "TCP"}]},
                        {"ports": [{"port": "http", "protocol": "TCP"}]}
                    ]
                }
            }),
            json!({
                "metadata": {"name": "allow-in", "namespace": "app"},
                "spec": {
                    "podSelector": {"matchLabels": {"app": "web"}},
                    "policyTypes": ["Ingress"],
                    "ingress": [{"from": [{"podSelector": {}}]}]
                }
            }),
        ]);
        snap.local_pods.push(LocalPod {
            namespace: "app".into(),
            name: "cli-0".into(),
            ip: Ipv4Addr::new(10, 42, 0, 9),
            labels: BTreeMap::from([("app".into(), "cli".into())]),
            ports: vec![],
        });
        let plan = plan_netpol(&snap);
        assert!(
            plan.egress.first().is_some_and(|c| c.rules.is_empty()),
            "egress ipBlock/empty-to skips local named port"
        );
        assert!(
            plan.ingress.iter().all(|c| c
                .rules
                .iter()
                .all(|r| r.ends_with("return") && !r.contains("accept"))),
            "subchains use return"
        );
        let rendered = render_netpol(&plan, "abc").unwrap_or_default();
        assert!(
            rendered.contains("ip saddr 10.42.0.9 return"),
            "ingress allows via return"
        );
        assert!(
            rendered.contains("ct state established,related accept"),
            "base chain keeps accept"
        );
    }
}
