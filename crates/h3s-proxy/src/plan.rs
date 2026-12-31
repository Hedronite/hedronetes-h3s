use crate::{Error, Result, MAX_RULESET, TABLE};
use h3s_api::service_forwarding::ServiceForwarding;
use ipnet::Ipv4Net;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
};
trait ValueAt {
    fn at(&self, key: &str) -> &Value;
}
impl ValueAt for Value {
    fn at(&self, key: &str) -> &Value {
        self.get(key).unwrap_or(&Value::Null)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Protocol {
    Tcp,
    Udp,
}
impl Protocol {
    /// # Errors
    /// Returns a proxy error.
    fn parse(v: &Value) -> Result<Self> {
        match v.as_str().unwrap_or("TCP") {
            "TCP" => Ok(Self::Tcp),
            "UDP" => Ok(Self::Udp),
            _ => Err(Error::Invalid("proxy supports TCP and UDP Service ports")),
        }
    }
    fn nft(&self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Backend {
    ip: Ipv4Addr,
    port: u16,
}
#[derive(Debug)]
struct Frontend {
    id: String,
    /// The published address for a ClusterIP frontend; a node frontend matches
    /// every local address instead, exactly as kube-proxy does.
    ip: Ipv4Addr,
    port: u16,
    protocol: Protocol,
    local: bool,
    backends: BTreeSet<Backend>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceStatus {
    pub namespace: String,
    pub name: String,
    pub port: u16,
    pub backends: usize,
}

#[derive(Debug)]
pub struct Plan {
    pod_cidrs: BTreeSet<Ipv4Net>,
    services: Vec<Frontend>,
    /// Why a frontend was published without endpoints: a dropped EndpointSlice
    /// port is never silent.
    warnings: Vec<String>,
    /// What each Service port resolved to, for the proxy's own state file.
    status: Vec<ServiceStatus>,
}
fn values(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}
/// # Errors
/// Returns a proxy error.
fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str()
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .ok_or(Error::Invalid("missing resource identity"))
}
/// # Errors
/// Returns a proxy error.
fn port(v: &Value) -> Result<u16> {
    v.as_u64()
        .filter(|n| (1..=65535).contains(n))
        .map(|n| n as u16)
        .ok_or(Error::Invalid("invalid proxy port"))
}
/// An allocated node port, in the published range.
/// # Errors
/// Returns a proxy error.
fn node_port(v: &Value) -> Result<u16> {
    v.as_u64()
        .filter(|n| (30000..=32767).contains(n))
        .map(|n| n as u16)
        .ok_or(Error::Invalid("invalid Service node port"))
}
fn special_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_link_local()
        || ip.is_broadcast()
}
fn forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let [first, ..] = ip.octets();
    special_ipv4(ip) || first == 0 || first >= 240
}
/// # Errors
/// Returns a proxy error.
fn ip(v: &Value) -> Result<Ipv4Addr> {
    let ip = v
        .as_str()
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
        .ok_or(Error::Invalid("invalid IPv4 address"))?;
    if forbidden_ipv4(ip) {
        return Err(Error::Invalid("endpoint must be a unicast IPv4 address"));
    }
    Ok(ip)
}
fn digest(s: &str) -> String {
    format!("{:x}", Sha256::digest(s.as_bytes()))
}
fn endpoint_chain(service: &Frontend, backend: &Backend) -> String {
    format!(
        "ep_{}",
        digest(&format!("{}:{}:{}", service.id, backend.ip, backend.port))
    )
}
/// # Errors
/// Returns a proxy error.
fn service_range() -> Result<Ipv4Net> {
    "10.43.0.0/16".parse::<Ipv4Net>().map_err(|error| {
        let _ = error;
        Error::Invalid("invalid service range")
    })
}
fn valid_subnet(subnet: Ipv4Net, cidr: &str, range: Ipv4Net) -> bool {
    subnet.addr() == subnet.network()
        && subnet.to_string() == cidr
        && subnet.network().is_private()
        && subnet.broadcast().is_private()
        && !subnet.contains(&range.network())
        && !range.contains(&subnet.network())
}
/// # Errors
/// Returns a proxy error.
fn parse_node_cidr(cidr: &str, range: Ipv4Net) -> Result<Ipv4Net> {
    let subnet = cidr.parse::<Ipv4Net>().map_err(|error| {
        let _ = error;
        Error::Invalid("node CIDR must be IPv4")
    })?;
    if !valid_subnet(subnet, cidr, range) {
        return Err(Error::Invalid("invalid node CIDR"));
    }
    Ok(subnet)
}
#[derive(Default)]
struct Topology {
    pod_cidrs: BTreeSet<Ipv4Net>,
    node_ips: Vec<Ipv4Addr>,
    own: bool,
}
/// # Errors
/// Returns a proxy error.
fn node_addresses(node: &Value) -> Result<Vec<Ipv4Addr>> {
    let mut addresses = Vec::new();
    for address in values(node.at("status").at("addresses")) {
        if !matches!(address["type"].as_str(), Some("InternalIP" | "ExternalIP")) {
            continue;
        }
        let reported = ip(&address["address"])?;
        if !addresses.contains(&reported) {
            addresses.push(reported);
        }
    }
    Ok(addresses)
}
/// # Errors
/// Returns a proxy error.
/// # Errors
/// Returns a proxy error.
fn record_node_cidr(
    node: &Value,
    named: bool,
    range: Ipv4Net,
    topology: &mut Topology,
) -> Result<()> {
    let Some(cidr) = node
        .at("spec")
        .at("podCIDR")
        .as_str()
        .filter(|s| !s.is_empty())
    else {
        return Ok(());
    };
    let subnet = parse_node_cidr(cidr, range)?;
    if !topology.pod_cidrs.insert(subnet) {
        return Err(Error::Invalid("duplicate node CIDR"));
    }
    topology.own |= named;
    Ok(())
}
/// # Errors
/// Returns a proxy error.
fn record_node_addresses(node: &Value, named: bool, topology: &mut Topology) -> Result<()> {
    if !named {
        return Ok(());
    }
    for address in node_addresses(node)? {
        if !topology.node_ips.contains(&address) {
            topology.node_ips.push(address);
        }
    }
    Ok(())
}
/// # Errors
/// Returns a proxy error.
fn collect_node(
    node: &Value,
    node_name: &str,
    range: Ipv4Net,
    topology: &mut Topology,
) -> Result<()> {
    let named = node.at("metadata").at("name") == node_name;
    record_node_cidr(node, named, range, topology)?;
    record_node_addresses(node, named, topology)
}
/// # Errors
/// Returns a proxy error.
fn check_overlaps(cidrs: &BTreeSet<Ipv4Net>) -> Result<()> {
    let mut previous: Option<Ipv4Net> = None;
    for cidr in cidrs {
        if previous.is_some_and(|p| p.contains(&cidr.network())) {
            return Err(Error::Invalid("overlapping node CIDRs"));
        }
        previous = Some(*cidr);
    }
    Ok(())
}
/// # Errors
/// Returns a proxy error.
fn collect_topology(nodes: &[Value], node_name: &str, range: Ipv4Net) -> Result<Topology> {
    let mut topology = Topology::default();
    for node in nodes {
        collect_node(node, node_name, range, &mut topology)?;
    }
    check_overlaps(&topology.pod_cidrs)?;
    if !topology.own {
        return Err(Error::Invalid("local node has no allocated Pod CIDR yet"));
    }
    Ok(topology)
}
type SliceMap<'a> = BTreeMap<(&'a str, &'a str), Vec<&'a Value>>;
/// # Errors
/// Returns a proxy error.
fn slice_key(slice: &Value) -> Result<Option<(&str, &str)>> {
    if slice.at("addressType") != "IPv4" || !slice.at("metadata").at("deletionTimestamp").is_null()
    {
        return Ok(None);
    }
    let Some(name) = slice
        .at("metadata")
        .at("labels")
        .at("kubernetes.io/service-name")
        .as_str()
    else {
        return Ok(None);
    };
    let namespace = text(&slice["metadata"], "namespace")?;
    Ok(Some((namespace, name)))
}
/// # Errors
/// Returns a proxy error.
fn group_slices<'a>(slices: &'a [Value]) -> Result<SliceMap<'a>> {
    let mut by_service: SliceMap<'a> = BTreeMap::new();
    for slice in slices {
        if let Some(key) = slice_key(slice)? {
            by_service.entry(key).or_default().push(slice);
        }
    }
    Ok(by_service)
}
struct ServiceContext<'a> {
    namespace: &'a str,
    name: &'a str,
    uid: &'a str,
    service: &'a Value,
    cluster_ip: Ipv4Addr,
    local: bool,
    service_ports: usize,
}
struct Builder<'a> {
    range: Ipv4Net,
    node_name: &'a str,
    topology: Topology,
    frontends: Vec<Frontend>,
    tuples: BTreeSet<(Ipv4Addr, u16, Protocol)>,
    ids: BTreeSet<String>,
    warnings: Vec<String>,
    status: Vec<ServiceStatus>,
    total_backends: usize,
}
fn skip_service(service: &Value, spec: &Value) -> bool {
    !service.at("metadata").at("deletionTimestamp").is_null()
        || ServiceForwarding::classify(spec).skip_in_plan()
}
/// # Errors
/// Returns a proxy error.
fn parse_local_policy(v: &Value) -> Result<bool> {
    match v.as_str().unwrap_or("Cluster") {
        "Cluster" => Ok(false),
        "Local" => Ok(true),
        _ => Err(Error::Invalid("unsupported internal traffic policy")),
    }
}
fn compatible_names(unambiguous: bool, port_name: &str, slice_name: &str) -> bool {
    unambiguous || (!port_name.is_empty() && !slice_name.is_empty() && slice_name == port_name)
}
fn protocol_matches(sp: &Value, protocol: &Protocol) -> bool {
    sp["protocol"].as_str().unwrap_or("TCP") == protocol.nft().to_uppercase()
        && !sp["port"].is_null()
}
fn slice_port_matches(
    service_ports: usize,
    slice_ports: usize,
    port_name: &str,
    slice_name: &str,
    sp: &Value,
    protocol: &Protocol,
) -> bool {
    compatible_names(
        service_ports <= 1 && slice_ports <= 1,
        port_name,
        slice_name,
    ) && protocol_matches(sp, protocol)
}
fn slice_allowed(slice: &Value, uid: &str, name: &str) -> bool {
    !values(slice.at("metadata").at("ownerReferences"))
        .any(|o| o["kind"] == "Service" && (o["uid"] != uid || o["name"] != name))
}
fn skip_endpoint(endpoint: &Value, local: bool, node_name: &str) -> bool {
    endpoint.at("conditions").at("ready") == false
        || endpoint.at("conditions").at("terminating") == true
        || (local && endpoint["nodeName"] != node_name)
}
struct ServiceIdentity<'a> {
    namespace: &'a str,
    name: &'a str,
    uid: &'a str,
}
/// # Errors
/// Returns a proxy error.
fn service_identity(meta: &Value) -> Result<ServiceIdentity<'_>> {
    Ok(ServiceIdentity {
        uid: text(meta, "uid")?,
        name: text(meta, "name")?,
        namespace: text(meta, "namespace")?,
    })
}
/// # Errors
/// Returns a proxy error.
fn service_address(spec: &Value, range: Ipv4Net) -> Result<Ipv4Addr> {
    let cluster_ip = ip(&spec["clusterIP"])?;
    if !range.contains(&cluster_ip) {
        return Err(Error::Invalid("Service IP is outside the configured range"));
    }
    Ok(cluster_ip)
}
/// # Errors
/// Returns a proxy error.
fn service_context<'a>(
    service: &'a Value,
    spec: &'a Value,
    range: Ipv4Net,
) -> Result<Option<ServiceContext<'a>>> {
    if skip_service(service, spec) {
        return Ok(None);
    }
    let identity = service_identity(&service["metadata"])?;
    Ok(Some(ServiceContext {
        namespace: identity.namespace,
        name: identity.name,
        uid: identity.uid,
        service,
        cluster_ip: service_address(spec, range)?,
        local: parse_local_policy(&spec["internalTrafficPolicy"])?,
        service_ports: values(&spec["ports"]).count(),
    }))
}
fn service_id(ctx: &ServiceContext<'_>, port: u16, protocol: &Protocol) -> String {
    format!(
        "svc_{}",
        digest(&format!(
            "{}/{}/{}/{}/{}/{}",
            ctx.namespace,
            ctx.name,
            ctx.uid,
            ctx.cluster_ip,
            port,
            protocol.nft()
        ))
    )
}
fn node_port_id(
    ctx: &ServiceContext<'_>,
    node_ip: Ipv4Addr,
    port: u16,
    protocol: &Protocol,
) -> String {
    format!(
        "svc_{}",
        digest(&format!(
            "{}/{}/{}/{}/{}/{}/nodeport",
            ctx.namespace,
            ctx.name,
            ctx.uid,
            node_ip,
            port,
            protocol.nft()
        ))
    )
}
impl<'a> Builder<'a> {
    fn new(range: Ipv4Net, node_name: &'a str, topology: Topology) -> Builder<'a> {
        Builder {
            range,
            node_name,
            topology,
            frontends: Vec::new(),
            tuples: BTreeSet::new(),
            ids: BTreeSet::new(),
            warnings: Vec::new(),
            status: Vec::new(),
            total_backends: 0,
        }
    }
    /// # Errors
    /// Returns a proxy error.
    fn add_service(&mut self, service: &Value, by_service: &SliceMap<'_>) -> Result<()> {
        let spec = &service["spec"];
        let Some(ctx) = service_context(service, spec, self.range)? else {
            return Ok(());
        };
        for p in values(&spec["ports"]) {
            self.add_port(&ctx, p, by_service)?;
        }
        Ok(())
    }
    /// # Errors
    /// Returns a proxy error.
    fn add_port(
        &mut self,
        ctx: &ServiceContext<'_>,
        p: &Value,
        by_service: &SliceMap<'_>,
    ) -> Result<()> {
        let service_port = port(&p["port"])?;
        let protocol = Protocol::parse(&p["protocol"])?;
        let port_name = p["name"].as_str().unwrap_or("");
        if !self
            .tuples
            .insert((ctx.cluster_ip, service_port, protocol.clone()))
        {
            return Err(Error::Invalid("duplicate Service frontend"));
        }
        let backends = self.collect_backends(ctx, port_name, &protocol, by_service)?;
        self.add_frontend(ctx, p, service_port, &protocol, &backends)
    }
    /// # Errors
    /// Returns a proxy error.
    fn add_frontend(
        &mut self,
        ctx: &ServiceContext<'_>,
        p: &Value,
        service_port: u16,
        protocol: &Protocol,
        backends: &BTreeSet<Backend>,
    ) -> Result<()> {
        let id = service_id(ctx, service_port, protocol);
        if !self.ids.insert(id.clone()) {
            return Err(Error::Invalid("duplicate Service chain identity"));
        }
        self.record_frontend(ctx, service_port, protocol, id, backends);
        self.maybe_node_ports(ctx, p, protocol, backends)?;
        self.check_frontend_limit()
    }
    /// # Errors
    /// Returns a proxy error.
    fn maybe_node_ports(
        &mut self,
        ctx: &ServiceContext<'_>,
        p: &Value,
        protocol: &Protocol,
        backends: &BTreeSet<Backend>,
    ) -> Result<()> {
        if ctx.service.at("spec").at("type") != "NodePort" {
            return Ok(());
        }
        self.add_node_ports(ctx, p, protocol, backends)
    }
    /// # Errors
    /// Returns a proxy error.
    fn check_frontend_limit(&self) -> Result<()> {
        if self.frontends.len() > 4096 {
            return Err(Error::Invalid("too many Service ports"));
        }
        Ok(())
    }
    fn record_frontend(
        &mut self,
        ctx: &ServiceContext<'_>,
        service_port: u16,
        protocol: &Protocol,
        id: String,
        backends: &BTreeSet<Backend>,
    ) {
        self.status.push(ServiceStatus {
            namespace: ctx.namespace.to_owned(),
            name: ctx.name.to_owned(),
            port: service_port,
            backends: backends.len(),
        });
        if backends.is_empty() {
            self.warnings.push(format!(
                "{}/{}: port {service_port}/{} has no ready endpoint",
                ctx.namespace,
                ctx.name,
                protocol.nft().to_uppercase()
            ));
        }
        self.frontends.push(Frontend {
            id,
            ip: ctx.cluster_ip,
            port: service_port,
            protocol: protocol.clone(),
            local: ctx.local,
            backends: backends.clone(),
        });
    }
    /// # Errors
    /// Returns a proxy error.
    fn collect_backends(
        &mut self,
        ctx: &ServiceContext<'_>,
        port_name: &str,
        protocol: &Protocol,
        by_service: &SliceMap<'_>,
    ) -> Result<BTreeSet<Backend>> {
        let mut backends = BTreeSet::new();
        let Some(slices) = by_service.get(&(ctx.namespace, ctx.name)) else {
            return Ok(backends);
        };
        for slice in slices {
            if !slice_allowed(slice, ctx.uid, ctx.name) {
                continue;
            }
            self.add_slice_ports(ctx, slice, port_name, protocol, &mut backends)?;
        }
        Ok(backends)
    }
    /// # Errors
    /// Returns a proxy error.
    fn add_slice_ports(
        &mut self,
        ctx: &ServiceContext<'_>,
        slice: &Value,
        port_name: &str,
        protocol: &Protocol,
        backends: &mut BTreeSet<Backend>,
    ) -> Result<()> {
        let slice_ports = values(&slice["ports"]).count();
        for sp in values(&slice["ports"]) {
            let slice_name = sp["name"].as_str().unwrap_or("");
            if !slice_port_matches(
                ctx.service_ports,
                slice_ports,
                port_name,
                slice_name,
                sp,
                protocol,
            ) {
                self.warnings.push(format!(
                    "{}/{}: slice {} port {:?}/{} does not match Service port {:?}/{}",
                    ctx.namespace,
                    ctx.name,
                    slice.at("metadata").at("name"),
                    slice_name,
                    sp["protocol"].as_str().unwrap_or("TCP"),
                    port_name,
                    protocol.nft().to_uppercase()
                ));
                continue;
            }
            let target_port = port(&sp["port"])?;
            self.add_endpoints(ctx, slice, target_port, backends)?;
        }
        Ok(())
    }
    /// # Errors
    /// Returns a proxy error.
    fn add_endpoints(
        &mut self,
        ctx: &ServiceContext<'_>,
        slice: &Value,
        target_port: u16,
        backends: &mut BTreeSet<Backend>,
    ) -> Result<()> {
        for endpoint in values(&slice["endpoints"]) {
            if skip_endpoint(endpoint, ctx.local, self.node_name) {
                continue;
            }
            self.add_endpoint_addresses(endpoint, target_port, backends)?;
        }
        Ok(())
    }
    /// # Errors
    /// Returns a proxy error.
    fn record_backend(
        &mut self,
        address: Ipv4Addr,
        port: u16,
        backends: &mut BTreeSet<Backend>,
    ) -> Result<()> {
        if backends.insert(Backend { ip: address, port }) {
            self.total_backends += 1;
            if self.total_backends > 16384 {
                return Err(Error::Invalid("too many Service backends"));
            }
        }
        Ok(())
    }
    /// # Errors
    /// Returns a proxy error.
    fn add_endpoint_addresses(
        &mut self,
        endpoint: &Value,
        target_port: u16,
        backends: &mut BTreeSet<Backend>,
    ) -> Result<()> {
        for address in values(&endpoint["addresses"]) {
            let address = ip(address)?;
            if self.range.contains(&address) {
                return Err(Error::Invalid("Service IP cannot be an endpoint"));
            }
            self.record_backend(address, target_port, backends)?;
        }
        Ok(())
    }
    /// # Errors
    /// Returns a proxy error.
    fn add_node_frontend(
        &mut self,
        ctx: &ServiceContext<'_>,
        node_ip: Ipv4Addr,
        node_port: u16,
        protocol: &Protocol,
        backends: &BTreeSet<Backend>,
    ) -> Result<()> {
        if !self.tuples.insert((node_ip, node_port, protocol.clone())) {
            return Err(Error::Invalid("duplicate Service frontend"));
        }
        let id = node_port_id(ctx, node_ip, node_port, protocol);
        if !self.ids.insert(id.clone()) {
            return Err(Error::Invalid("duplicate Service chain identity"));
        }
        self.frontends.push(Frontend {
            id,
            ip: node_ip,
            port: node_port,
            protocol: protocol.clone(),
            local: false,
            backends: backends.clone(),
        });
        Ok(())
    }
    /// # Errors
    /// Returns a proxy error.
    fn add_node_ports(
        &mut self,
        ctx: &ServiceContext<'_>,
        p: &Value,
        protocol: &Protocol,
        backends: &BTreeSet<Backend>,
    ) -> Result<()> {
        let node_port = node_port(&p["nodePort"])?;
        if self.topology.node_ips.is_empty() {
            return Err(Error::Invalid(
                "local node reports no address for NodePort Services",
            ));
        }
        for node_ip in self.topology.node_ips.clone() {
            self.add_node_frontend(ctx, node_ip, node_port, protocol, backends)?;
        }
        Ok(())
    }
    fn finish(mut self) -> Plan {
        self.frontends.sort_by(|a, b| a.id.cmp(&b.id));
        Plan {
            pod_cidrs: self.topology.pod_cidrs,
            services: self.frontends,
            warnings: self.warnings,
            status: self.status,
        }
    }
}

/// # Errors
/// Returns a proxy error.
fn valid_snapshot(
    services: &[Value],
    slices: &[Value],
    nodes: &[Value],
    node_name: &str,
) -> Result<()> {
    if !h3s_api::valid_node_name(node_name)
        || services.len() > 8192
        || slices.len() > 8192
        || nodes.len() > 8192
    {
        return Err(Error::Invalid("invalid or excessive proxy snapshot"));
    }
    Ok(())
}
/// # Errors
/// Returns a proxy error.
fn add_services(
    builder: &mut Builder<'_>,
    services: &[Value],
    by_service: &SliceMap<'_>,
) -> Result<()> {
    for service in services {
        builder.add_service(service, by_service)?;
    }
    Ok(())
}
/// Select current Service backends from complete API lists. A Service-owned
/// EndpointSlice from an older Service UID is ignored; manual slices without a
/// Service owner remain usable by namespace/name as in the Kubernetes API.
/// # Errors
/// Returns a proxy error.
pub fn plan(
    services: &[Value],
    slices: &[Value],
    nodes: &[Value],
    node_name: &str,
) -> Result<Plan> {
    valid_snapshot(services, slices, nodes, node_name)?;
    let range = service_range()?;
    let topology = collect_topology(nodes, node_name, range)?;
    let by_service = group_slices(slices)?;
    let mut builder = Builder::new(range, node_name, topology);
    add_services(&mut builder, services, &by_service)?;
    Ok(builder.finish())
}
fn push_line(out: &mut String, text: &str) {
    out.push_str(text);
    out.push('\n');
}
fn valid_owner(owner: &str) -> bool {
    owner.len() == 64 && owner.bytes().all(|b| b.is_ascii_hexdigit())
}
fn render_header(out: &mut String, owner: &str) {
    push_line(out, &format!("add table ip {TABLE}"));
    push_line(out, &format!("delete table ip {TABLE}"));
    push_line(out, &format!("table ip {TABLE} {{"));
    push_line(
        out,
        &format!(" comment \"hedronetes.io/service-proxy/v1:{owner}\""),
    );
}
fn render_nat_hooks(out: &mut String) {
    for hook in ["prerouting", "output"] {
        push_line(
            out,
            &format!(
                " chain nat_{hook} {{ type nat hook {hook} priority -100; policy accept; jump services; }}"
            ),
        );
    }
}
fn render_service_jumps(out: &mut String, services: &[Frontend]) {
    push_line(out, " chain services {");
    for service in services
        .iter()
        .filter(|service| !service.backends.is_empty())
    {
        let address = format!("ip daddr {}", service.ip);
        push_line(
            out,
            &format!(
                "  {address} {} dport {} counter jump {}",
                service.protocol.nft(),
                service.port,
                service.id
            ),
        );
    }
    push_line(out, " }");
}
fn render_reject(out: &mut String, hook: &str, services: &[Frontend]) {
    push_line(
        out,
        &format!(" chain reject_{hook} {{ type filter hook {hook} priority -10; policy accept;"),
    );
    for service in services
        .iter()
        .filter(|service| service.backends.is_empty())
    {
        let address = format!("ip daddr {}", service.ip);
        let action = if service.local { "drop" } else { "reject" };
        push_line(
            out,
            &format!(
                "  {address} {} dport {} counter {action}",
                service.protocol.nft(),
                service.port
            ),
        );
    }
    push_line(out, " }");
}
fn service_cidrs(pod_cidrs: &BTreeSet<Ipv4Net>) -> String {
    pod_cidrs
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}
fn render_postrouting(out: &mut String, pod_cidrs: &BTreeSet<Ipv4Net>, services: &[Frontend]) {
    let cidrs = service_cidrs(pod_cidrs);
    push_line(
        out,
        " chain postrouting { type nat hook postrouting priority 90; policy accept;",
    );
    for service in services
        .iter()
        .filter(|service| !service.backends.is_empty())
    {
        let original = format!(
            "ct status dnat ct original ip daddr {} meta l4proto {} ct original proto-dst {}",
            service.ip,
            service.protocol.nft(),
            service.port
        );
        push_line(
            out,
            &format!("  {original} ip saddr != {{ {cidrs} }} counter masquerade"),
        );
        for backend in &service.backends {
            push_line(
                out,
                &format!(
                    "  {original} ip saddr {} ip daddr {} {} dport {} counter masquerade",
                    backend.ip,
                    backend.ip,
                    service.protocol.nft(),
                    backend.port
                ),
            );
        }
    }
    push_line(out, " }");
}
fn render_dispatch(out: &mut String, service: &Frontend) {
    push_line(out, &format!(" chain {} {{", service.id));
    if service.backends.len() == 1 {
        if let Some(first) = service.backends.iter().next() {
            push_line(out, &format!("  jump {}", endpoint_chain(service, first)));
        }
    } else {
        let entries = service
            .backends
            .iter()
            .enumerate()
            .map(|(index, backend)| format!("{index} : jump {}", endpoint_chain(service, backend)))
            .collect::<Vec<_>>()
            .join(", ");
        push_line(
            out,
            &format!(
                "  numgen random mod {} vmap {{ {entries} }}",
                service.backends.len()
            ),
        );
    }
    push_line(out, " }");
}
fn render_endpoint_chains(out: &mut String, service: &Frontend) {
    for backend in &service.backends {
        push_line(
            out,
            &format!(
                " chain {} {{ meta l4proto {} counter dnat to {}:{}; }}",
                endpoint_chain(service, backend),
                service.protocol.nft(),
                backend.ip,
                backend.port
            ),
        );
    }
}
/// # Errors
/// Returns a proxy error.
fn render_backends(out: &mut String, services: &[Frontend]) -> Result<()> {
    for service in services
        .iter()
        .filter(|service| !service.backends.is_empty())
    {
        render_dispatch(out, service);
        render_endpoint_chains(out, service);
        if out.len() > MAX_RULESET {
            return Err(Error::Invalid("ruleset exceeds byte limit"));
        }
    }
    Ok(())
}
impl Plan {
    /// Why this plan published a frontend without endpoints.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
    /// What each Service port resolved to in this snapshot.
    pub fn status(&self) -> &[ServiceStatus] {
        &self.status
    }
    /// Render the owned nftables transaction for this plan.
    ///
    /// # Errors
    /// Returns an ownership digest, capacity, or rendering failure.
    pub fn render(&self, owner: &str) -> Result<String> {
        if !valid_owner(owner) {
            return Err(Error::Invalid("invalid table ownership digest"));
        }
        let mut out = String::new();
        render_header(&mut out, owner);
        render_nat_hooks(&mut out);
        render_service_jumps(&mut out, &self.services);
        for hook in ["input", "forward", "output"] {
            render_reject(&mut out, hook, &self.services);
        }
        render_postrouting(&mut out, &self.pod_cidrs, &self.services);
        render_backends(&mut out, &self.services)?;
        push_line(&mut out, "}");
        if out.len() > MAX_RULESET {
            return Err(Error::Invalid("ruleset exceeds byte limit"));
        }
        Ok(out)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn nodes() -> Vec<Value> {
        vec![
            json!({"metadata":{"name":"server"},"spec":{"podCIDR":"10.42.0.0/24"}}),
            json!({"metadata":{"name":"worker"},"spec":{"podCIDR":"10.42.2.0/24"}}),
        ]
    }
    fn service() -> Value {
        json!({"metadata":{"name":"web","namespace":"test","uid":"new-service"},"spec":{"clusterIP":"10.43.0.10","ports":[{"name":"http","port":80,"protocol":"TCP"},{"name":"dns","port":53,"protocol":"UDP"}]}})
    }
    fn node_port_service() -> Value {
        json!({"metadata":{"name":"web-np","namespace":"test","uid":"new-nodeport"},"spec":{"type":"NodePort","clusterIP":"10.43.0.11","externalTrafficPolicy":"Cluster","ports":[{"name":"http","port":80,"nodePort":30080,"protocol":"TCP"}]}})
    }
    fn slice() -> Value {
        json!({"metadata":{"namespace":"test","labels":{"kubernetes.io/service-name":"web"},"ownerReferences":[{"kind":"Service","name":"web","uid":"new-service"}]},"addressType":"IPv4","ports":[{"name":"http","port":8080,"protocol":"TCP"},{"name":"dns","port":1053,"protocol":"UDP"}],"endpoints":[{"addresses":["10.42.0.2"],"nodeName":"server","conditions":{"ready":true}},{"addresses":["10.42.2.2"],"nodeName":"worker"}]})
    }
    #[test]
    fn discovery_filters_stale_unready_terminating_foreign_and_duplicate_endpoints() {
        let a = slice();
        let mut stale = a.clone();
        stale["metadata"]["ownerReferences"][0]["uid"] = json!("old-service");
        stale["endpoints"][0]["addresses"] = json!(["10.42.0.99"]);
        let mut foreign = a.clone();
        foreign["metadata"]["namespace"] = json!("other");
        foreign["endpoints"][0]["addresses"] = json!(["10.42.0.98"]);
        let mut unavailable = a.clone();
        unavailable["endpoints"][0]["conditions"]["ready"] = json!(false);
        unavailable["endpoints"][0]["addresses"] = json!(["10.42.0.97"]);
        unavailable["endpoints"][1]["conditions"] = json!({"ready":true,"terminating":true});
        unavailable["endpoints"][1]["addresses"] = json!(["10.42.2.97"]);
        let p = plan(
            &[service()],
            &[a.clone(), a, stale, foreign, unavailable],
            &nodes(),
            "server",
        )
        .unwrap();
        assert_eq!(p.services.len(), 2);
        for s in &p.services {
            assert_eq!(s.backends.len(), 2);
            assert_eq!(
                s.backends
                    .iter()
                    .map(|b| b.ip.to_string())
                    .collect::<Vec<_>>(),
                ["10.42.0.2", "10.42.2.2"]
            );
            assert!(s.backends.iter().all(|b| b.port
                == if s.protocol == Protocol::Tcp {
                    8080
                } else {
                    1053
                }));
        }
    }
    #[test]
    fn local_policy_empty_services_and_manual_slices_have_explicit_behavior() {
        let mut s = service();
        s["spec"]["internalTrafficPolicy"] = json!("Local");
        let mut slice = slice();
        slice["metadata"]
            .as_object_mut()
            .unwrap()
            .remove("ownerReferences");
        let p = plan(&[s.clone()], &[slice.clone()], &nodes(), "server").unwrap();
        assert!(p
            .services
            .iter()
            .all(|s| s.backends.len() == 1
                && s.backends.first().unwrap().ip.to_string() == "10.42.0.2"));
        slice["endpoints"][0]["conditions"]["ready"] = json!(false);
        let rules = plan(&[s], &[slice], &nodes(), "server")
            .unwrap()
            .render(&"a".repeat(64))
            .unwrap();
        assert!(rules.contains("counter drop"));
        assert!(!rules.contains("dnat to"));
        let rules = plan(&[service()], &[], &nodes(), "server")
            .unwrap()
            .render(&"a".repeat(64))
            .unwrap();
        assert!(rules.contains("counter reject"));
    }
    #[test]
    fn rendered_transactions_are_stable_scoped_and_include_hairpin_and_host_snat() {
        let s = service();
        let a = slice();
        let p = plan(
            std::slice::from_ref(&s),
            std::slice::from_ref(&a),
            &nodes(),
            "server",
        )
        .unwrap();
        let rules = p.render(&"a".repeat(64)).unwrap();
        assert!(rules.starts_with("add table ip h3s_proxy\ndelete table ip h3s_proxy\n"));
        assert!(!rules.contains("flush ruleset"));
        assert!(!rules.contains("mark"));
        assert!(rules.contains("numgen random mod 2 vmap"));
        assert!(rules.contains("ct original ip daddr 10.43.0.10"));
        assert!(rules
            .contains("ip saddr 10.42.0.2 ip daddr 10.42.0.2 tcp dport 8080 counter masquerade"));
        assert!(rules.contains("ip saddr != { 10.42.0.0/24, 10.42.2.0/24 } counter masquerade"));
        let mut reversed = a.clone();
        reversed["endpoints"].as_array_mut().unwrap().reverse();
        assert_eq!(
            rules,
            plan(&[s], &[reversed, a], &nodes(), "server")
                .unwrap()
                .render(&"a".repeat(64))
                .unwrap()
        );
        assert!(p.render("\";flush ruleset;").is_err());
    }
    /// # Panics
    /// Panics if the seeded Kubernetes Service does not render its DNAT rule.
    #[test]
    fn seeded_kubernetes_service_dnats_443_to_the_apiserver_https_port() {
        let svc = json!({
            "metadata": {"name": "kubernetes", "namespace": "default", "uid": "kubernetes-uid"},
            "spec": {
                "clusterIP": "10.43.0.1",
                "type": "ClusterIP",
                "sessionAffinity": "None",
                "ports": [{"name": "https", "port": 443, "protocol": "TCP", "targetPort": 6443}]
            }
        });
        let slice = json!({
            "metadata": {
                "name": "kubernetes",
                "namespace": "default",
                "labels": {"kubernetes.io/service-name": "kubernetes"}
            },
            "addressType": "IPv4",
            "ports": [{"name": "https", "port": 6443, "protocol": "TCP"}],
            "endpoints": [{"addresses": ["10.42.0.2"], "conditions": {"ready": true}}]
        });
        let rules = plan(&[svc], &[slice], &nodes(), "server")
            .unwrap()
            .render(&"a".repeat(64))
            .unwrap();
        assert!(rules.contains("ip daddr 10.43.0.1 tcp dport 443 counter jump svc_"));
        assert!(rules.contains("dnat to 10.42.0.2:6443"));
    }

    #[test]
    fn node_port_frontends_use_the_local_address_and_require_it() {
        let mut slice = slice();
        slice["metadata"]["labels"]["kubernetes.io/service-name"] = json!("web-np");
        slice["metadata"]["ownerReferences"][0]["name"] = json!("web-np");
        slice["metadata"]["ownerReferences"][0]["uid"] = json!("new-nodeport");
        slice["ports"] = json!([{"name":"http","port":8080,"protocol":"TCP"}]);
        let mut addressed = nodes();
        addressed[0]["status"] = json!({"addresses":[{"type":"Hostname","address":"server"},{"type":"InternalIP","address":"192.168.104.3"},{"type":"ExternalIP","address":"192.168.104.4"}]});
        addressed[1]["status"] =
            json!({"addresses":[{"type":"InternalIP","address":"192.168.104.4"}]});
        let p = plan(
            &[node_port_service()],
            std::slice::from_ref(&slice),
            &addressed,
            "server",
        )
        .unwrap();
        // The ClusterIP frontend and one node frontend per reported address.
        assert_eq!(p.services.len(), 3);
        let rules = p.render(&"a".repeat(64)).unwrap();
        assert!(rules.contains("ip daddr 10.43.0.11 tcp dport 80 counter jump svc_"));
        // The node port answers on every address the Node reports, using only
        // constructs this proxy already installs.
        assert!(rules.contains("ip daddr 192.168.104.3 tcp dport 30080 counter jump svc_"));
        assert!(rules.contains("ip daddr 192.168.104.4 tcp dport 30080 counter jump svc_"));
        assert!(rules.contains("dnat to 10.42.0.2:8080"));
        assert!(rules.contains(
            "ct status dnat ct original ip daddr 192.168.104.3 meta l4proto tcp ct original proto-dst 30080"
        ));
        // `ct original` is a direction qualifier and must be followed by a key.
        // `ct original meta l4proto` is not nft syntax: a ruleset containing it
        // is rejected whole, so the previous table stays installed and a node
        // port silently keeps its empty-endpoint reject.
        assert!(!rules.contains("ct original meta"), "{rules}");
        assert!(!rules.contains("fib "), "unverified nft construct: {rules}");
        // No reported InternalIP means no node frontend can be programmed.
        assert!(
            plan(&[node_port_service()], &[slice.clone()], &nodes(), "server").is_err(),
            "a node without an InternalIP cannot publish node ports"
        );
        // Two Services cannot own one node port.
        let mut second = node_port_service();
        second["metadata"]["name"] = json!("other-np");
        second["metadata"]["uid"] = json!("other-nodeport");
        second["spec"]["clusterIP"] = json!("10.43.0.12");
        assert!(plan(
            &[node_port_service(), second],
            &[slice],
            &addressed,
            "server"
        )
        .is_err());
    }
    /// The live miss: the slice port and the Service port disagreed on the
    /// name, and the endpoint was dropped without a word. A single-port
    /// Service pairs with a single-port slice regardless of who named it, and
    /// any port that still drops is reported.
    #[test]
    fn single_port_pairing_survives_a_name_only_on_one_side() {
        let mut slice = slice();
        slice["metadata"]["labels"]["kubernetes.io/service-name"] = json!("web-np");
        slice["metadata"]["ownerReferences"][0]["name"] = json!("web-np");
        slice["metadata"]["ownerReferences"][0]["uid"] = json!("new-nodeport");
        slice["ports"] = json!([{"name":"","port":8181,"protocol":"TCP"}]);
        let mut nodes = nodes();
        nodes[0]["status"] = json!({"addresses":[{"type":"InternalIP","address":"192.168.104.1"}]});
        let named = plan(
            &[node_port_service()],
            std::slice::from_ref(&slice),
            &nodes,
            "server",
        )
        .unwrap();
        assert!(named.warnings().is_empty(), "{:?}", named.warnings());
        let rules = named.render(&"a".repeat(64)).unwrap();
        assert!(rules.contains("dnat to 10.42.0.2:8181"), "{rules}");
        // A slice port that genuinely cannot be attributed is reported, and
        // the frontend is still published without endpoints.
        let mut mismatched = slice.clone();
        mismatched["ports"] = json!([{"name":"other","port":8181,"protocol":"TCP"}]);
        let mut multi = node_port_service();
        multi["spec"]["ports"] = json!([
            {"name":"ready","port":80,"nodePort":30080,"protocol":"TCP"},
            {"name":"metrics","port":81,"nodePort":30081,"protocol":"TCP"}
        ]);
        let refused = plan(&[multi], &[mismatched], &nodes, "server").unwrap();
        assert!(
            refused
                .warnings()
                .iter()
                .any(|w| w.contains("does not match Service port")),
            "{:?}",
            refused.warnings()
        );
        assert!(refused
            .warnings()
            .iter()
            .any(|w| w.contains("no ready endpoint")));
    }
    #[test]
    fn invalid_addresses_policy_and_incomplete_topology_do_not_produce_rules() {
        for cidr in [
            "10.0.0.0/8",
            "10.42.0.0/24",
            "10.42.0.0/23",
            "10.43.0.0/24",
            "10.0.0.0/7",
        ] {
            let mut topology = nodes();
            topology[1]["spec"]["podCIDR"] = json!(cidr);
            assert!(
                plan(&[service()], &[slice()], &topology, "server").is_err(),
                "{cidr}"
            );
        }
        for address in [
            "127.0.0.1",
            "169.254.1.2",
            "224.0.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "10.43.0.4",
            "192.0.2.2; flush ruleset",
        ] {
            let mut a = slice();
            a["endpoints"][0]["addresses"] = json!([address]);
            assert!(
                plan(&[service()], &[a], &nodes(), "server").is_err(),
                "{address}"
            );
        }
        let mut s = service();
        s["spec"]["sessionAffinity"] = json!("ClientIP");
        assert!(plan(&[s], &[slice()], &nodes(), "server")
            .unwrap()
            .services
            .is_empty());
        assert!(plan(&[service()], &[slice()], &[], "server").is_err());
        let mut headless = service();
        headless["spec"]["clusterIP"] = json!("None");
        let mut external = service();
        external["spec"]["type"] = json!("ExternalName");
        assert!(plan(&[headless, external], &[slice()], &nodes(), "server")
            .unwrap()
            .services
            .is_empty());
    }
}

#[cfg(test)]
mod mutation_tests {
    use super::*;
    use serde_json::json;

    fn frontend_with_backends(present: bool) -> Frontend {
        let mut backends = BTreeSet::new();
        if present {
            backends.insert(Backend {
                ip: Ipv4Addr::new(10, 42, 0, 1),
                port: 8080,
            });
        }
        Frontend {
            id: "svc_x".into(),
            ip: Ipv4Addr::new(10, 43, 0, 10),
            port: 80,
            protocol: Protocol::Tcp,
            local: false,
            backends,
        }
    }
    /// # Panics
    fn builder() -> Builder<'static> {
        Builder::new(service_range().unwrap(), "server", Topology::default())
    }

    #[test]
    /// # Panics
    fn forbidden_ipv4_and_valid_subnet_cover_short_circuits() {
        assert!(forbidden_ipv4(Ipv4Addr::new(0, 1, 2, 3)));
        let range = service_range().unwrap();
        let subnet: Ipv4Net = "10.43.1.0/24".parse().unwrap();
        assert!(!valid_subnet(subnet, "10.43.1.0/24", range));
        let valid: Ipv4Net = "10.42.0.0/24".parse().unwrap();
        assert!(valid_subnet(valid, "10.42.0.0/24", range));
    }

    #[test]
    /// # Panics
    fn slice_key_rejects_non_ipv4_and_terminating_slices() {
        let valid = json!({"addressType":"IPv4","metadata":{"namespace":"default","labels":{"kubernetes.io/service-name":"web"}}});
        assert_eq!(slice_key(&valid).unwrap(), Some(("default", "web")));
        let terminating = json!({"addressType":"IPv4","metadata":{"namespace":"default","deletionTimestamp":"2026-01-01T00:00:00Z","labels":{"kubernetes.io/service-name":"web"}}});
        assert_eq!(slice_key(&terminating).unwrap(), None);
        let ipv6 = json!({"addressType":"IPv6","metadata":{"namespace":"default","labels":{"kubernetes.io/service-name":"web"}}});
        assert_eq!(slice_key(&ipv6).unwrap(), None);
    }

    #[test]
    /// # Panics
    fn protocol_matches_requires_protocol_and_present_port() {
        let tcp = Protocol::Tcp;
        assert!(protocol_matches(
            &json!({"protocol":"TCP","port":8080}),
            &tcp
        ));
        assert!(!protocol_matches(
            &json!({"protocol":"UDP","port":8080}),
            &tcp
        ));
        assert!(!protocol_matches(&json!({"protocol":"TCP"}), &tcp));
        assert!(!protocol_matches(&json!({"port":8080}), &Protocol::Udp));
    }

    #[test]
    /// # Panics
    fn frontend_limit_allows_4096_and_rejects_4097() {
        let mut allowed = builder();
        allowed.frontends = (0..4096).map(|_| frontend_with_backends(false)).collect();
        assert!(allowed.check_frontend_limit().is_ok());
        let mut refused = builder();
        refused.frontends = (0..4097).map(|_| frontend_with_backends(false)).collect();
        assert!(refused.check_frontend_limit().is_err());
    }

    #[test]
    /// # Panics
    fn record_backend_counts_unique_backends_and_enforces_limit_boundary() {
        let mut builder = builder();
        let mut backends = BTreeSet::new();
        builder
            .record_backend(Ipv4Addr::new(10, 42, 0, 2), 8080, &mut backends)
            .unwrap();
        assert_eq!(builder.total_backends, 1);
        builder.total_backends = 16383;
        builder
            .record_backend(Ipv4Addr::new(10, 42, 0, 3), 8080, &mut backends)
            .unwrap();
        assert_eq!(builder.total_backends, 16384);
        builder.total_backends = 16384;
        assert!(builder
            .record_backend(Ipv4Addr::new(10, 42, 0, 4), 8080, &mut backends)
            .is_err());
    }

    #[test]
    /// # Panics
    fn valid_snapshot_enforces_each_boundary_and_name() {
        let ok = vec![Value::Null; 8192];
        assert!(valid_snapshot(&ok, &[], &[], "server").is_ok());
        assert!(valid_snapshot(&[], &[], &[], "").is_err());
        assert!(valid_snapshot(&[], &ok, &[], "server").is_ok());
        assert!(valid_snapshot(&[], &[], &ok, "server").is_ok());
        let over = vec![Value::Null; 8193];
        assert!(valid_snapshot(&over, &[], &[], "server").is_err());
        assert!(valid_snapshot(&[], &over, &[], "server").is_err());
        assert!(valid_snapshot(&[], &[], &over, "server").is_err());
    }

    #[test]
    /// # Panics
    fn valid_owner_requires_length_and_hex_digits() {
        assert!(valid_owner(&"a".repeat(64)));
        assert!(!valid_owner(&"a".repeat(63)));
        assert!(!valid_owner(&"z".repeat(64)));
    }

    #[test]
    /// # Panics
    fn render_nat_hooks_emits_both_nat_chains() {
        let mut out = String::new();
        render_nat_hooks(&mut out);
        assert!(out.contains("chain nat_prerouting"));
        assert!(out.contains("chain nat_output"));
    }

    #[test]
    /// # Panics
    fn render_backends_enforces_exact_and_over_ruleset_limits() {
        let services = vec![frontend_with_backends(true)];
        let mut probe = String::new();
        render_backends(&mut probe, &services).unwrap();
        let mut exact = "x".repeat(MAX_RULESET - probe.len());
        assert!(render_backends(&mut exact, &services).is_ok());
        let mut over = "x".repeat(MAX_RULESET - probe.len() + 1);
        assert!(render_backends(&mut over, &services).is_err());
    }
}
