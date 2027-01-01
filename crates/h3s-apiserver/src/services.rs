#![expect(
    clippy::expect_used,
    reason = "API object lookups are validated by the request path before this module unwraps them"
)]
//! Single-server ClusterIP and NodePort allocation. The Service write is the
//! allocation commit. Callers hold Api::service_writes through allocation and
//! the registry mutation.
use super::{object, Failure, Result};
use h3s_storage::{Error as StorageError, ListSelect, Storage, StoreKey, StoredObject};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    ops::RangeInclusive,
    sync::Arc,
};

/// The published node port range, as in Kubernetes.
const NODE_PORTS: RangeInclusive<u16> = 30000..=32767;
const SERVICE_IPV4_BASE: u32 = 0x0a2b_0000;
const RESERVED_CLUSTER_DNS_IP: Ipv4Addr = Ipv4Addr::new(10, 43, 0, 10);
/// The API server Service address; reserved for `default/kubernetes` only.
pub(crate) const KUBERNETES_SERVICE_IP: &str = "10.43.0.1";
const KUBERNETES_SERVICE_ADDR: Ipv4Addr = Ipv4Addr::new(10, 43, 0, 1);
const LEDGER_KEY: &str = "/registry/h3s-service-allocations/ledger";
const ALLOCATION_RETRIES: usize = 32;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reservation {
    cluster_ip: Option<String>,
    node_ports: Vec<u16>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ledger {
    version: u8,
    reservations: BTreeMap<String, Reservation>,
}

impl Default for Ledger {
    fn default() -> Self {
        Self {
            version: 1,
            reservations: BTreeMap::new(),
        }
    }
}

fn corrupt(message: &str) -> Failure {
    Failure::new(500, "InternalError", message)
}

fn invalid(message: &str) -> Failure {
    Failure::new(422, "Invalid", message)
}
/// A Service port's node port; an unset or zero value is not an allocation.
fn node_port(port: &Value) -> Option<u16> {
    port["nodePort"]
        .as_u64()
        .and_then(|n| u16::try_from(n).ok())
        .filter(|n| *n != 0)
}
/// The declared name of a Service port, empty when the single-port form omits it.
fn port_name(port: &Value) -> &str {
    port["name"].as_str().unwrap_or("")
}
/// A Service port is the same across an update when its name matches, or, for
/// the unnamed single-port form, when port and protocol match.
fn same_port(before: &Value, after: &Value) -> bool {
    if !port_name(before).is_empty() || !port_name(after).is_empty() {
        return port_name(before) == port_name(after);
    }
    before["port"] == after["port"] && before["protocol"] == after["protocol"]
}
/// # Errors
/// Returns an error when the operation or validation fails.
/// Service IPs and node ports already published by the other Services.
fn record_service_ports(current: &Value, ports: &mut BTreeSet<u16>) {
    for port in current
        .get("spec")
        .and_then(|s| s.get("ports"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(np) = node_port(port) {
            ports.insert(np);
        }
    }
}

/// # Errors
/// Returns decode errors if a stored Service object is corrupt.
fn record_published_service(
    saved: StoredObject,
    uid: &str,
    ips: &mut BTreeSet<Ipv4Addr>,
    ports: &mut BTreeSet<u16>,
) -> Result<()> {
    let current = object(saved)?;
    if current
        .get("metadata")
        .and_then(|m| m.get("uid"))
        .and_then(Value::as_str)
        == Some(uid)
    {
        return Ok(());
    }
    if let Some(ip) = current
        .get("spec")
        .and_then(|s| s.get("clusterIP"))
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
    {
        ips.insert(ip);
    }
    record_service_ports(&current, ports);
    Ok(())
}

/// # Errors
/// Returns storage or decode errors when reading published Services.
async fn published(
    store: &Arc<dyn Storage>,
    uid: &str,
) -> Result<(BTreeSet<Ipv4Addr>, BTreeSet<u16>)> {
    let mut ips = BTreeSet::new();
    let mut ports = BTreeSet::new();
    let mut selection = ListSelect::new("/registry/services/");
    loop {
        let page = store.list(selection.clone()).await?;
        selection.at_revision = Some(page.revision);
        for saved in page.items {
            record_published_service(saved, uid, &mut ips, &mut ports)?;
        }
        let Some(cursor) = page.next_after else {
            return Ok((ips, ports));
        };
        selection.start_after = Some(cursor);
    }
}
/// A persisted reservation guards allocations that no Service row holds yet.
///
/// # Panics
/// Panics only if the fixed ledger key or plain ledger serialization violates a programmer invariant.
fn ledger_stored(ledger: &Ledger) -> StoredObject {
    let value = serde_json::to_value(ledger).expect("Service allocation ledger JSON value");
    StoredObject {
        key: StoreKey::new(LEDGER_KEY.to_owned()).expect("fixed Service allocation ledger key"),
        value: serde_json::to_vec(&value).expect("Service allocation ledger serializes"),
        revision: 0,
    }
}

/// Load the Service allocation ledger and its stored revision.
///
/// # Errors
/// Returns storage failures or a corrupt unsupported ledger error.
///
/// # Panics
/// Panics only if the fixed ledger key is rejected by key validation.
async fn load_ledger(store: &Arc<dyn Storage>) -> Result<(Option<StoredObject>, Ledger)> {
    let key = StoreKey::new(LEDGER_KEY.to_owned()).expect("fixed Service allocation ledger key");
    let Some(saved) = store.get(&key).await? else {
        return Ok((None, Ledger::default()));
    };
    let ledger: Ledger = serde_json::from_slice(&saved.value)
        .map_err(|err| corrupt(&format!("invalid Service allocation ledger: {err}")))?;
    if ledger.version != 1 {
        return Err(corrupt("unsupported Service allocation ledger"));
    }
    Ok((Some(saved), ledger))
}

/// Collect IPs and NodePorts reserved by other Service allocations.
///
/// # Errors
/// Returns a corrupt-ledger error when a stored address cannot parse.
fn ledger_reservations(ledger: &Ledger, uid: &str) -> Result<(BTreeSet<Ipv4Addr>, BTreeSet<u16>)> {
    let mut ips = BTreeSet::new();
    let mut ports = BTreeSet::new();
    for (owner, reserved) in &ledger.reservations {
        if owner == uid {
            continue;
        }
        if let Some(text) = &reserved.cluster_ip {
            let ip = text
                .parse::<Ipv4Addr>()
                .map_err(|err| corrupt(&format!("invalid Service allocation ledger: {err}")))?;
            ips.insert(ip);
        }
        ports.extend(reserved.node_ports.iter().copied());
    }
    Ok((ips, ports))
}

/// Create a ledger object and report an existing winner for retry.
///
/// # Errors
/// Returns non-AlreadyExists storage failures.
async fn create_once(store: &Arc<dyn Storage>, object: StoredObject) -> Result<bool> {
    match store.create(object).await {
        Ok(_) => Ok(true),
        Err(StorageError::AlreadyExists(_)) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Compare-and-set a ledger object and report conflicts for retry.
///
/// # Errors
/// Returns non-Conflict storage failures.
async fn update_once(
    store: &Arc<dyn Storage>,
    revision: u64,
    object: StoredObject,
) -> Result<bool> {
    match store.update(object, revision).await {
        Ok(_) => Ok(true),
        Err(StorageError::Conflict { .. }) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Create or update the allocation ledger according to its stored form.
///
/// # Errors
/// Returns storage failures other than retryable contention.
async fn write_ledger(
    store: &Arc<dyn Storage>,
    saved: Option<StoredObject>,
    object: StoredObject,
) -> Result<bool> {
    match saved {
        Some(saved) => update_once(store, saved.revision, object).await,
        None => create_once(store, object).await,
    }
}

/// Remove one reservation with CAS and report contention for retry.
///
/// # Errors
/// Returns storage or corrupt-ledger failures.
///
/// # Panics
/// Panics only if a removed reservation has no saved ledger object, which cannot follow the removal check.
async fn release_once(store: &Arc<dyn Storage>, uid: &str) -> Result<bool> {
    let (saved, mut ledger) = load_ledger(store).await?;
    if ledger.reservations.remove(uid).is_none() {
        return Ok(true);
    }
    let saved = saved.expect("removed reservation requires a saved ledger");
    update_once(store, saved.revision, ledger_stored(&ledger)).await
}

/// Retry a reservation release until the CAS commits or retries exhaust.
///
/// # Errors
/// Returns storage failures or a conflict failure after exhausted retries.
async fn release_reservation(store: &Arc<dyn Storage>, uid: &str) -> Result<()> {
    for _ in 0..ALLOCATION_RETRIES {
        if release_once(store, uid).await? {
            return Ok(());
        }
    }
    Err(Failure::new(
        409,
        "Conflict",
        "Service release contended; retry",
    ))
}

/// Release a Service allocation reservation after its delete commits.
///
/// # Errors
/// Returns storage failures from the ledger release.
pub(crate) async fn release(store: &Arc<dyn Storage>, kind: &str, uid: &str) -> Result<()> {
    if kind != "Service" || uid.is_empty() {
        return Ok(());
    }
    release_reservation(store, uid).await
}

/// Keep the node ports this Service already published and allocate every one
/// this request leaves unset. `previous` is absent only on create.
///
/// # Errors
/// Returns validation failures for immutable, duplicate, invalid or exhausted node ports.
///
/// # Panics
/// Panics only for validated Service port arrays and normalized port objects.
fn previous_node_port(previous: Option<&Value>, port: &Value) -> Option<u16> {
    previous
        .and_then(|spec| spec.get("ports"))
        .and_then(Value::as_array)
        .and_then(|ports| ports.iter().find(|p| same_port(p, port)))
        .and_then(node_port)
}

/// # Errors
/// Returns `503` when the Service node port range is exhausted.
fn allocate_node_port(published: Option<u16>, used: &BTreeSet<u16>) -> Result<u16> {
    if let Some(existing) = published {
        return Ok(existing);
    }
    (*NODE_PORTS.start()..=*NODE_PORTS.end())
        .find(|candidate| !used.contains(candidate))
        .ok_or_else(|| {
            Failure::new(
                503,
                "ServiceUnavailable",
                "Service node port range exhausted",
            )
        })
}

/// # Errors
/// Returns `422` if a stated nodePort mutates an existing one, or `503` if range exhausted.
fn select_node_port(port: &Value, published: Option<u16>, used: &BTreeSet<u16>) -> Result<u16> {
    if let Some(stated) = node_port(port) {
        if published.is_some_and(|existing| existing != stated) {
            return Err(invalid("nodePort is immutable"));
        }
        return Ok(stated);
    }
    allocate_node_port(published, used)
}

/// # Errors
/// Returns 422 on immutable/duplicate nodePort or 503 if the range is exhausted.
/// # Panics
/// Panics only for validated Service port arrays and normalized port objects.
fn node_ports(
    spec: &mut Value,
    previous: Option<&Value>,
    used: &mut BTreeSet<u16>,
) -> Result<Vec<u16>> {
    let ports = spec
        .get_mut("ports")
        .and_then(Value::as_array_mut)
        .expect("validated Service ports");
    let mut allocated = Vec::with_capacity(ports.len());
    for port in ports.iter_mut() {
        let selected = select_node_port(port, previous_node_port(previous, port), used)?;
        if !used.insert(selected) {
            return Err(invalid("nodePort already allocated"));
        }
        port.as_object_mut()
            .expect("normalized Service port object")
            .insert("nodePort".into(), json!(selected));
        allocated.push(selected);
    }
    Ok(allocated)
}

fn service_kind(spec: &Value) -> &str {
    spec.get("type")
        .and_then(Value::as_str)
        .unwrap_or("ClusterIP")
}

/// Validate IPv4 SingleStack family fields before allocation.
///
/// # Errors
/// Returns a validation failure when the requested family policy is unsupported.
fn validate_family(spec: &Value) -> Result<()> {
    let policy_other = spec
        .get("ipFamilyPolicy")
        .and_then(Value::as_str)
        .is_some_and(|value| value != "SingleStack");
    let families_other = spec
        .get("ipFamilies")
        .and_then(Value::as_array)
        .is_some_and(|value| value != &vec![json!("IPv4")]);
    if policy_other || families_other {
        return Err(invalid(
            "the M1 Service allocator supports IPv4 SingleStack",
        ));
    }
    Ok(())
}

/// Choose the lowest unused ClusterIP in the single-stack range.
///
/// # Errors
/// Returns a service-unavailable failure when the range is exhausted.
fn next_cluster_ip(used: &BTreeSet<Ipv4Addr>) -> Result<String> {
    (2..65535)
        .map(|offset| Ipv4Addr::from(SERVICE_IPV4_BASE + offset))
        .find(|ip| *ip != RESERVED_CLUSTER_DNS_IP && !used.contains(ip))
        .map(|ip| ip.to_string())
        .ok_or_else(|| Failure::new(503, "ServiceUnavailable", "Service CIDR exhausted"))
}

/// Whether an explicit ClusterIP is allocatable for the Service identity.
fn allocatable_cluster_ip(ip: Ipv4Addr, kubernetes_service: bool) -> bool {
    if ip == KUBERNETES_SERVICE_ADDR {
        return kubernetes_service;
    }
    (SERVICE_IPV4_BASE + 2..SERVICE_IPV4_BASE + 65535).contains(&u32::from(ip))
}

/// Validate an explicitly requested ClusterIP against range and usage.
///
/// # Errors
/// Returns a validation failure for an invalid, out-of-range or allocated address.
fn requested_cluster_ip(
    requested: &str,
    used: &BTreeSet<Ipv4Addr>,
    kubernetes_service: bool,
) -> Result<String> {
    let ip = requested
        .parse::<Ipv4Addr>()
        .map_err(|err| invalid(&format!("invalid ClusterIP: {err}")))?;
    if !allocatable_cluster_ip(ip, kubernetes_service) {
        return Err(invalid("ClusterIP outside allocatable 10.43.0.0/16 range"));
    }
    if used.contains(&ip) {
        return Err(invalid("ClusterIP already allocated"));
    }
    Ok(requested.to_owned())
}

fn default_kubernetes_service(value: &Value) -> bool {
    let metadata = value.get("metadata");
    metadata
        .and_then(|m| m.get("namespace"))
        .and_then(Value::as_str)
        == Some("default")
        && metadata.and_then(|m| m.get("name")).and_then(Value::as_str) == Some("kubernetes")
}

/// Resolve the requested, headless or automatic ClusterIP choice.
///
/// # Errors
/// Returns a validation or exhaustion failure from the chosen allocator.
fn select_cluster_ip(
    spec: &Value,
    used: &BTreeSet<Ipv4Addr>,
    kubernetes_service: bool,
) -> Result<String> {
    let requested = spec.get("clusterIP").and_then(Value::as_str).unwrap_or("");
    match requested {
        "None" => Ok("None".to_owned()),
        "" => next_cluster_ip(used),
        _ => requested_cluster_ip(requested, used, kubernetes_service),
    }
}

/// Write the chosen ClusterIP fields after checking an explicit clusterIPs list.
///
/// # Errors
/// Returns a validation failure when clusterIPs disagrees or the spec is not an object.
fn fill_cluster_ip(spec: &mut Value, selected: &str) -> Result<()> {
    let mismatch = spec
        .get("clusterIPs")
        .and_then(Value::as_array)
        .is_some_and(|value| value != &vec![json!(selected)]);
    if mismatch {
        return Err(invalid("clusterIPs must match clusterIP"));
    }
    let object = spec
        .as_object_mut()
        .ok_or_else(|| invalid("Service spec must be an object"))?;
    object.insert("clusterIP".into(), json!(selected));
    object.insert("clusterIPs".into(), json!([selected]));
    object.insert("ipFamilies".into(), json!(["IPv4"]));
    object.insert("ipFamilyPolicy".into(), json!("SingleStack"));
    Ok(())
}

/// Validate family policy and allocate the ClusterIP fields together.
///
/// # Errors
/// Returns a validation or exhaustion failure from validation or selection.
fn allocate_cluster_ip(
    spec: &mut Value,
    used: &BTreeSet<Ipv4Addr>,
    kubernetes_service: bool,
) -> Result<()> {
    validate_family(spec)?;
    let selected = select_cluster_ip(spec, used, kubernetes_service)?;
    fill_cluster_ip(spec, &selected)
}

/// Build the empty allocation plan for an ExternalName Service.
///
/// # Errors
/// Returns a validation failure when ExternalName requests a ClusterIP.
fn external_name_plan(spec: &Value) -> Result<Reservation> {
    let has_ip = spec
        .get("clusterIP")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.is_empty());
    let has_ips = spec
        .get("clusterIPs")
        .and_then(Value::as_array)
        .is_some_and(|value| !value.is_empty());
    if has_ip || has_ips {
        return Err(invalid("ExternalName cannot allocate a ClusterIP"));
    }
    Ok(Reservation::default())
}

fn reservation_for_spec(spec: &Value, node_ports: Vec<u16>) -> Reservation {
    let cluster_ip = spec
        .get("clusterIP")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && *value != "None")
        .map(str::to_owned);
    Reservation {
        cluster_ip,
        node_ports,
    }
}

/// Allocate NodePorts only for a NodePort Service kind.
///
/// # Errors
/// Returns a validation failure from node port allocation.
fn node_ports_for(spec: &mut Value, node_port: bool, used: &mut BTreeSet<u16>) -> Result<Vec<u16>> {
    if node_port {
        node_ports(spec, None, used)
    } else {
        Ok(Vec::new())
    }
}

/// Plan ClusterIP and NodePort allocation for a new Service.
///
/// # Errors
/// Returns a validation or exhaustion failure from allocation.
///
/// # Panics
/// Panics only if a normalized Service spec fails an internal object invariant.
fn plan_create(
    spec: &mut Value,
    used_ips: &BTreeSet<Ipv4Addr>,
    used_ports: &mut BTreeSet<u16>,
    kubernetes_service: bool,
) -> Result<Reservation> {
    if service_kind(spec) == "ExternalName" {
        return external_name_plan(spec);
    }
    let node_port = matches!(service_kind(spec), "NodePort" | "LoadBalancer");
    allocate_cluster_ip(spec, used_ips, kubernetes_service)?;
    let ports = node_ports_for(spec, node_port, used_ports)?;
    Ok(reservation_for_spec(spec, ports))
}

/// Preserve immutable IP fields on updates and reject changed values.
///
/// # Errors
/// Returns a validation failure when a requested immutable field differs.
///
/// # Panics
/// Panics only if the normalized Service spec is not a JSON object.
fn preserve_fields(spec: &mut Value, old_spec: &Value) -> Result<()> {
    let object = spec
        .as_object_mut()
        .expect("normalized Service spec object");
    for field in ["clusterIP", "clusterIPs", "ipFamilies", "ipFamilyPolicy"] {
        let old_value = old_spec.get(field).cloned().unwrap_or(Value::Null);
        if object.get(field).is_none_or(Value::is_null) {
            object.insert(field.to_owned(), old_value.clone());
        }
        if object.get(field) != Some(&old_value) {
            return Err(invalid("Service IP allocation is immutable"));
        }
    }
    Ok(())
}

/// Remove nodePort from each spec port when the Service type no longer allocates them.
pub(crate) fn strip_node_ports(spec: &mut Value) {
    if let Some(ports) = spec.get_mut("ports").and_then(Value::as_array_mut) {
        for port in ports {
            if let Some(object) = port.as_object_mut() {
                object.remove("nodePort");
            }
        }
    }
}

/// Strip nodePort fields when an update moves a node-port Service to ClusterIP.
pub(crate) fn normalize_transition(value: &mut Value, old: Option<&Value>) {
    let old_kind = old
        .and_then(|object| object.pointer("/spec/type"))
        .and_then(Value::as_str);
    if !matches!(old_kind, Some("NodePort" | "LoadBalancer")) {
        return;
    }
    let new_kind = value
        .pointer("/spec/type")
        .and_then(Value::as_str)
        .unwrap_or("ClusterIP");
    if new_kind != "ClusterIP" {
        return;
    }
    if let Some(spec) = value.get_mut("spec") {
        strip_node_ports(spec);
    }
}

/// Finish an update whose target type is ExternalName.
///
/// # Errors
/// Returns a validation failure when an ExternalName update changes IP fields.
fn external_update(spec: &mut Value, old_spec: &Value, old_external: bool) -> Result<Reservation> {
    if old_external {
        preserve_fields(spec, old_spec)?;
    } else {
        if let Some(object) = spec.as_object_mut() {
            for field in ["clusterIP", "clusterIPs", "ipFamilies", "ipFamilyPolicy"] {
                object.remove(field);
            }
        }
        strip_node_ports(spec);
    }
    Ok(Reservation::default())
}

/// Preserve an existing IP allocation or allocate one for an ExternalName update.
///
/// # Errors
/// Returns a validation or exhaustion failure from the selected IP path.
fn prepare_allocatable_update(
    spec: &mut Value,
    old_spec: &Value,
    old_external: bool,
    used_ips: &BTreeSet<Ipv4Addr>,
    kubernetes_service: bool,
) -> Result<()> {
    if old_external {
        allocate_cluster_ip(spec, used_ips, kubernetes_service)
    } else {
        preserve_fields(spec, old_spec)
    }
}

/// Plan allocation for an existing Service update, including type transitions.
///
/// # Errors
/// Returns a validation failure from immutability or node port checks.
fn plan_update(
    spec: &mut Value,
    old_spec: &Value,
    used_ips: &BTreeSet<Ipv4Addr>,
    used_ports: &mut BTreeSet<u16>,
    kubernetes_service: bool,
) -> Result<Reservation> {
    let old_external = service_kind(old_spec) == "ExternalName";
    if service_kind(spec) == "ExternalName" {
        return external_update(spec, old_spec, old_external);
    }
    prepare_allocatable_update(spec, old_spec, old_external, used_ips, kubernetes_service)?;
    let ports = if matches!(service_kind(spec), "NodePort" | "LoadBalancer") {
        let previous = (!old_external).then_some(old_spec);
        node_ports(spec, previous, used_ports)?
    } else {
        strip_node_ports(spec);
        Vec::new()
    };
    Ok(reservation_for_spec(spec, ports))
}

/// Dispatch allocation planning for a new or updated Service.
///
/// # Errors
/// Returns a validation failure from the selected planner.
fn plan(
    spec: &mut Value,
    old: Option<&Value>,
    used_ips: &BTreeSet<Ipv4Addr>,
    used_ports: &mut BTreeSet<u16>,
    kubernetes_service: bool,
) -> Result<Reservation> {
    match old {
        Some(old) => {
            let old_spec = old
                .get("spec")
                .ok_or_else(|| invalid("stored Service spec is missing"))?;
            plan_update(spec, old_spec, used_ips, used_ports, kubernetes_service)
        }
        None => plan_create(spec, used_ips, used_ports, kubernetes_service),
    }
}

/// Reserve and assign unique Service ClusterIPs and NodePorts with bounded CAS retry.
///
/// # Errors
/// Returns validation, exhausted-retry or storage failures.
fn service_uid(value: &Value) -> String {
    value
        .get("metadata")
        .and_then(|metadata| metadata.get("uid"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned()
}

struct ServiceSnapshot {
    saved: Option<StoredObject>,
    ledger: Ledger,
    used_ips: BTreeSet<Ipv4Addr>,
    used_ports: BTreeSet<u16>,
}

/// # Errors
/// Returns storage, decode, or corrupt ledger errors while reading Service allocations.
async fn load_service_snapshot(store: &Arc<dyn Storage>, uid: &str) -> Result<ServiceSnapshot> {
    let (saved, ledger) = load_ledger(store).await?;
    let (mut used_ips, mut used_ports) = published(store, uid).await?;
    let (ledger_ips, ledger_ports) = ledger_reservations(&ledger, uid)?;
    used_ips.extend(ledger_ips);
    used_ports.extend(ledger_ports);
    Ok(ServiceSnapshot {
        saved,
        ledger,
        used_ips,
        used_ports,
    })
}

/// # Errors
/// Returns storage errors when updating the Service allocation ledger.
async fn commit_reservation(
    store: &Arc<dyn Storage>,
    mut snap: ServiceSnapshot,
    uid: &str,
    reservation: Reservation,
) -> Result<bool> {
    if snap.ledger.reservations.get(uid) == Some(&reservation) {
        return Ok(true);
    }
    snap.ledger.reservations.insert(uid.to_owned(), reservation);
    write_ledger(store, snap.saved, ledger_stored(&snap.ledger)).await
}

/// # Errors
/// Returns validation, storage, or serialization errors when reserving a Service plan.
async fn try_assign_once(
    store: &Arc<dyn Storage>,
    value: &mut Value,
    old: Option<&Value>,
    uid: &str,
) -> Result<bool> {
    let mut snap = load_service_snapshot(store, uid).await?;
    let kubernetes_service = default_kubernetes_service(value);
    let mut candidate = value.clone();
    let spec = candidate
        .get_mut("spec")
        .ok_or_else(|| invalid("Service spec must be an object"))?;
    let reservation = plan(
        spec,
        old,
        &snap.used_ips,
        &mut snap.used_ports,
        kubernetes_service,
    )?;
    if !commit_reservation(store, snap, uid, reservation).await? {
        return Ok(false);
    }
    *value = candidate;
    Ok(true)
}

/// # Errors
/// Returns validation or storage errors for a non-persisting Service dry run.
pub(crate) async fn validate_dry_run(
    store: &Arc<dyn Storage>,
    value: &mut Value,
    old: Option<&Value>,
) -> Result<()> {
    let uid = service_uid(value);
    let mut snap = load_service_snapshot(store, &uid).await?;
    let kubernetes_service = default_kubernetes_service(value);
    let mut candidate = value.clone();
    let spec = candidate
        .get_mut("spec")
        .ok_or_else(|| invalid("Service spec must be an object"))?;
    let _reservation = plan(
        spec,
        old,
        &snap.used_ips,
        &mut snap.used_ports,
        kubernetes_service,
    )?;
    *value = candidate;
    Ok(())
}

/// # Errors
/// Returns validation, exhausted-retry or storage failures.
pub(crate) async fn assign(
    store: &Arc<dyn Storage>,
    value: &mut Value,
    old: Option<&Value>,
) -> Result<()> {
    let uid = service_uid(value);
    for _ in 0..ALLOCATION_RETRIES {
        if try_assign_once(store, value, old, &uid).await? {
            return Ok(());
        }
    }
    Err(Failure::new(
        409,
        "Conflict",
        "Service allocation contended; retry",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Release four Service reservations concurrently through ledger CAS retries.
    ///
    /// # Panics
    ///
    /// Panics when the in-memory registry, ledger creation or release fails.
    #[tokio::test]
    async fn concurrent_reservation_releases_retry_ledger_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let store: Arc<dyn Storage> = Arc::new(
            h3s_storage::SqliteStore::open(dir.path().join("registry.db"))
                .await
                .unwrap(),
        );
        let mut ledger = Ledger::default();
        for uid in ["a", "b", "c", "d"] {
            ledger.reservations.insert(
                uid.into(),
                Reservation {
                    cluster_ip: Some("10.43.0.2".into()),
                    node_ports: vec![30000],
                },
            );
        }
        store.create(ledger_stored(&ledger)).await.unwrap();
        let (a, b, c, d) = tokio::join!(
            release_reservation(&store, "a"),
            release_reservation(&store, "b"),
            release_reservation(&store, "c"),
            release_reservation(&store, "d"),
        );
        assert!(a.is_ok() && b.is_ok() && c.is_ok() && d.is_ok());
        let (_, ledger) = load_ledger(&store).await.unwrap();
        assert!(ledger.reservations.is_empty());
    }

    /// # Panics
    ///
    /// Panics when the fixture ledger cannot be reserved or read.
    #[test]
    fn ledger_reservations_collects_other_owners_ips_and_ports() {
        let mut ledger = Ledger::default();
        ledger.reservations.insert(
            "keep".into(),
            Reservation {
                cluster_ip: Some("10.43.0.2".into()),
                node_ports: vec![30000],
            },
        );
        ledger.reservations.insert(
            "skip".into(),
            Reservation {
                cluster_ip: Some("10.43.0.3".into()),
                node_ports: vec![30001],
            },
        );
        ledger.reservations.insert(
            "headless".into(),
            Reservation {
                cluster_ip: None,
                node_ports: Vec::new(),
            },
        );
        let (ips, ports) = ledger_reservations(&ledger, "skip").unwrap();
        assert_eq!(ips, BTreeSet::from([Ipv4Addr::new(10, 43, 0, 2)]));
        assert_eq!(ports, BTreeSet::from([30000]));
    }

    /// # Panics
    ///
    /// Panics when the in-memory registry or ledger setup fails.
    #[tokio::test]
    async fn release_only_removes_nonempty_service_reservations() {
        let store: Arc<dyn Storage> =
            Arc::new(h3s_storage::SqliteStore::open(":memory:").await.unwrap());
        let mut ledger = Ledger::default();
        ledger
            .reservations
            .insert("owned".into(), Reservation::default());
        ledger
            .reservations
            .insert(String::new(), Reservation::default());
        store.create(ledger_stored(&ledger)).await.unwrap();
        release(&store, "ConfigMap", "owned").await.unwrap();
        let (_, snapshot) = load_ledger(&store).await.unwrap();
        assert_eq!(snapshot.reservations.len(), 2);
        release(&store, "Service", "").await.unwrap();
        let (_, snapshot) = load_ledger(&store).await.unwrap();
        assert_eq!(snapshot.reservations.len(), 2);
        release(&store, "Service", "owned").await.unwrap();
        let (_, snapshot) = load_ledger(&store).await.unwrap();
        assert!(!snapshot.reservations.contains_key("owned"));
        assert!(snapshot.reservations.contains_key(""));
    }

    /// # Panics
    ///
    /// Panics when the fixture Service family policy does not match expectations.
    #[test]
    fn validate_family_accepts_only_ipv4_singlestack() {
        let valid = json!({"ipFamilyPolicy":"SingleStack","ipFamilies":["IPv4"]});
        assert!(validate_family(&valid).is_ok());
        for spec in [
            json!({"ipFamilyPolicy":"PreferDualStack","ipFamilies":["IPv4"]}),
            json!({"ipFamilyPolicy":"SingleStack","ipFamilies":["IPv6"]}),
        ] {
            assert!(validate_family(&spec).is_err(), "{spec}");
        }
    }

    /// # Panics
    ///
    /// Panics when filling or rejecting ClusterIP fields behaves unexpectedly.
    #[test]
    fn fill_cluster_ip_checks_existing_cluster_ips_and_writes_matching_fields() {
        let mut mismatched = json!({"clusterIPs":["10.43.0.9"]});
        assert!(fill_cluster_ip(&mut mismatched, "10.43.0.2").is_err());
        let mut matching = json!({"clusterIPs":["10.43.0.2"]});
        fill_cluster_ip(&mut matching, "10.43.0.2").unwrap();
        assert_eq!(
            matching.get("clusterIP").and_then(Value::as_str),
            Some("10.43.0.2")
        );
        assert_eq!(matching.get("clusterIPs"), Some(&json!(["10.43.0.2"])));
        let mut absent = json!({});
        assert!(fill_cluster_ip(&mut absent, "10.43.0.2").is_ok());
    }

    /// # Panics
    ///
    /// Panics when ExternalName planning handles ClusterIP fields unexpectedly.
    #[test]
    fn external_name_plan_accepts_absent_ip_and_rejects_requested_ips() {
        assert!(external_name_plan(&json!({})).is_ok());
        assert!(external_name_plan(&json!({"clusterIP":"10.43.0.9"})).is_err());
        assert!(external_name_plan(&json!({"clusterIPs":["10.43.0.9"]})).is_err());
    }

    /// # Panics
    ///
    /// Panics when reservation filtering or NodePort capture differs from expectations.
    #[test]
    fn reservation_for_spec_filters_headless_and_empty_ips_and_keeps_ports() {
        let spec = json!({"clusterIP":"10.43.0.2"});
        assert_eq!(
            reservation_for_spec(&spec, vec![30000]),
            Reservation {
                cluster_ip: Some("10.43.0.2".into()),
                node_ports: vec![30000],
            }
        );
        for value in ["", "None"] {
            let spec = json!({"clusterIP": value});
            assert_eq!(reservation_for_spec(&spec, vec![]), Reservation::default());
        }
        let no_ip = json!({});
        assert_eq!(
            reservation_for_spec(&no_ip, vec![30001]),
            Reservation {
                cluster_ip: None,
                node_ports: vec![30001],
            }
        );
    }

    /// # Panics
    /// Panics if published IP/port tracking or uid exclusion differs.
    #[tokio::test]
    async fn published_tracks_other_service_ips_and_node_ports() {
        let sql = h3s_storage::SqliteStore::open(":memory:").await;
        assert!(sql.is_ok(), "sqlite");
        let Ok(sql) = sql else { return };
        let store: Arc<dyn Storage> = Arc::new(sql);
        let doc1 = json!({"metadata": {"uid": "u1"}, "spec": {"clusterIP": "10.43.0.10", "ports": [{"port": 80, "nodePort": 30010}]}});
        let doc2 = json!({"metadata": {"uid": "u2"}, "spec": {"clusterIP": "10.43.0.11", "ports": [{"port": 80, "nodePort": 30011}]}});
        for (p, doc) in [
            ("/registry/services/default/s1", &doc1),
            ("/registry/services/default/s2", &doc2),
        ] {
            if let Ok(k) = crate::key(p.into()) {
                if let Ok(rec) = crate::stored(k, doc) {
                    assert!(store.create(rec).await.is_ok(), "seed {p}");
                }
            }
        }
        let res = published(&store, "u1").await;
        assert!(res.is_ok(), "published ok");
        let Ok((ips, ports)) = res else { return };
        let (ip1, ip2) = (
            "10.43.0.10".parse::<Ipv4Addr>(),
            "10.43.0.11".parse::<Ipv4Addr>(),
        );
        assert!(
            matches!(ip1, Ok(ref ip) if !ips.contains(ip)),
            "excludes own ip"
        );
        assert!(
            matches!(ip2, Ok(ref ip) if ips.contains(ip)),
            "includes other ip"
        );
        assert!(!ports.contains(&30010), "excludes own nodePort");
        assert!(ports.contains(&30011), "includes other nodePort");
    }

    /// # Panics
    /// Panics if previous nodePort lookup or immutability check differs.
    #[test]
    fn previous_and_select_node_port_enforce_immutability() {
        let port = json!({"port": 80, "protocol": "TCP", "nodePort": 30020});
        let prev = json!({"ports": [{"port": 80, "protocol": "TCP", "nodePort": 30020}]});
        assert_eq!(
            previous_node_port(Some(&prev), &port),
            Some(30020),
            "finds previous"
        );
        assert_eq!(
            select_node_port(&port, Some(30020), &BTreeSet::new()).ok(),
            Some(30020),
            "same ok"
        );
        assert!(
            select_node_port(&port, Some(30021), &BTreeSet::new()).is_err(),
            "changed rejected"
        );
    }

    /// # Panics
    /// Panics if automatic allocation picks `10.43.0.10` or rejects explicit DNS ClusterIP.
    #[test]
    fn next_cluster_ip_skips_reserved_dns_ip_while_explicit_succeeds() {
        let mut used = BTreeSet::new();
        for offset in 2..=9 {
            used.insert(Ipv4Addr::from(SERVICE_IPV4_BASE + offset));
        }
        assert_eq!(next_cluster_ip(&used).ok(), Some("10.43.0.11".to_owned()));
        assert_eq!(
            next_cluster_ip(&BTreeSet::new()).ok(),
            Some("10.43.0.2".to_owned())
        );
        assert_eq!(
            select_cluster_ip(&json!({"clusterIP": "10.43.0.10"}), &used, false).ok(),
            Some("10.43.0.10".to_owned())
        );
        used.insert(RESERVED_CLUSTER_DNS_IP);
        assert!(select_cluster_ip(&json!({"clusterIP": "10.43.0.10"}), &used, false).is_err());
    }

    /// # Panics
    /// Panics if the API server address allowlist or identity fails.
    #[test]
    fn kubernetes_service_ip_requires_default_kubernetes_identity() {
        let used = BTreeSet::new();
        let spec = json!({"clusterIP": "10.43.0.1"});
        assert_eq!(
            select_cluster_ip(&spec, &used, true).ok(),
            Some("10.43.0.1".to_owned())
        );
        assert!(select_cluster_ip(&spec, &used, false).is_err());
        let taken = BTreeSet::from([KUBERNETES_SERVICE_ADDR]);
        assert!(select_cluster_ip(&spec, &taken, true).is_err());
        assert!(default_kubernetes_service(
            &json!({"metadata":{"namespace":"default","name":"kubernetes"}})
        ));
        assert!(!default_kubernetes_service(
            &json!({"metadata":{"namespace":"default","name":"other"}})
        ));
        assert!(!default_kubernetes_service(
            &json!({"metadata":{"namespace":"kube-system","name":"kubernetes"}})
        ));
        assert!(!default_kubernetes_service(
            &json!({"metadata":{"namespace":"team-a","name":"kubernetes"}})
        ));
    }
}
