//! Service-selected Pod addresses, grouped by IP family and resolved port set.
//! API-only reconciliation; a complete bounded snapshot precedes every write.
use super::*;
use futures_util::StreamExt;
use k8s_openapi::api::{
    core::v1::{Endpoints, Service},
    discovery::v1::EndpointSlice,
};
use kube::runtime::{watcher, WatchStreamExt};
use sha2::{Digest, Sha256};
type PodHealth = (bool, bool);
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

pub const ENDPOINT_CONTROLLER_ID: &str = "system:h3s:endpointslice-controller";
const MANAGER: &str = "endpointslice-controller.k8s.io";
const MIRROR_MANAGER: &str = "endpointslice-mirroring-controller.k8s.io";
const MANAGED_BY: &str = "endpointslice.kubernetes.io/managed-by";
const SERVICE_NAME: &str = "kubernetes.io/service-name";
const SLICE_SIZE: usize = 100;
type SliceGroup = (Vec<Value>, Vec<Value>);
type EndpointGroups = BTreeMap<String, SliceGroup>;
type SliceSeed = (String, SliceGroup);
type GcRef<'a> = (&'a str, &'a Value);
type SliceNames<'a> = BTreeSet<&'a str>;
type FamilyNames = Vec<&'static str>;

fn log_controller_error(message: String) -> String {
    eprintln!("{message}");
    message
}

/// # Errors
async fn reconcile_all_services(client: &Client) -> Result<(), Error> {
    let services = Api::<Service>::all(client.clone())
        .list(&ListParams::default())
        .await?;
    for service in services.items {
        let Some(namespace) = service.namespace() else {
            continue;
        };
        if let Err(error) = endpoints_once(client.clone(), &namespace, &service.name_any()).await {
            let _ = log_controller_error(format!("EndpointSlice controller: {error}"));
        }
    }
    Ok(())
}
/// # Errors
/// Returns API listing failures for Endpoints objects.
async fn reconcile_all_endpoints(client: &Client) -> Result<(), Error> {
    let endpoints = Api::<Endpoints>::all(client.clone())
        .list(&ListParams::default())
        .await?;
    for endpoints in endpoints.items {
        let Some(namespace) = endpoints.namespace() else {
            continue;
        };
        if let Err(error) =
            mirror_endpoints_once(client.clone(), &namespace, &endpoints.name_any()).await
        {
            let _ = log_controller_error(format!("EndpointSlice mirroring: {error}"));
        }
    }
    Ok(())
}
async fn report_gc(client: &Client) {
    let error =
        match tokio::time::timeout(Duration::from_secs(60), endpoint_gc_once(client.clone())).await
        {
            Ok(Ok(_)) => return,
            Err(error) => format!("EndpointSlice cleanup timed out: {error}"),
            Ok(Err(error)) => format!("EndpointSlice cleanup: {}", failure(&error)),
        };
    let _ = log_controller_error(error);
}
/// # Errors
pub async fn run_endpoint_controller(client: Client) -> Result<(), Error> {
    macro_rules! watch {
        ($kind:ty) => {
            Box::pin(
                watcher(
                    Api::<$kind>::all(client.clone()),
                    watcher::Config::default(),
                )
                .default_backoff(),
            )
        };
    }
    let mut services = watch!(Service);
    let mut slices = watch!(EndpointSlice);
    let mut pods = watch!(Pod);
    let mut endpoints = watch!(Endpoints);
    let mut tick = tokio::time::interval(Duration::from_secs(45));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = services.next() => {}
            _ = slices.next() => {}
            _ = pods.next() => {}
            _ = endpoints.next() => {}
            _ = tick.tick() => {}
        }
        if let Err(error) = reconcile_all_services(&client).await {
            let _ = log_controller_error(format!("EndpointSlice controller: {error}"));
        }
        if let Err(error) = reconcile_all_endpoints(&client).await {
            let _ = log_controller_error(format!("EndpointSlice mirroring: {error}"));
        }
        report_gc(&client).await;
    }
}

fn managed(slice: &Value) -> bool {
    slice["metadata"]["labels"][MANAGED_BY] == MANAGER
}
fn ours(slice: &Value, service: &Value) -> bool {
    managed(slice)
        && values(&slice["metadata"]["ownerReferences"]).count() == 1
        && owned(slice, service)
}
/// # Errors
async fn unchanged(api: &Api<Service>, old: &Value) -> Result<bool, Error> {
    let (_, name, uid) = identity(old)?;
    Ok(api.get_opt(name).await?.is_some_and(|s| {
        s.uid().as_deref() == Some(uid)
            && s.metadata.deletion_timestamp.is_none()
            && s.resource_version().as_deref() == old["metadata"]["resourceVersion"].as_str()
    }))
}
/// # Errors
async fn live_service(client: &Client, namespace: &str, name: &str) -> Result<MaybeValue, Error> {
    let services = Api::<Service>::namespaced(client.clone(), namespace);
    let Some(service) = services.get_opt(name).await? else {
        return Ok(None);
    };
    let service = serde_json::to_value(service)?;
    if !service["metadata"]["deletionTimestamp"].is_null() {
        return Ok(None);
    }
    Ok(Some(service))
}
fn merge_slice(existing: &Value, desired: &Value) -> Value {
    let mut next = existing.clone();
    for field in ["addressType", "endpoints", "ports"] {
        if let (Some(map), Some(value)) = (next.as_object_mut(), desired.get(field)) {
            map.insert(field.to_owned(), value.clone());
        }
    }
    for label in [MANAGED_BY, SERVICE_NAME] {
        if let (Some(map), Some(value)) = (
            next.pointer_mut("/metadata/labels")
                .and_then(Value::as_object_mut),
            desired
                .pointer("/metadata/labels")
                .and_then(|labels| labels.get(label)),
        ) {
            map.insert(label.to_owned(), value.clone());
        }
    }
    next
}
/// # Errors
async fn create_slice(
    services: &Api<Service>,
    slices_api: &Api<EndpointSlice>,
    service: &Value,
    desired: &Value,
) -> Result<bool, Error> {
    if !unchanged(services, service).await? {
        return Ok(false);
    }
    let slice: EndpointSlice = serde_json::from_value(desired.clone())?;
    // An ambiguous/create-conflict response ends this cycle. A new LIST
    // resolves it before retry, instead of guessing ownership or counts.
    slices_api.create(&PostParams::default(), &slice).await?;
    Ok(true)
}
/// # Errors
async fn replace_slice_if_changed(
    services: &Api<Service>,
    slices_api: &Api<EndpointSlice>,
    service: &Value,
    next: Value,
    existing: &Value,
) -> Result<bool, Error> {
    if next == *existing {
        return Ok(true);
    }
    if !unchanged(services, service).await? {
        return Ok(false);
    }
    replace(slices_api, &next).await?;
    Ok(true)
}
/// # Errors
async fn update_slice(
    services: &Api<Service>,
    slices_api: &Api<EndpointSlice>,
    service: &Value,
    desired: &Value,
    existing: &Value,
) -> Result<bool, Error> {
    if !ours(existing, service) {
        return Err(Error::Invalid(
            "EndpointSlice name is owned by another manager or Service",
        ));
    }
    replace_slice_if_changed(
        services,
        slices_api,
        service,
        merge_slice(existing, desired),
        existing,
    )
    .await
}
/// # Errors
async fn ensure_slice(
    services: &Api<Service>,
    slices_api: &Api<EndpointSlice>,
    service: &Value,
    desired: &Value,
    existing: Option<&Value>,
) -> Result<bool, Error> {
    match existing {
        Some(existing) => update_slice(services, slices_api, service, desired, existing).await,
        None => create_slice(services, slices_api, service, desired).await,
    }
}
fn slice_obsolete(slice: &Value, service: &Value, names: &BTreeSet<&str>, name: &str) -> bool {
    ours(slice, service) && !names.contains(name)
}
/// # Errors
async fn delete_obsolete_slice(
    services: &Api<Service>,
    slices_api: &Api<EndpointSlice>,
    service: &Value,
    slice: &Value,
) -> Result<bool, Error> {
    if !unchanged(services, service).await? {
        return Ok(false);
    }
    delete(slices_api, slice).await?;
    Ok(true)
}
/// # Errors
async fn delete_if_obsolete(
    services: &Api<Service>,
    slices_api: &Api<EndpointSlice>,
    service: &Value,
    slice: &Value,
    names: &BTreeSet<&str>,
) -> Result<bool, Error> {
    let name = text(&slice["metadata"], "name")?;
    if !slice_obsolete(slice, service, names, name) {
        return Ok(true);
    }
    delete_obsolete_slice(services, slices_api, service, slice).await
}
/// # Errors
async fn delete_obsolete(
    services: &Api<Service>,
    slices_api: &Api<EndpointSlice>,
    service: &Value,
    slices: &[Value],
    names: &BTreeSet<&str>,
) -> Result<bool, Error> {
    for slice in slices {
        if !delete_if_obsolete(services, slices_api, service, slice, names).await? {
            return Ok(false);
        }
    }
    Ok(true)
}
/// # Errors
async fn publish_desired(
    services: &Api<Service>,
    slices_api: &Api<EndpointSlice>,
    service: &Value,
    desired: &[Value],
    slices: &[Value],
) -> Result<bool, Error> {
    for value in desired {
        let name = text(&value["metadata"], "name")?;
        let existing = slices
            .iter()
            .find(|slice| slice.at("metadata").at("name") == name);
        if !ensure_slice(services, slices_api, service, value, existing).await? {
            return Ok(false);
        }
    }
    Ok(true)
}
/// # Errors
struct EndpointSnapshot {
    service: Value,
    services: Api<Service>,
    slices_api: Api<EndpointSlice>,
    endpoints_api: Api<Endpoints>,
    pods: Vec<Value>,
    slices: Vec<Value>,
    endpoints: Option<Value>,
}
/// # Errors
async fn load_endpoints(
    client: &Client,
    namespace: &str,
    name: &str,
) -> Result<Option<Value>, Error> {
    let api = Api::<Endpoints>::namespaced(client.clone(), namespace);
    let Some(endpoints) = api.get_opt(name).await? else {
        return Ok(None);
    };
    Ok(Some(serde_json::to_value(endpoints)?))
}
/// # Errors
async fn load_snapshot(
    client: &Client,
    namespace: &str,
    name: &str,
) -> Result<Option<EndpointSnapshot>, Error> {
    let Some(service) = live_service(client, namespace, name).await? else {
        return Ok(None);
    };
    let services = Api::<Service>::namespaced(client.clone(), namespace);
    let pods = list(&Api::<Pod>::namespaced(client.clone(), namespace)).await?;
    let slices_api = Api::<EndpointSlice>::namespaced(client.clone(), namespace);
    let slices = list(&slices_api).await?;
    let endpoints_api = Api::<Endpoints>::namespaced(client.clone(), namespace);
    let endpoints = load_endpoints(client, namespace, name).await?;
    Ok(Some(EndpointSnapshot {
        service,
        services,
        slices_api,
        endpoints_api,
        pods,
        slices,
        endpoints,
    }))
}
fn slice_names(desired: &[Value]) -> SliceNames<'_> {
    desired
        .iter()
        .filter_map(|slice| slice.pointer("/metadata/name").and_then(Value::as_str))
        .collect()
}
/// # Errors
async fn reconcile_snapshot(snapshot: EndpointSnapshot) -> Result<(), Error> {
    let desired_endpoints = plan_endpoints(&snapshot.service, &snapshot.pods)?;
    if !reconcile_endpoints(
        &snapshot.services,
        &snapshot.endpoints_api,
        &snapshot.service,
        desired_endpoints.as_ref(),
        snapshot.endpoints.as_ref(),
    )
    .await?
    {
        return Ok(());
    }
    reconcile_slices(snapshot).await
}
/// # Errors
async fn reconcile_slices(snapshot: EndpointSnapshot) -> Result<(), Error> {
    let desired = plan(&snapshot.service, &snapshot.pods)?;
    let names = slice_names(&desired);
    if !publish_desired(
        &snapshot.services,
        &snapshot.slices_api,
        &snapshot.service,
        &desired,
        &snapshot.slices,
    )
    .await?
    {
        return Ok(());
    }
    delete_obsolete(
        &snapshot.services,
        &snapshot.slices_api,
        &snapshot.service,
        &snapshot.slices,
        &names,
    )
    .await?;
    Ok(())
}
/// Reconciles EndpointSlices for one Service from a complete snapshot.
/// # Errors
/// Returns API, serialization, or ownership validation failures.
pub async fn endpoints_once(client: Client, namespace: &str, name: &str) -> Result<(), Error> {
    let Some(snapshot) = load_snapshot(&client, namespace, name).await? else {
        return Ok(());
    };
    reconcile_snapshot(snapshot).await
}
/// # Errors
fn gc_reference<'a>(slice: &'a Value) -> Result<Option<GcRef<'a>>, Error> {
    if !managed(slice) || values(slice.at("metadata").at("ownerReferences")).count() != 1 {
        return Ok(None);
    }
    let Some(reference) = controller(slice) else {
        return Ok(None);
    };
    if reference["kind"] != "Service" || reference["apiVersion"] != "v1" {
        return Ok(None);
    }
    let (namespace, _, _) = identity(slice)?;
    Ok(Some((namespace, reference)))
}
/// # Errors
async fn delete_orphan_slice(
    client: &Client,
    namespace: &str,
    slice: &Value,
    reference: &Value,
) -> Result<bool, Error> {
    let service = Api::<Service>::namespaced(client.clone(), namespace)
        .get_opt(text(reference, "name")?)
        .await?;
    if service.is_some_and(|service| service.uid().as_deref() == reference["uid"].as_str()) {
        return Ok(false);
    }
    delete(
        &Api::<EndpointSlice>::namespaced(client.clone(), namespace),
        slice,
    )
    .await
}
/// # Errors
async fn delete_orphan_endpoints(
    client: &Client,
    namespace: &str,
    endpoints: &Value,
    reference: &Value,
) -> Result<bool, Error> {
    let service = Api::<Service>::namespaced(client.clone(), namespace)
        .get_opt(text(reference, "name")?)
        .await?;
    let owner_uid = reference.get("uid").and_then(Value::as_str);
    if service.is_some_and(|service| service.uid().as_deref() == owner_uid) {
        return Ok(false);
    }
    delete(
        &Api::<Endpoints>::namespaced(client.clone(), namespace),
        endpoints,
    )
    .await
}
/// # Errors
async fn gc_slices(client: &Client) -> Result<ResourceCount, Error> {
    let slices = list(&Api::<EndpointSlice>::all(client.clone())).await?;
    let mut removed = 0;
    for slice in slices {
        let Some((namespace, reference)) = gc_reference(&slice)? else {
            continue;
        };
        removed += usize::from(delete_orphan_slice(client, namespace, &slice, reference).await?);
    }
    Ok(removed)
}
/// # Errors
async fn gc_mirror_slices(client: &Client) -> Result<ResourceCount, Error> {
    let slices = list(&Api::<EndpointSlice>::all(client.clone())).await?;
    let mut removed = 0;
    for slice in slices {
        let Some((namespace, reference)) = mirror_reference(&slice)? else {
            continue;
        };
        removed += usize::from(delete_orphan_mirror(client, namespace, &slice, reference).await?);
    }
    Ok(removed)
}
/// # Errors
async fn gc_endpoints(client: &Client) -> Result<ResourceCount, Error> {
    let endpoints = list(&Api::<Endpoints>::all(client.clone())).await?;
    let mut removed = 0;
    for object in endpoints {
        let Some((namespace, reference)) = gc_reference(&object)? else {
            continue;
        };
        removed +=
            usize::from(delete_orphan_endpoints(client, namespace, &object, reference).await?);
    }
    Ok(removed)
}
/// # Errors
pub async fn endpoint_gc_once(client: Client) -> Result<ResourceCount, Error> {
    let slices = gc_slices(&client).await?;
    let endpoints = gc_endpoints(&client).await?;
    let mirrors = gc_mirror_slices(&client).await?;
    Ok(slices + endpoints + mirrors)
}

fn mirroring(slice: &Value) -> bool {
    slice
        .at("metadata")
        .at("labels")
        .get(MANAGED_BY)
        .and_then(Value::as_str)
        == Some(MIRROR_MANAGER)
}
fn mirror_owned(slice: &Value, name: &str, uid: Option<&str>) -> bool {
    mirroring(slice)
        && slice
            .at("metadata")
            .at("labels")
            .get(SERVICE_NAME)
            .and_then(Value::as_str)
            == Some(name)
        && values(slice.at("metadata").at("ownerReferences")).count() == 1
        && controller(slice).is_some_and(|reference| {
            reference.at("kind") == "Endpoints"
                && reference.at("name") == name
                && uid.is_none_or(|value| reference.at("uid") == value)
        })
}
/// # Errors
async fn mirror_skipped(client: &Client, namespace: &str, name: &str) -> Result<bool, Error> {
    if namespace == "default" && name == "kubernetes" {
        return Ok(true);
    }
    let service = Api::<Service>::namespaced(client.clone(), namespace)
        .get_opt(name)
        .await?;
    let Some(service) = service else {
        return Ok(false);
    };
    let value = serde_json::to_value(service)?;
    Ok(value
        .at("spec")
        .at("selector")
        .as_object()
        .is_some_and(|selector| !selector.is_empty()))
}
fn mirror_ports(subset: &Value) -> Value {
    Value::Array(
        values(subset.at("ports"))
            .map(|port| {
                let mut item = json!({
                    "port": port.at("port").clone(),
                    "protocol": port.at("protocol").as_str().unwrap_or("TCP"),
                });
                for field in ["name", "appProtocol"] {
                    if let Some(value) = port.get(field).filter(|value| !value.is_null()) {
                        if let Some(map) = item.as_object_mut() {
                            map.insert(field.to_owned(), value.clone());
                        }
                    }
                }
                item
            })
            .collect(),
    )
}
fn mirror_family(subset: &Value) -> &'static str {
    values(subset.at("addresses"))
        .chain(values(subset.at("notReadyAddresses")))
        .filter_map(|address| address.at("ip").as_str()?.parse::<IpAddr>().ok())
        .map(|ip| if ip.is_ipv6() { "IPv6" } else { "IPv4" })
        .next()
        .unwrap_or("IPv4")
}
fn mirror_endpoint(address: &Value, ready: bool) -> Value {
    let mut endpoint = json!({
        "addresses": [address.at("ip").clone()],
        "conditions": {"ready": ready}
    });
    for field in ["hostname", "nodeName", "targetRef"] {
        if let Some(value) = address.get(field).filter(|value| !value.is_null()) {
            if let Some(map) = endpoint.as_object_mut() {
                map.insert(field.to_owned(), value.clone());
            }
        }
    }
    endpoint
}
/// # Errors
fn mirror_slice(
    endpoints: &Value,
    subset: &Value,
    index: usize,
    total: usize,
) -> Result<Value, Error> {
    let (namespace, name, _) = identity(endpoints)?;
    let slice_name = if total <= 1 {
        name.to_owned()
    } else {
        format!("{}-{index}", name.trim_end_matches('-'))
    };
    let mut items: Vec<Value> = values(subset.at("addresses"))
        .map(|address| mirror_endpoint(address, true))
        .collect();
    items.extend(
        values(subset.at("notReadyAddresses")).map(|address| mirror_endpoint(address, false)),
    );
    Ok(json!({
        "apiVersion":"discovery.k8s.io/v1","kind":"EndpointSlice",
        "metadata":{
            "namespace":namespace,"name":slice_name,
            "labels":{SERVICE_NAME:name,MANAGED_BY:MIRROR_MANAGER},
            "ownerReferences":[owner(endpoints)]
        },
        "addressType":mirror_family(subset),"ports":mirror_ports(subset),"endpoints":items
    }))
}
/// # Errors
fn mirror_plan(endpoints: &Value) -> Result<ValueList, Error> {
    let subsets: Vec<&Value> = values(endpoints.at("subsets")).collect();
    let total = subsets.len().max(1);
    if subsets.is_empty() {
        let empty = json!({});
        return Ok(vec![mirror_slice(endpoints, &empty, 0, 1)?]);
    }
    subsets
        .iter()
        .enumerate()
        .map(|(index, subset)| mirror_slice(endpoints, subset, index, total))
        .collect()
}
/// # Errors
async fn publish_mirrors(
    slices_api: &Api<EndpointSlice>,
    existing: &[Value],
    desired: &[Value],
    name: &str,
    uid: Option<&str>,
) -> Result<(), Error> {
    for desired_slice in desired {
        publish_mirror(slices_api, existing, desired_slice, name, uid).await?;
    }
    Ok(())
}
/// # Errors
async fn publish_mirror(
    slices_api: &Api<EndpointSlice>,
    existing: &[Value],
    desired: &Value,
    name: &str,
    uid: Option<&str>,
) -> Result<(), Error> {
    let slice_name = text(desired.at("metadata"), "name")?;
    let current = existing
        .iter()
        .find(|slice| slice.at("metadata").at("name") == slice_name);
    match current {
        Some(current) => update_mirror(slices_api, current, desired, name, uid).await,
        None => create_mirror(slices_api, desired).await,
    }
}
/// # Errors
async fn create_mirror(slices_api: &Api<EndpointSlice>, desired: &Value) -> Result<(), Error> {
    let slice: EndpointSlice = serde_json::from_value(desired.clone())?;
    slices_api.create(&PostParams::default(), &slice).await?;
    Ok(())
}
/// # Errors
async fn update_mirror(
    slices_api: &Api<EndpointSlice>,
    current: &Value,
    desired: &Value,
    name: &str,
    uid: Option<&str>,
) -> Result<(), Error> {
    if !mirror_owned(current, name, uid) {
        return Err(Error::Invalid(
            "EndpointSlice name is owned by another manager or Endpoints",
        ));
    }
    let next = merge_slice(current, desired);
    if next != *current {
        replace(slices_api, &next).await?;
    }
    Ok(())
}
/// # Errors
async fn mirror_delete_obsolete(
    slices_api: &Api<EndpointSlice>,
    existing: &[Value],
    name: &str,
    uid: Option<&str>,
    names: &BTreeSet<&str>,
) -> Result<(), Error> {
    for slice in existing {
        let slice_name = slice.at("metadata").at("name").as_str().unwrap_or("");
        if mirror_owned(slice, name, uid) && !names.contains(slice_name) {
            delete(slices_api, slice).await?;
        }
    }
    Ok(())
}
/// # Errors
async fn mirror_desired(
    client: &Client,
    namespace: &str,
    name: &str,
    endpoints: Option<&Value>,
) -> Result<ValueList, Error> {
    let Some(endpoints) = endpoints else {
        return Ok(Vec::new());
    };
    if mirror_skipped(client, namespace, name).await? {
        return Ok(Vec::new());
    }
    mirror_plan(endpoints)
}
/// # Errors
pub async fn mirror_endpoints_once(
    client: Client,
    namespace: &str,
    name: &str,
) -> Result<(), Error> {
    let endpoints = load_endpoints(&client, namespace, name).await?;
    let desired = mirror_desired(&client, namespace, name, endpoints.as_ref()).await?;
    let uid = endpoints
        .as_ref()
        .and_then(|value| value.pointer("/metadata/uid"))
        .and_then(Value::as_str);
    let slices_api = Api::<EndpointSlice>::namespaced(client, namespace);
    let existing = list(&slices_api).await?;
    let names = slice_names(&desired);
    publish_mirrors(&slices_api, &existing, &desired, name, uid).await?;
    mirror_delete_obsolete(&slices_api, &existing, name, uid, &names).await
}
fn endpoints_owner(slice: &Value) -> Option<&Value> {
    controller(slice)
        .filter(|reference| reference.at("kind") == "Endpoints")
        .filter(|reference| reference.at("apiVersion") == "v1")
}
/// # Errors
fn mirror_reference<'a>(slice: &'a Value) -> Result<Option<GcRef<'a>>, Error> {
    if !mirroring(slice) || values(slice.at("metadata").at("ownerReferences")).count() != 1 {
        return Ok(None);
    }
    let Some(reference) = endpoints_owner(slice) else {
        return Ok(None);
    };
    let (namespace, _, _) = identity(slice)?;
    Ok(Some((namespace, reference)))
}
/// # Errors
async fn delete_orphan_mirror(
    client: &Client,
    namespace: &str,
    slice: &Value,
    reference: &Value,
) -> Result<bool, Error> {
    let name = reference.at("name").as_str().unwrap_or("");
    let live = Api::<Endpoints>::namespaced(client.clone(), namespace)
        .get_opt(name)
        .await?
        .is_some_and(|endpoints| endpoints.uid().as_deref() == reference.at("uid").as_str());
    if live && !mirror_skipped(client, namespace, name).await? {
        return Ok(false);
    }
    delete(
        &Api::<EndpointSlice>::namespaced(client.clone(), namespace),
        slice,
    )
    .await
}

/// # Errors
fn family_token(value: &Value) -> Result<&'static str, Error> {
    match value.as_str() {
        Some("IPv4") => Ok("IPv4"),
        Some("IPv6") => Ok("IPv6"),
        _ => Err(Error::Invalid("invalid Service IP family")),
    }
}
/// # Errors
fn inferred_family(spec: &Value) -> Result<&'static str, Error> {
    match spec["clusterIP"].as_str() {
        Some("None") | None => Ok("IPv4"),
        Some(ip) => {
            let parsed = ip.parse::<IpAddr>().map_err(|error| {
                let _ = error;
                Error::Invalid("invalid Service IP")
            })?;
            Ok(if parsed.is_ipv4() { "IPv4" } else { "IPv6" })
        }
    }
}
/// # Errors
fn families(service: &Value) -> Result<FamilyNames, Error> {
    let mut out = BTreeSet::new();
    for family in values(&service["spec"]["ipFamilies"]) {
        out.insert(family_token(family)?);
    }
    if out.is_empty() {
        out.insert(inferred_family(&service["spec"])?);
    }
    Ok(out.into_iter().collect())
}
fn selected(service: &Value, p: &Value) -> bool {
    p["metadata"]["namespace"] == service["metadata"]["namespace"]
        && service["spec"]["selector"].as_object().is_some_and(|s| {
            !s.is_empty() && s.iter().all(|(k, v)| p["metadata"]["labels"][k] == *v)
        })
        && !matches!(p["status"]["phase"].as_str(), Some("Succeeded" | "Failed"))
        && p["spec"]["nodeName"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
}
/// # Errors
fn port_set(service: &Value, pod: Option<&Value>) -> Result<Vec<Value>, Error> {
    let mut ports = vec![];
    for p in values(&service["spec"]["ports"]) {
        let protocol = p["protocol"].as_str().unwrap_or("TCP");
        if !matches!(protocol, "TCP" | "UDP" | "SCTP") {
            return Err(Error::Invalid("invalid Service port protocol"));
        }
        let target = &p["targetPort"];
        let port = if let Some(name) = target.as_str() {
            if let Some(pod) = pod {
                let Some(port) = values(&pod["spec"]["containers"])
                    .flat_map(|c| values(&c["ports"]))
                    .find(|v| {
                        v["name"] == name && v["protocol"].as_str().unwrap_or("TCP") == protocol
                    })
                    .and_then(|p| p["containerPort"].as_i64())
                else {
                    continue;
                };
                Some(port)
            } else {
                None
            }
        } else {
            Some(
                target
                    .as_i64()
                    .or(p["port"].as_i64())
                    .ok_or(Error::Invalid("invalid Service target port"))?,
            )
        };
        if port.is_some_and(|p| !(1..=65535).contains(&p)) {
            return Err(Error::Invalid("invalid endpoint port"));
        }
        let mut v =
            json!({"name":p["name"].as_str().unwrap_or(""),"protocol":protocol,"port":port});
        if !p["appProtocol"].is_null() {
            v["appProtocol"] = p["appProtocol"].clone();
        }
        ports.push(v);
    }
    ports.sort_by_key(Value::to_string);
    Ok(ports)
}
fn address(p: &Value, family: &str) -> Option<IpAddr> {
    values(&p["status"]["podIPs"]).filter_map(|p| p["ip"].as_str()).chain(p["status"]["podIP"].as_str())
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .find(|ip| (ip.is_ipv4() == (family == "IPv4")) && !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast()
            && !matches!(ip, IpAddr::V4(ip) if ip.is_broadcast() || ip.is_link_local())
            && !matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local() || ip.to_ipv4_mapped().is_some()))
}
struct SliceContext<'a> {
    namespace: &'a str,
    name: &'a str,
    uid: &'a str,
    family: &'a str,
    service: &'a Value,
}
struct PodEndpoint {
    key: String,
    ports: Vec<Value>,
    endpoint: Value,
}
fn pod_health(p: &Value) -> PodHealth {
    let serving = values(p.at("status").at("conditions"))
        .any(|c| c.at("type") == "Ready" && c.at("status") == "True");
    (serving, !p.at("metadata").at("deletionTimestamp").is_null())
}
fn endpoint_ready(service: &Value, serving: bool, terminating: bool) -> bool {
    service.at("spec").at("publishNotReadyAddresses") == true || (serving && !terminating)
}
fn attach_hostname(ctx: &SliceContext<'_>, p: &Value, endpoint: &mut Value) {
    if p.at("spec").at("subdomain") == ctx.name
        && p.at("spec")
            .at("hostname")
            .as_str()
            .is_some_and(|name| !name.is_empty())
    {
        if let Some(map) = endpoint.as_object_mut() {
            map.insert("hostname".into(), p.at("spec").at("hostname").clone());
        }
    }
}
/// # Errors
fn pod_endpoint(ctx: &SliceContext<'_>, p: &Value) -> Result<Option<PodEndpoint>, Error> {
    let Some(ip) = address(p, ctx.family) else {
        return Ok(None);
    };
    let ports = port_set(ctx.service, Some(p))?;
    if ports.is_empty() {
        return Ok(None);
    }
    let key = serde_json::to_string(&ports)?;
    let (_, pod_name, pod_uid) = identity(p)?;
    let (serving, terminating) = pod_health(p);
    let ready = endpoint_ready(ctx.service, serving, terminating);
    let mut endpoint = json!({"addresses":[ip.to_string()],"conditions":{"ready":ready,"serving":serving,"terminating":terminating},"nodeName":p.at("spec").at("nodeName"),"targetRef":{"apiVersion":"v1","kind":"Pod","namespace":ctx.namespace,"name":pod_name,"uid":pod_uid}});
    attach_hostname(ctx, p, &mut endpoint);
    Ok(Some(PodEndpoint {
        key,
        ports,
        endpoint,
    }))
}
/// # Errors
fn group_pods(ctx: &SliceContext<'_>, pods: &[Value]) -> Result<EndpointGroups, Error> {
    let mut groups: EndpointGroups = BTreeMap::new();
    for p in pods.iter().filter(|p| selected(ctx.service, p)) {
        let Some(entry) = pod_endpoint(ctx, p)? else {
            continue;
        };
        groups
            .entry(entry.key)
            .or_insert_with(|| (entry.ports, vec![]))
            .1
            .push(entry.endpoint);
    }
    Ok(groups)
}
impl SliceContext<'_> {
    /// # Errors
    fn slice(
        &self,
        key: &str,
        ports: &[Value],
        endpoints: &[Value],
        chunk: usize,
    ) -> Result<Value, Error> {
        let hash = format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&json!([
                self.uid,
                self.family,
                key,
                chunk
            ]))?)
        );
        let prefix = self
            .name
            .get(..self.name.len().min(34))
            .unwrap_or("service")
            .trim_end_matches(['-', '.']);
        let slice_name = format!("{prefix}-{}", &hash[..20]);
        let start = chunk * SLICE_SIZE;
        let end = (start + SLICE_SIZE).min(endpoints.len());
        let selected = endpoints.get(start..end).unwrap_or_default();
        Ok(
            json!({"apiVersion":"discovery.k8s.io/v1","kind":"EndpointSlice","metadata":{"namespace":self.namespace,"name":slice_name,"labels":{SERVICE_NAME:self.name,MANAGED_BY:MANAGER},"ownerReferences":[owner(self.service)]},"addressType":self.family,"ports":ports,"endpoints":selected}),
        )
    }
    /// # Errors
    fn group_slices(
        &self,
        key: &str,
        ports: &[Value],
        endpoints: Vec<Value>,
    ) -> Result<Vec<Value>, Error> {
        let mut endpoints = endpoints;
        endpoints.sort_by_key(|e| {
            (
                e.at("targetRef").at("uid").to_string(),
                e["addresses"].to_string(),
            )
        });
        let mut slices = Vec::new();
        for chunk in 0..endpoints.len().div_ceil(SLICE_SIZE).max(1) {
            slices.push(self.slice(key, ports, &endpoints, chunk)?);
        }
        Ok(slices)
    }
}
/// # Errors
fn groups_to_slices(ctx: &SliceContext<'_>, groups: EndpointGroups) -> Result<ValueList, Error> {
    let mut slices = Vec::new();
    for (key, (ports, endpoints)) in groups {
        slices.extend(ctx.group_slices(&key, &ports, endpoints)?);
    }
    Ok(slices)
}
/// # Errors
fn empty_group(_ctx: &SliceContext<'_>) -> Result<SliceSeed, Error> {
    let ports: Vec<Value> = Vec::new();
    let key = serde_json::to_string(&ports)?;
    Ok((key, (ports, vec![])))
}
/// # Errors
fn plan_family(ctx: &SliceContext<'_>, pods: &[Value]) -> Result<ValueList, Error> {
    let mut groups = group_pods(ctx, pods)?;
    if groups.is_empty() {
        let (key, group) = empty_group(ctx)?;
        groups.insert(key, group);
    }
    groups_to_slices(ctx, groups)
}
fn skip_plan(service: &Value) -> bool {
    service.at("spec").at("type") == "ExternalName"
        || service
            .at("spec")
            .at("selector")
            .as_object()
            .is_none_or(|selector| selector.is_empty())
}
/// # Errors
fn collect_slices(
    service: &Value,
    pods: &[Value],
    namespace: &str,
    name: &str,
    uid: &str,
) -> Result<ValueList, Error> {
    let mut desired = Vec::new();
    for family in families(service)? {
        let ctx = SliceContext {
            namespace,
            name,
            uid,
            family,
            service,
        };
        desired.extend(plan_family(&ctx, pods)?);
    }
    Ok(desired)
}
/// # Errors
fn plan(service: &Value, pods: &[Value]) -> Result<ValueList, Error> {
    let (namespace, name, uid) = identity(service)?;
    if skip_plan(service) {
        return Ok(vec![]);
    }
    let desired = collect_slices(service, pods, namespace, name, uid)?;
    if desired.len() > LIMIT as usize {
        return Err(Error::Invalid("too many desired EndpointSlices"));
    }
    Ok(desired)
}

fn endpoint_address(endpoint: &Value) -> Value {
    let mut address =
        json!({"ip": endpoint.pointer("/addresses/0").cloned().unwrap_or(Value::Null)});
    for field in ["hostname", "nodeName", "targetRef"] {
        if let Some(value) = endpoint.get(field).filter(|value| !value.is_null()) {
            if let Some(object) = address.as_object_mut() {
                object.insert(field.to_owned(), value.clone());
            }
        }
    }
    address
}

fn endpoints_subset(ports: &[Value], endpoints: &[Value]) -> Value {
    let mut addresses = Vec::new();
    let mut not_ready = Vec::new();
    for endpoint in endpoints {
        let address = endpoint_address(endpoint);
        if endpoint
            .pointer("/conditions/ready")
            .and_then(Value::as_bool)
            == Some(true)
        {
            addresses.push(address);
        } else {
            not_ready.push(address);
        }
    }
    json!({"ports": ports, "addresses": addresses, "notReadyAddresses": not_ready})
}

/// # Errors
fn plan_endpoints(service: &Value, pods: &[Value]) -> Result<Option<Value>, Error> {
    if skip_plan(service) {
        return Ok(None);
    }
    let (namespace, name, uid) = identity(service)?;
    let family = families(service)?.into_iter().next().unwrap_or("IPv4");
    let ctx = SliceContext {
        namespace,
        name,
        uid,
        family,
        service,
    };
    let groups = group_pods(&ctx, pods)?;
    let subsets: Vec<Value> = groups
        .into_values()
        .map(|(ports, endpoints)| endpoints_subset(&ports, &endpoints))
        .collect();
    Ok(Some(json!({
        "apiVersion":"v1","kind":"Endpoints",
        "metadata":{
            "namespace":namespace,
            "name":name,
            "labels":{SERVICE_NAME:name,MANAGED_BY:MANAGER},
            "ownerReferences":[owner(service)]
        },
        "subsets":subsets
    })))
}

fn merge_endpoints(existing: &Value, desired: &Value) -> Value {
    let mut next = existing.clone();
    if let (Some(map), Some(subsets)) = (next.as_object_mut(), desired.get("subsets")) {
        map.insert("subsets".into(), subsets.clone());
    }
    for label in [MANAGED_BY, SERVICE_NAME] {
        if let (Some(map), Some(value)) = (
            next.pointer_mut("/metadata/labels")
                .and_then(Value::as_object_mut),
            desired
                .pointer("/metadata/labels")
                .and_then(|labels| labels.get(label)),
        ) {
            map.insert(label.to_owned(), value.clone());
        }
    }
    next
}

/// # Errors
async fn create_endpoints(
    services: &Api<Service>,
    endpoints_api: &Api<Endpoints>,
    service: &Value,
    desired: &Value,
) -> Result<bool, Error> {
    if !unchanged(services, service).await? {
        return Ok(false);
    }
    let endpoints: Endpoints = serde_json::from_value(desired.clone())?;
    endpoints_api
        .create(&PostParams::default(), &endpoints)
        .await?;
    Ok(true)
}

/// # Errors
async fn replace_endpoints_if_changed(
    services: &Api<Service>,
    endpoints_api: &Api<Endpoints>,
    service: &Value,
    next: Value,
    existing: &Value,
) -> Result<bool, Error> {
    if next == *existing {
        return Ok(true);
    }
    if !unchanged(services, service).await? {
        return Ok(false);
    }
    replace(endpoints_api, &next).await?;
    Ok(true)
}

/// # Errors
async fn update_endpoints(
    services: &Api<Service>,
    endpoints_api: &Api<Endpoints>,
    service: &Value,
    desired: &Value,
    existing: &Value,
) -> Result<bool, Error> {
    if !ours(existing, service) {
        return Ok(true);
    }
    replace_endpoints_if_changed(
        services,
        endpoints_api,
        service,
        merge_endpoints(existing, desired),
        existing,
    )
    .await
}

/// # Errors
async fn ensure_endpoints(
    services: &Api<Service>,
    endpoints_api: &Api<Endpoints>,
    service: &Value,
    desired: &Value,
    existing: Option<&Value>,
) -> Result<bool, Error> {
    match existing {
        Some(existing) => {
            update_endpoints(services, endpoints_api, service, desired, existing).await
        }
        None => create_endpoints(services, endpoints_api, service, desired).await,
    }
}

/// # Errors
async fn delete_obsolete_endpoints(
    services: &Api<Service>,
    endpoints_api: &Api<Endpoints>,
    service: &Value,
    endpoints: &Value,
) -> Result<bool, Error> {
    if !unchanged(services, service).await? {
        return Ok(false);
    }
    delete(endpoints_api, endpoints).await?;
    Ok(true)
}

/// # Errors
async fn reconcile_endpoints(
    services: &Api<Service>,
    endpoints_api: &Api<Endpoints>,
    service: &Value,
    desired: Option<&Value>,
    existing: Option<&Value>,
) -> Result<bool, Error> {
    let Some(desired) = desired else {
        return match existing {
            Some(existing) if ours(existing, service) => {
                delete_obsolete_endpoints(services, endpoints_api, service, existing).await
            }
            _ => Ok(true),
        };
    };
    ensure_endpoints(services, endpoints_api, service, desired, existing).await
}

#[cfg(test)]
mod tests {
    use super::*;
    fn service() -> Value {
        json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"web","namespace":"default","uid":"service-uid"},"spec":{"clusterIP":"10.43.0.5","selector":{"app":"web"},"ports":[{"name":"http","port":80,"targetPort":"http"}]}})
    }
    fn pod(n: usize) -> Value {
        json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":format!("web-{n}"),"namespace":"default","uid":format!("pod-{n:04}"),"labels":{"app":"web"}},"spec":{"nodeName":"worker","containers":[{"ports":[{"name":"http","containerPort":8080}]}]},"status":{"phase":"Running","podIP":format!("10.42.2.{}",n%250+1),"conditions":[{"type":"Ready","status":"True"}]}})
    }
    #[test]
    /// # Panics
    fn endpoint_slices_partition_stably_at_one_hundred_and_preserve_ownership() {
        let service = service();
        let pods: Vec<_> = (0..201).map(pod).collect();
        let planned = plan(&service, &pods).unwrap();
        assert_eq!(
            planned
                .iter()
                .map(|s| s["endpoints"].as_array().unwrap().len())
                .collect::<Vec<_>>(),
            [100, 100, 1]
        );
        assert!(planned.iter().all(|s| ours(s, &service)
            && s["metadata"]["labels"][SERVICE_NAME] == "web"
            && s["ports"][0]["port"] == 8080));
        let mut shuffled = pods.clone();
        shuffled.reverse();
        assert_eq!(plan(&service, &shuffled).unwrap(), planned);
        let empty = plan(&service, &[]).unwrap();
        assert_eq!(empty.len(), 1);
        assert_eq!(empty[0]["endpoints"], json!([]));
        assert_eq!(
            empty.first().and_then(|slice| slice.get("ports")),
            Some(&json!([]))
        );
        let mut changed = service.clone();
        changed["metadata"]["uid"] = json!("replacement-service");
        assert_ne!(
            plan(&changed, &pods).unwrap()[0]["metadata"]["name"],
            planned[0]["metadata"]["name"]
        );
        let mut stolen = planned[0].clone();
        stolen["metadata"]["labels"][MANAGED_BY] = json!("another-controller");
        assert!(!ours(&stolen, &service));
    }
    #[test]
    /// # Panics
    fn endpoint_conditions_ports_families_and_selection_follow_pod_state() {
        let mut s = service();
        s["spec"]["ipFamilies"] = json!(["IPv4", "IPv6"]);
        let mut p = pod(0);
        p["status"]["podIPs"] = json!([{"ip":"10.42.2.1"},{"ip":"fd00::1"}]);
        p["metadata"]["deletionTimestamp"] = json!("2026-09-08T00:00:00Z");
        let slices = plan(&s, &[p.clone()]).unwrap();
        assert_eq!(slices.len(), 2);
        for slice in &slices {
            assert_eq!(
                slice["endpoints"][0]["conditions"],
                json!({"ready":false,"serving":true,"terminating":true})
            );
        }
        s["spec"]["publishNotReadyAddresses"] = json!(true);
        p["status"]["conditions"][0]["status"] = json!("False");
        assert_eq!(
            plan(&s, &[p.clone()]).unwrap()[0]["endpoints"][0]["conditions"],
            json!({"ready":true,"serving":false,"terminating":true})
        );
        let mut other = pod(1);
        other["spec"]["containers"][0]["ports"][0]["containerPort"] = json!(9090);
        assert_eq!(
            plan(&s, &[pod(0), other]).unwrap().len(),
            3,
            "two IPv4 port groups and one empty IPv6 slice"
        );
        for (field, value) in [("phase", json!("Succeeded")), ("phase", json!("Failed"))] {
            let mut p = pod(0);
            p["status"][field] = value;
            assert!(plan(&service(), &[p]).unwrap()[0]["endpoints"]
                .as_array()
                .unwrap()
                .is_empty());
        }
        for ip in [
            "127.0.0.1",
            "0.0.0.0",
            "224.1.1.1",
            "169.254.1.1",
            "255.255.255.255",
        ] {
            let mut p = pod(0);
            p["status"]["podIP"] = json!(ip);
            assert!(plan(&service(), &[p]).unwrap()[0]["endpoints"]
                .as_array()
                .unwrap()
                .is_empty());
        }
        let mut p = pod(0);
        p["metadata"]["namespace"] = json!("other");
        assert!(plan(&service(), &[p]).unwrap()[0]["endpoints"]
            .as_array()
            .unwrap()
            .is_empty());
        let mut s = service();
        s["spec"]["selector"] = json!({});
        assert!(plan(&s, &[pod(0)]).unwrap().is_empty());
        s["spec"]["selector"] = json!({"app":"web"});
        s["spec"]["type"] = json!("ExternalName");
        assert!(plan(&s, &[pod(0)]).unwrap().is_empty());
    }
}

#[cfg(test)]
mod api_tests {
    use super::*;
    use crate::test_support::{list, set_path, MockApi};
    use serde_json::{json, Value};

    fn service() -> Value {
        json!({
            "apiVersion":"v1","kind":"Service",
            "metadata":{"name":"web","namespace":"default","uid":"svc-uid","resourceVersion":"5"},
            "spec":{"clusterIP":"10.43.0.5","selector":{"app":"web"},"ports":[{"name":"http","port":80,"targetPort":"http"}]}
        })
    }
    pub(super) fn ready_pod() -> Value {
        json!({
            "apiVersion":"v1","kind":"Pod",
            "metadata":{"name":"web-1","namespace":"default","uid":"pod-uid","labels":{"app":"web"}},
            "spec":{"nodeName":"worker","containers":[{"name":"web","ports":[{"name":"http","containerPort":8080}]}]},
            "status":{"phase":"Running","podIP":"10.42.2.1","conditions":[{"type":"Ready","status":"True"}]}
        })
    }
    #[test]
    /// # Panics
    fn families_and_plan_edge_cases_are_explicit() {
        assert_eq!(families(&json!({"spec":{}})).unwrap(), vec!["IPv4"]);
        assert_eq!(
            families(&json!({"spec":{"clusterIP":"None"}})).unwrap(),
            vec!["IPv4"]
        );
        assert_eq!(
            families(&json!({"spec":{"clusterIP":"10.43.0.5"}})).unwrap(),
            vec!["IPv4"]
        );
        assert_eq!(
            families(&json!({"spec":{"clusterIP":"fd00::1"}})).unwrap(),
            vec!["IPv6"]
        );
        assert!(families(&json!({"spec":{"clusterIP":"bad"}})).is_err());
        assert!(families(&json!({"spec":{"ipFamilies":["BAD"]}})).is_err());
        assert!(skip_plan(&json!({"spec":{"type":"ExternalName"}})));
        assert!(skip_plan(&json!({"spec":{"selector":{}}})));
        assert!(!skip_plan(&service()));
        assert!(port_set(&service(), None)
            .unwrap()
            .first()
            .unwrap_or(&Value::Null)
            .get("port")
            .unwrap_or(&Value::Null)
            .is_null());
        let numeric = json!({"spec":{"ports":[{"port":80}]}});
        assert_eq!(
            port_set(&numeric, None)
                .unwrap()
                .first()
                .unwrap_or(&Value::Null)
                .get("port")
                .unwrap_or(&Value::Null),
            80
        );
        let mut named_missing = service();
        set_path(
            &mut named_missing,
            "/spec/ports/0/targetPort",
            json!("missing"),
        );
        assert!(port_set(&named_missing, Some(&ready_pod()))
            .unwrap()
            .is_empty());
        set_path(&mut named_missing, "/spec/ports/0/protocol", json!("BAD"));
        assert!(port_set(&named_missing, Some(&ready_pod())).is_err());
        let mut bad_port = service();
        set_path(&mut bad_port, "/spec/ports/0/targetPort", json!(0));
        assert!(port_set(&bad_port, None).is_err());
        let mut bad_target = service();
        let port = bad_target
            .pointer_mut("/spec/ports/0")
            .unwrap()
            .as_object_mut()
            .unwrap();
        port.remove("targetPort");
        port.remove("port");
        assert!(port_set(&bad_target, None).is_err());
        let mut app = service();
        set_path(&mut app, "/spec/ports/0/appProtocol", json!("http"));
        assert_eq!(
            port_set(&app, None)
                .unwrap()
                .first()
                .unwrap_or(&Value::Null)
                .get("appProtocol")
                .unwrap_or(&Value::Null),
            "http"
        );
    }
    #[tokio::test]
    /// # Panics
    async fn endpoints_once_creates_updates_and_gc_removes_orphaned_slices() {
        let api = MockApi::start().await;
        let service = service();
        let pods = vec![ready_pod()];
        let desired = plan(&service, &pods).unwrap();
        let desired_endpoints = plan_endpoints(&service, &pods).unwrap().unwrap();
        let slice = desired.first().unwrap_or(&Value::Null).clone();
        let slice_name = slice
            .get("metadata")
            .unwrap_or(&Value::Null)
            .get("name")
            .unwrap_or(&Value::Null)
            .as_str()
            .unwrap();
        api.route(
            "GET",
            "/api/v1/namespaces/default/services/web",
            200,
            service.clone(),
        );
        api.route(
            "GET",
            "/api/v1/namespaces/default/pods",
            200,
            list(pods.clone(), "5"),
        );
        api.route(
            "GET",
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices",
            200,
            list(vec![], "5"),
        );
        api.route(
            "POST",
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices",
            201,
            slice.clone(),
        );
        api.route(
            "POST",
            "/api/v1/namespaces/default/endpoints",
            201,
            desired_endpoints.clone(),
        );
        endpoints_once(api.client.clone(), "default", "web")
            .await
            .unwrap();
        assert!(api
            .requests()
            .iter()
            .any(|(method, path, _)| method == "POST" && path.ends_with("/endpointslices")));
        assert!(api
            .requests()
            .iter()
            .any(|(method, path, _)| method == "POST" && path.ends_with("/endpoints")));
        let mut stored_endpoints = desired_endpoints.clone();
        set_path(&mut stored_endpoints, "/metadata/uid", json!("ep-uid"));
        set_path(
            &mut stored_endpoints,
            "/metadata/resourceVersion",
            json!("5"),
        );
        api.route(
            "GET",
            "/api/v1/namespaces/default/endpoints/web",
            200,
            stored_endpoints.clone(),
        );
        api.route(
            "PUT",
            "/api/v1/namespaces/default/endpoints/web",
            200,
            stored_endpoints,
        );

        let mut stale = slice.clone();
        set_path(&mut stale, "/metadata/name", json!("stale"));
        set_path(&mut stale, "/metadata/uid", json!("stale-uid"));
        set_path(&mut stale, "/metadata/resourceVersion", json!("1"));
        let mut existing = slice.clone();
        set_path(&mut existing, "/metadata/uid", json!("existing-uid"));
        set_path(&mut existing, "/metadata/resourceVersion", json!("1"));
        let labels = stale
            .pointer_mut("/metadata/labels")
            .unwrap()
            .as_object_mut()
            .unwrap();
        labels.insert(MANAGED_BY.into(), json!(MANAGER));
        labels.insert(SERVICE_NAME.into(), json!("web"));
        set_path(
            &mut stale,
            "/metadata/ownerReferences",
            json!([owner(&service)]),
        );
        api.route(
            "GET",
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices",
            200,
            list(vec![existing, stale.clone()], "5"),
        );
        api.route(
            "PUT",
            &format!("/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/{slice_name}"),
            200,
            slice.clone(),
        );
        api.route(
            "DELETE",
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/stale",
            200,
            json!({"kind":"Status","status":"Success","code":200}),
        );
        let mut changed = service.clone();
        set_path(&mut changed, "/resourceVersion", json!("6"));
        api.route(
            "GET",
            "/api/v1/namespaces/default/services/web",
            200,
            changed,
        );
        let mut new_pod = ready_pod();
        set_path(&mut new_pod, "/status/podIP", json!("10.42.2.2"));
        set_path(&mut new_pod, "/metadata/uid", json!("pod-uid-2"));
        api.route(
            "GET",
            "/api/v1/namespaces/default/pods",
            200,
            list(vec![ready_pod(), new_pod], "6"),
        );
        endpoints_once(api.client.clone(), "default", "web")
            .await
            .unwrap();
        assert!(api
            .requests()
            .iter()
            .any(|(method, path, _)| method == "DELETE" && path.ends_with("/stale")));
        assert!(api
            .requests()
            .iter()
            .any(|(method, path, _)| method == "PUT" && path.ends_with("/endpoints/web")));

        let mut orphan = stale;
        set_path(&mut orphan, "/metadata/name", json!("orphan"));
        set_path(
            &mut orphan,
            "/metadata/ownerReferences/0/uid",
            json!("old-service"),
        );
        let mut owned = slice;
        set_path(&mut owned, "/metadata/name", json!("keep"));
        api.route(
            "GET",
            "/apis/discovery.k8s.io/v1/endpointslices",
            200,
            list(vec![orphan.clone(), owned], "7"),
        );
        api.route(
            "GET",
            "/api/v1/namespaces/default/services/web",
            404,
            json!({"kind":"Status","status":"Failure","code":404,"reason":"NotFound","message":"not found"}),
        );
        api.route(
            "GET",
            "/api/v1/namespaces/default/services/ghost",
            200,
            json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"ghost","namespace":"default","uid":"ghost-uid"}}),
        );
        owned = orphan.clone();
        set_path(&mut owned, "/metadata/name", json!("ghost-owned"));
        set_path(
            &mut owned,
            "/metadata/ownerReferences/0/name",
            json!("ghost"),
        );
        set_path(
            &mut owned,
            "/metadata/ownerReferences/0/uid",
            json!("ghost-uid"),
        );
        api.route(
            "GET",
            "/apis/discovery.k8s.io/v1/endpointslices",
            200,
            list(vec![orphan.clone(), owned], "7"),
        );
        api.route(
            "DELETE",
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/orphan",
            200,
            json!({"kind":"Status","status":"Success","code":200}),
        );
        api.route("GET", "/api/v1/endpoints", 200, list(vec![], "7"));
        assert_eq!(endpoint_gc_once(api.client.clone()).await.unwrap(), 1);
        assert!(api
            .requests()
            .iter()
            .any(|(method, path, _)| method == "DELETE" && path.ends_with("/orphan")));
    }
    #[test]
    /// # Panics
    fn gc_reference_filters_foreign_and_invalid_slices() {
        let base = json!({
            "metadata":{"namespace":"default","name":"slice","uid":"slice-uid","labels":{MANAGED_BY:MANAGER},"ownerReferences":[{"apiVersion":"v1","kind":"Service","name":"web","uid":"u1","controller":true}]}
        });
        assert!(gc_reference(&base).unwrap().is_some());
        let mut unmanaged = base.clone();
        set_path(&mut unmanaged, "/metadata/labels", json!({}));
        assert!(gc_reference(&unmanaged).unwrap().is_none());
        let mut extra = base.clone();
        extra
            .pointer_mut("/metadata/ownerReferences")
            .unwrap()
            .as_array_mut()
            .unwrap()
            .push(json!({"kind":"Service","uid":"u2","apiVersion":"v1"}));
        assert!(gc_reference(&extra).unwrap().is_none());
        let mut wrong_kind = base.clone();
        set_path(
            &mut wrong_kind,
            "/metadata/ownerReferences/0/kind",
            json!("Pod"),
        );
        assert!(gc_reference(&wrong_kind).unwrap().is_none());
        let mut wrong_api = base.clone();
        set_path(
            &mut wrong_api,
            "/metadata/ownerReferences/0/apiVersion",
            json!("v2"),
        );
        assert!(gc_reference(&wrong_api).unwrap().is_none());
        let mut non_controller = base;
        set_path(
            &mut non_controller,
            "/metadata/ownerReferences/0/controller",
            json!(false),
        );
        assert!(gc_reference(&non_controller).unwrap().is_none());
    }
}

#[cfg(test)]
mod mutation_tests {
    use super::api_tests::ready_pod;
    use super::*;
    use crate::test_support::{list, set_path, MockApi};
    use serde_json::json;

    /// # Panics
    fn service() -> Value {
        json!({
            "apiVersion":"v1","kind":"Service",
            "metadata":{"name":"web","namespace":"default","uid":"svc-uid","resourceVersion":"3"},
            "spec":{"selector":{"app":"web"},"ports":[{"port":80}],"clusterIP":"10.43.0.10","ipFamilies":["IPv4"]}
        })
    }
    /// # Panics
    fn slice(name: &str, service: &Value) -> Value {
        json!({
            "apiVersion":"discovery.k8s.io/v1","kind":"EndpointSlice",
            "metadata":{"name":name,"namespace":"default","uid":format!("{name}-uid"),"resourceVersion":"5","labels":{MANAGED_BY:MANAGER,SERVICE_NAME:"web"},"ownerReferences":[owner(service)]},
            "addressType":"IPv4","ports":[{"port":80}],"endpoints":[]
        })
    }
    fn context<'a>(service: &'a Value) -> SliceContext<'a> {
        SliceContext {
            namespace: "default",
            name: "web",
            uid: "svc-uid",
            family: "IPv4",
            service,
        }
    }
    fn endpoint_owned(name: &str, owner: &str, uid: &str, svc: &Value) -> Value {
        let mut ep = slice(name, svc);
        set_path(&mut ep, "/apiVersion", json!("v1"));
        set_path(&mut ep, "/kind", json!("Endpoints"));
        set_path(&mut ep, "/metadata/name", json!(name));
        set_path(&mut ep, "/metadata/ownerReferences/0/name", json!(owner));
        set_path(&mut ep, "/metadata/ownerReferences/0/uid", json!(uid));
        ep
    }
    fn service_json(name: &str, uid: &str) -> Value {
        json!({"apiVersion":"v1","kind":"Service","metadata":{"name":name,"namespace":"default","uid":uid}})
    }
    fn status_ok() -> Value {
        json!({"kind":"Status","status":"Success","code":200})
    }
    #[tokio::test]
    /// # Panics
    async fn reconcile_all_services_reports_gc_and_controller_stays_pending() {
        let api = MockApi::start().await;
        api.route("GET", "/api/v1/services", 200, list(vec![service()], "1"));
        api.route(
            "GET",
            "/api/v1/namespaces/default/services/web",
            404,
            json!({"kind":"Status","status":"Failure","code":404,"reason":"NotFound","message":"missing"}),
        );
        reconcile_all_services(&api.client).await.unwrap();
        assert!(api.requests().iter().any(|(method, path, _)| {
            method == "GET" && path == "/api/v1/namespaces/default/services/web"
        }));

        let api = MockApi::start().await;
        let svc = service();
        let mut orphan = slice("orphan", &svc);
        set_path(
            &mut orphan,
            "/metadata/ownerReferences",
            json!([{"apiVersion":"v1","kind":"Service","name":"missing","uid":"gone","controller":true}]),
        );
        api.route(
            "GET",
            "/apis/discovery.k8s.io/v1/endpointslices",
            200,
            list(vec![orphan], "1"),
        );
        api.route(
            "GET",
            "/api/v1/namespaces/default/services/missing",
            404,
            json!({"kind":"Status","status":"Failure","code":404,"reason":"NotFound","message":"missing"}),
        );
        api.route(
            "DELETE",
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/orphan",
            200,
            json!({"kind":"Status","status":"Success","code":200}),
        );
        report_gc(&api.client).await;
        assert!(api.requests().iter().any(|(method, path, _)| {
            method == "DELETE"
                && path == "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/orphan"
        }));

        let api = MockApi::start().await;
        let mut task = tokio::spawn(run_endpoint_controller(api.client.clone()));
        let outcome = tokio::time::timeout(Duration::from_millis(80), &mut task).await;
        assert!(outcome.is_err(), "endpoint controller returned early");
        task.abort();
        drop(task.await);
    }

    #[tokio::test]
    /// # Panics
    async fn slice_replace_and_update_side_effects_and_equality_guard() {
        let api = MockApi::start().await;
        let svc = service();
        let existing = slice("web", &svc);
        let services_api = Api::<Service>::namespaced(api.client.clone(), "default");
        let slices_api = Api::<EndpointSlice>::namespaced(api.client.clone(), "default");
        assert!(replace_slice_if_changed(
            &services_api,
            &slices_api,
            &svc,
            existing.clone(),
            &existing
        )
        .await
        .unwrap());

        let api = MockApi::start().await;
        let svc = service();
        let existing = slice("web", &svc);
        let mut next = existing.clone();
        set_path(
            &mut next,
            "/endpoints",
            json!([{"addresses":["10.0.0.2"],"conditions":{"ready":true}}]),
        );
        api.route(
            "GET",
            "/api/v1/namespaces/default/services/web",
            200,
            svc.clone(),
        );
        api.route(
            "PUT",
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/web",
            200,
            next.clone(),
        );
        let services_api = Api::<Service>::namespaced(api.client.clone(), "default");
        let slices_api = Api::<EndpointSlice>::namespaced(api.client.clone(), "default");
        assert!(replace_slice_if_changed(
            &services_api,
            &slices_api,
            &svc,
            next.clone(),
            &existing
        )
        .await
        .unwrap());
        assert!(api.requests().iter().any(|(method, path, _)| {
            method == "PUT"
                && path == "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/web"
        }));

        let api = MockApi::start().await;
        let svc = service();
        let existing = slice("web", &svc);
        let desired = slice("web", &svc);
        let mut changed = desired.clone();
        set_path(
            &mut changed,
            "/endpoints",
            json!([{"addresses":["10.0.0.2"]}]),
        );
        api.route(
            "GET",
            "/api/v1/namespaces/default/services/web",
            200,
            svc.clone(),
        );
        api.route(
            "PUT",
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/web",
            200,
            desired.clone(),
        );
        let services_api = Api::<Service>::namespaced(api.client.clone(), "default");
        let slices_api = Api::<EndpointSlice>::namespaced(api.client.clone(), "default");
        assert!(
            update_slice(&services_api, &slices_api, &svc, &changed, &existing)
                .await
                .unwrap()
        );
        assert!(api.requests().iter().any(|(method, path, _)| {
            method == "PUT"
                && path == "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/web"
        }));
    }

    #[test]
    /// # Panics
    fn obsolete_names_and_hostname_attachment_cover_boundaries() {
        let svc = service();
        let ours = slice("keep", &svc);
        let names: BTreeSet<&str> = ["keep"].into_iter().collect();
        assert!(!slice_obsolete(&ours, &svc, &names, "keep"));
        assert!(slice_obsolete(&ours, &svc, &names, "drop"));
        let mut foreign = slice("drop", &svc);
        set_path(
            &mut foreign,
            "/metadata/ownerReferences",
            json!([{"apiVersion":"v1","kind":"Service","name":"other","uid":"other-uid","controller":true}]),
        );
        assert!(!slice_obsolete(&foreign, &svc, &names, "drop"));

        let named = vec![
            json!({"metadata":{"name":"a"}}),
            json!({"metadata":{"name":"b"}}),
            json!({"metadata":{}}),
        ];
        let names = slice_names(&named);
        assert_eq!(names.len(), 2);
        assert!(names.contains("a") && names.contains("b"));

        let ctx = context(&svc);
        let mut endpoint = json!({});
        attach_hostname(
            &ctx,
            &json!({"spec":{"subdomain":"web","hostname":"pod-0"}}),
            &mut endpoint,
        );
        assert_eq!(endpoint.pointer("/hostname"), Some(&json!("pod-0")));
        let mut mismatch = json!({});
        attach_hostname(
            &ctx,
            &json!({"spec":{"subdomain":"other","hostname":"pod-1"}}),
            &mut mismatch,
        );
        assert!(mismatch.pointer("/hostname").is_none());
        let mut empty = json!({});
        attach_hostname(
            &ctx,
            &json!({"spec":{"subdomain":"web","hostname":""}}),
            &mut empty,
        );
        assert!(empty.pointer("/hostname").is_none());
        let mut missing = json!({});
        attach_hostname(&ctx, &json!({"spec":{"subdomain":"web"}}), &mut missing);
        assert!(missing.pointer("/hostname").is_none());
    }

    #[tokio::test]
    /// # Panics
    async fn orphan_slice_gc_deletes_when_service_uid_differs() {
        let api = MockApi::start().await;
        let mut svc = service();
        set_path(&mut svc, "/metadata/name", json!("missing"));
        let orphan = slice("orphan", &svc);
        let reference = json!({"apiVersion":"v1","kind":"Service","name":"missing","uid":"gone"});
        api.route(
            "GET",
            "/api/v1/namespaces/default/services/missing",
            200,
            svc,
        );
        api.route(
            "DELETE",
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/orphan",
            200,
            json!({"kind":"Status","status":"Success","code":200}),
        );
        assert!(
            delete_orphan_slice(&api.client, "default", &orphan, &reference)
                .await
                .unwrap()
        );
        assert!(api.requests().iter().any(|(method, path, _)| {
            method == "DELETE"
                && path == "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/orphan"
        }));
    }

    #[test]
    /// # Panics
    fn empty_group_seeds_the_family_ports() {
        let svc = service();
        let ctx = context(&svc);
        let seed = empty_group(&ctx).unwrap();
        assert!(!seed.0.is_empty());
        assert!(seed.1 .0.is_empty());
        assert!(seed.1 .1.is_empty());
    }

    #[test]
    /// # Panics
    fn plan_endpoints_builds_ready_not_ready_subsets_and_skips_non_selector() {
        let svc = service();
        let ready = ready_pod();
        let mut not_ready = ready_pod();
        set_path(&mut not_ready, "/metadata/uid", json!("pod-uid-2"));
        set_path(&mut not_ready, "/status/podIP", json!("10.42.2.2"));
        set_path(
            &mut not_ready,
            "/status/conditions/0/status",
            json!("False"),
        );
        let planned = plan_endpoints(&svc, &[ready, not_ready]).unwrap().unwrap();
        assert_eq!(planned.pointer("/kind"), Some(&json!("Endpoints")));
        assert_eq!(planned.pointer("/subsets/0/ports/0/port"), Some(&json!(80)));
        assert_eq!(
            planned.pointer("/subsets/0/addresses/0/ip"),
            Some(&json!("10.42.2.1"))
        );
        assert_eq!(
            planned.pointer("/subsets/0/addresses/0/targetRef/uid"),
            Some(&json!("pod-uid"))
        );
        assert_eq!(
            planned.pointer("/subsets/0/notReadyAddresses/0/ip"),
            Some(&json!("10.42.2.2"))
        );
        assert_eq!(
            plan_endpoints(&svc, &[])
                .unwrap()
                .unwrap()
                .pointer("/subsets"),
            Some(&json!([]))
        );
        let mut selectorless = svc;
        set_path(&mut selectorless, "/spec/selector", json!({}));
        assert!(plan_endpoints(&selectorless, &[]).unwrap().is_none());
    }

    #[tokio::test]
    /// # Panics
    async fn reconcile_endpoints_deletes_owned_and_preserves_manual() {
        let api = MockApi::start().await;
        let svc = service();
        let endpoints_api = Api::<Endpoints>::namespaced(api.client.clone(), "default");
        let services_api = Api::<Service>::namespaced(api.client.clone(), "default");
        let mut owned = plan_endpoints(&svc, &[ready_pod()]).unwrap().unwrap();
        set_path(&mut owned, "/metadata/uid", json!("ep-uid"));
        set_path(&mut owned, "/metadata/resourceVersion", json!("5"));
        api.route(
            "GET",
            "/api/v1/namespaces/default/services/web",
            200,
            svc.clone(),
        );
        api.route(
            "DELETE",
            "/api/v1/namespaces/default/endpoints/web",
            200,
            json!({"kind":"Status","status":"Success","code":200}),
        );
        assert!(
            reconcile_endpoints(&services_api, &endpoints_api, &svc, None, Some(&owned))
                .await
                .unwrap()
        );
        let mut manual = owned;
        set_path(&mut manual, "/metadata/labels", json!({}));
        assert!(
            reconcile_endpoints(&services_api, &endpoints_api, &svc, None, Some(&manual))
                .await
                .unwrap()
        );
        let deletes = api
            .requests()
            .iter()
            .filter(|(method, path, _)| method == "DELETE" && path.ends_with("/endpoints/web"))
            .count();
        assert_eq!(deletes, 1, "owned Endpoints deleted and manual preserved");
    }

    #[tokio::test]
    /// # Panics
    async fn reconcile_endpoints_skips_foreign_update() {
        let api = MockApi::start().await;
        let svc = service();
        let endpoints_api = Api::<Endpoints>::namespaced(api.client.clone(), "default");
        let services_api = Api::<Service>::namespaced(api.client.clone(), "default");
        let desired = plan_endpoints(&svc, &[ready_pod()]).unwrap().unwrap();
        let mut foreign = desired.clone();
        set_path(&mut foreign, "/metadata/labels", json!({}));
        assert!(reconcile_endpoints(
            &services_api,
            &endpoints_api,
            &svc,
            Some(&desired),
            Some(&foreign)
        )
        .await
        .unwrap());
        assert!(api.requests().is_empty(), "foreign Endpoints untouched");
    }

    #[tokio::test]
    /// # Panics
    async fn endpoint_gc_keeps_same_uid_and_deletes_recreated_service_endpoints() {
        let api = MockApi::start().await;
        let svc = service();
        let live = endpoint_owned("live", "live", "same-uid", &svc);
        let recreated = endpoint_owned("recreated", "recreated", "old-uid", &svc);
        let live_service = "/api/v1/namespaces/default/services/live";
        let recreated_service = "/api/v1/namespaces/default/services/recreated";
        let live_delete = "/api/v1/namespaces/default/endpoints/live";
        let recreated_delete = "/api/v1/namespaces/default/endpoints/recreated";
        api.route(
            "GET",
            "/apis/discovery.k8s.io/v1/endpointslices",
            200,
            list(vec![], "7"),
        );
        api.route(
            "GET",
            "/api/v1/endpoints",
            200,
            list(vec![live, recreated], "7"),
        );
        api.route("GET", live_service, 200, service_json("live", "same-uid"));
        api.route(
            "GET",
            recreated_service,
            200,
            service_json("recreated", "new-uid"),
        );
        api.route("DELETE", live_delete, 200, status_ok());
        api.route("DELETE", recreated_delete, 200, status_ok());
        assert_eq!(endpoint_gc_once(api.client.clone()).await.unwrap(), 1);
        let deletes: Vec<String> = api
            .requests()
            .iter()
            .filter(|(method, _, _)| method == "DELETE")
            .map(|(_, path, _)| path.clone())
            .collect();
        assert_eq!(deletes, vec![recreated_delete.to_owned()]);
    }
}

#[cfg(test)]
mod mirror_tests {
    use super::*;
    use crate::test_support::{list, set_path, MockApi};
    use serde_json::{json, Value};

    fn manual() -> Value {
        json!({
            "apiVersion":"v1","kind":"Endpoints",
            "metadata":{"name":"manual","namespace":"default","uid":"ep-uid","resourceVersion":"5"},
            "subsets":[{"addresses":[{"ip":"10.0.0.1"}],"ports":[{"port":80}]}]
        })
    }

    fn mirrored(name: &str, owner_uid: &str) -> Value {
        json!({
            "apiVersion":"discovery.k8s.io/v1","kind":"EndpointSlice",
            "metadata":{
                "name":name,"namespace":"default","uid":format!("{name}-uid"),
                "resourceVersion":"5",
                "labels":{SERVICE_NAME:"manual",MANAGED_BY:MIRROR_MANAGER},
                "ownerReferences":[{"apiVersion":"v1","kind":"Endpoints","name":"manual","uid":owner_uid,"controller":true}]
            },
            "addressType":"IPv4","ports":[{"port":80}],"endpoints":[]
        })
    }

    fn at<'a>(value: &'a Value, pointer: &str) -> &'a Value {
        value.pointer(pointer).unwrap_or(&Value::Null)
    }

    fn changed(mut value: Value, path: &str, new: Value) -> Value {
        set_path(&mut value, path, new);
        value
    }

    fn status_ok() -> Value {
        json!({"kind":"Status","status":"Success","code":200})
    }

    fn route_endpoints(api: &MockApi, value: Value) {
        api.route(
            "GET",
            "/api/v1/namespaces/default/endpoints/manual",
            200,
            value,
        );
    }

    fn route_slices(api: &MockApi, slices: Vec<Value>) {
        api.route(
            "GET",
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices",
            200,
            list(slices, "5"),
        );
    }

    #[test]
    /// # Panics
    /// Panics when mirror plans lose addresses, ports, family, or multi-subset names.
    fn mirror_plan_shapes_empty_multi_and_family() {
        let ep = json!({
            "apiVersion":"v1","kind":"Endpoints",
            "metadata":{"name":"manual","namespace":"default","uid":"ep-uid"},
            "subsets":[
                {
                    "addresses":[{"ip":"fd00::1","hostname":"h","nodeName":"n","targetRef":{"kind":"Pod","name":"p"}}],
                    "notReadyAddresses":[{"ip":"fd00::2"}],
                    "ports":[{"name":"https","port":443,"protocol":"TCP","appProtocol":"https"}]
                },
                {"addresses":[{"ip":"10.0.0.1"}],"ports":[{"port":80}]}
            ]
        });
        let planned = Value::Array(mirror_plan(&ep).unwrap());
        assert_eq!(planned.as_array().map_or(0, Vec::len), 2);
        assert_eq!(at(&planned, "/0/metadata/name"), &json!("manual-0"));
        assert_eq!(at(&planned, "/1/metadata/name"), &json!("manual-1"));
        assert_eq!(at(&planned, "/0/addressType"), &json!("IPv6"));
        assert_eq!(at(&planned, "/0/ports/0/appProtocol"), &json!("https"));
        assert_eq!(at(&planned, "/0/endpoints/0/hostname"), &json!("h"));
        assert_eq!(at(&planned, "/0/endpoints/0/nodeName"), &json!("n"));
        assert_eq!(
            at(&planned, "/0/endpoints/0/conditions/ready"),
            &json!(true)
        );
        assert_eq!(
            at(&planned, "/0/endpoints/1/conditions/ready"),
            &json!(false)
        );
        assert_eq!(at(&planned, "/1/addressType"), &json!("IPv4"));
        assert_eq!(at(&planned, "/1/ports/0/protocol"), &json!("TCP"));
        let first = planned
            .as_array()
            .and_then(|items| items.first())
            .expect("planned slice");
        assert!(mirror_owned(first, "manual", Some("ep-uid")));
    }

    #[test]
    /// # Panics
    /// Panics when an Endpoints object without subsets loses its empty mirror slice.
    fn mirror_plan_handles_empty_subsets() {
        let empty = Value::Array(
            mirror_plan(
                &json!({"metadata":{"name":"empty","namespace":"default","uid":"u"},"subsets":[]}),
            )
            .unwrap(),
        );
        assert_eq!(empty.as_array().map_or(0, Vec::len), 1);
        assert_eq!(at(&empty, "/0/metadata/name"), &json!("empty"));
        assert_eq!(at(&empty, "/0/endpoints"), &json!([]));
    }

    #[test]
    /// # Panics
    /// Panics when mirror ownership rejects valid slices or accepts foreign ones.
    fn mirror_ownership_checks_labels_uid_and_extra_owners() {
        let slice = mirrored("manual", "ep-uid");
        assert!(mirroring(&slice));
        assert!(mirror_owned(&slice, "manual", Some("ep-uid")));
        assert!(mirror_owned(&slice, "manual", None));
        assert!(!mirror_owned(&slice, "manual", Some("other")));
        assert!(!mirror_owned(&slice, "other", Some("ep-uid")));
        assert!(mirror_reference(&slice).unwrap().is_some());
        let mut foreign = slice.clone();
        if let Some(map) = foreign
            .pointer_mut("/metadata/labels")
            .and_then(Value::as_object_mut)
        {
            map.insert(MANAGED_BY.to_owned(), json!("another-controller"));
        }
        assert!(!mirroring(&foreign));
        assert!(mirror_reference(&foreign).unwrap().is_none());
        let mut extra = slice;
        if let Some(owners) = extra
            .pointer_mut("/metadata/ownerReferences")
            .and_then(Value::as_array_mut)
        {
            owners.push(json!({"kind":"Endpoints","uid":"u2","apiVersion":"v1"}));
        }
        assert!(!mirror_owned(&extra, "manual", Some("ep-uid")));
        assert!(mirror_reference(&extra).unwrap().is_none());
    }

    #[test]
    /// # Panics
    /// Panics when mirror GC references accept non-controller or wrong-owner refs.
    fn mirror_reference_rejects_invalid_endpoints_owners() {
        let slice = mirrored("manual", "ep-uid");
        let non_controller = changed(
            slice.clone(),
            "/metadata/ownerReferences/0/controller",
            json!(false),
        );
        assert!(mirror_reference(&non_controller).unwrap().is_none());
        let wrong_kind = changed(
            slice.clone(),
            "/metadata/ownerReferences/0/kind",
            json!("Pod"),
        );
        assert!(mirror_reference(&wrong_kind).unwrap().is_none());
        let wrong_api = changed(slice, "/metadata/ownerReferences/0/apiVersion", json!("v2"));
        assert!(mirror_reference(&wrong_api).unwrap().is_none());
    }

    #[tokio::test]
    /// # Panics
    /// Panics when mirroring does not replace owned stale slices or create missing ones.
    async fn mirror_endpoints_once_creates_and_deletes_obsolete() {
        let api = MockApi::start().await;
        let slice = mirror_plan(&manual())
            .unwrap()
            .into_iter()
            .next()
            .expect("desired slice");
        api.route(
            "GET",
            "/api/v1/namespaces/default/endpoints/manual",
            200,
            manual(),
        );
        api.route(
            "GET",
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices",
            200,
            list(vec![mirrored("stale", "ep-uid")], "5"),
        );
        api.route(
            "POST",
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices",
            201,
            slice,
        );
        api.route(
            "DELETE",
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/stale",
            200,
            status_ok(),
        );
        mirror_endpoints_once(api.client.clone(), "default", "manual")
            .await
            .unwrap();
        let requests = api.requests();
        assert!(requests
            .iter()
            .any(|(method, path, _)| { method == "POST" && path.ends_with("/endpointslices") }));
        assert!(requests
            .iter()
            .any(|(method, path, _)| { method == "DELETE" && path.ends_with("/stale") }));
    }

    #[tokio::test]
    /// # Panics
    /// Panics when a foreign EndpointSlice name collision is overwritten.
    async fn mirror_endpoints_once_rejects_foreign_name_collision() {
        let api = MockApi::start().await;
        let mut foreign = mirrored("manual", "ep-uid");
        if let Some(map) = foreign
            .pointer_mut("/metadata/labels")
            .and_then(Value::as_object_mut)
        {
            map.insert(MANAGED_BY.to_owned(), json!("another-controller"));
        }
        api.route(
            "GET",
            "/api/v1/namespaces/default/endpoints/manual",
            200,
            manual(),
        );
        api.route(
            "GET",
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices",
            200,
            list(vec![foreign], "5"),
        );
        let error = mirror_endpoints_once(api.client.clone(), "default", "manual")
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Invalid(_)));
    }

    #[tokio::test]
    /// # Panics
    /// Panics when GC fails to delete orphaned mirror slices and keep live ones.
    async fn mirror_gc_deletes_orphans_and_keeps_live_owner() {
        let api = MockApi::start().await;
        api.route(
            "GET",
            "/apis/discovery.k8s.io/v1/endpointslices",
            200,
            list(
                vec![mirrored("orphan", "old-uid"), mirrored("manual", "ep-uid")],
                "6",
            ),
        );
        api.route(
            "GET",
            "/api/v1/namespaces/default/endpoints/manual",
            200,
            manual(),
        );
        api.route("GET", "/api/v1/endpoints", 200, list(vec![], "6"));
        api.route(
            "DELETE",
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/orphan",
            200,
            status_ok(),
        );
        assert_eq!(endpoint_gc_once(api.client.clone()).await.unwrap(), 1);
        let deletes: Vec<String> = api
            .requests()
            .iter()
            .filter(|(method, _, _)| method == "DELETE")
            .map(|(_, path, _)| path.clone())
            .collect();
        assert_eq!(
            deletes,
            vec!["/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/orphan"]
        );
    }

    #[tokio::test]
    /// # Panics
    /// Panics when GC keeps a mirror slice whose Service now selects pods.
    async fn mirror_gc_deletes_when_service_gains_selector() {
        let api = MockApi::start().await;
        api.route(
            "GET",
            "/apis/discovery.k8s.io/v1/endpointslices",
            200,
            list(vec![mirrored("manual", "ep-uid")], "6"),
        );
        api.route(
            "GET",
            "/api/v1/namespaces/default/endpoints/manual",
            200,
            manual(),
        );
        api.route(
            "GET",
            "/api/v1/namespaces/default/services/manual",
            200,
            json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"manual","namespace":"default"},"spec":{"selector":{"app":"web"}}}),
        );
        api.route("GET", "/api/v1/endpoints", 200, list(vec![], "6"));
        api.route(
            "DELETE",
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/manual",
            200,
            status_ok(),
        );
        assert_eq!(endpoint_gc_once(api.client.clone()).await.unwrap(), 1);
    }

    #[test]
    /// # Panics
    /// Panics when log_controller_error drops or mutates the message.
    fn log_controller_error_returns_the_logged_message() {
        let message = log_controller_error("mirror failure".to_owned());
        assert_eq!(
            message, "mirror failure",
            "logged message must be preserved"
        );
    }

    #[tokio::test]
    /// # Panics
    /// Panics when reconcile_all_endpoints skips listing or mirroring Endpoints.
    async fn reconcile_all_endpoints_lists_and_creates_mirrored_slice() {
        let api = MockApi::start().await;
        let desired = mirror_plan(&manual())
            .unwrap()
            .into_iter()
            .next()
            .expect("desired slice");
        api.route("GET", "/api/v1/endpoints", 200, list(vec![manual()], "5"));
        route_endpoints(&api, manual());
        route_slices(&api, vec![]);
        api.route(
            "POST",
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices",
            201,
            desired,
        );
        reconcile_all_endpoints(&api.client).await.unwrap();
        let requests = api.requests();
        assert!(
            requests
                .iter()
                .any(|(method, path, _)| method == "GET" && path == "/api/v1/endpoints"),
            "reconcile_all_endpoints must list Endpoints"
        );
        assert!(
            requests
                .iter()
                .any(|(method, path, _)| { method == "POST" && path.ends_with("/endpointslices") }),
            "reconcile_all_endpoints must create mirrored slice"
        );
    }

    #[tokio::test]
    /// # Panics
    /// Panics when mirror_skipped misclassifies default/kubernetes or other services.
    async fn mirror_skipped_only_skips_default_kubernetes() {
        let api = MockApi::start().await;
        let missing = json!({"kind":"Status","status":"Failure","code":404,"reason":"NotFound","message":"missing"});
        api.route(
            "GET",
            "/api/v1/namespaces/kube-system/services/kubernetes",
            404,
            missing.clone(),
        );
        api.route(
            "GET",
            "/api/v1/namespaces/default/services/manual",
            404,
            missing,
        );
        let skipped = mirror_skipped(&api.client, "default", "kubernetes")
            .await
            .unwrap();
        assert!(skipped, "default/kubernetes must be skipped");
        let other_ns = mirror_skipped(&api.client, "kube-system", "kubernetes")
            .await
            .unwrap();
        assert!(!other_ns, "kube-system/kubernetes must not be skipped");
        let other_name = mirror_skipped(&api.client, "default", "manual")
            .await
            .unwrap();
        assert!(!other_name, "default/manual must not be skipped");
    }

    #[tokio::test]
    /// # Panics
    /// Panics when mirroring sends PUT for an already current slice.
    async fn mirror_update_skips_put_when_slice_is_current() {
        let api = MockApi::start().await;
        let mut existing = mirror_plan(&manual())
            .unwrap()
            .into_iter()
            .next()
            .expect("existing slice");
        set_path(&mut existing, "/metadata/uid", json!("slice-uid"));
        set_path(&mut existing, "/metadata/resourceVersion", json!("5"));
        route_endpoints(&api, manual());
        route_slices(&api, vec![existing]);
        mirror_endpoints_once(api.client.clone(), "default", "manual")
            .await
            .unwrap();
        let puts = api
            .requests()
            .into_iter()
            .filter(|(method, _, _)| method == "PUT")
            .count();
        assert_eq!(puts, 0, "up-to-date mirror slice must not be updated");
    }

    #[tokio::test]
    /// # Panics
    /// Panics when mirroring skips PUT after a subset IP change.
    async fn mirror_update_sends_put_when_endpoints_change() {
        let api = MockApi::start().await;
        let mut changed = manual();
        set_path(&mut changed, "/subsets/0/addresses/0/ip", json!("10.0.0.2"));
        let mut existing = mirror_plan(&manual())
            .unwrap()
            .into_iter()
            .next()
            .expect("existing slice");
        set_path(&mut existing, "/metadata/uid", json!("slice-uid"));
        set_path(&mut existing, "/metadata/resourceVersion", json!("5"));
        route_endpoints(&api, changed);
        route_slices(&api, vec![existing.clone()]);
        api.route(
            "PUT",
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/manual",
            200,
            existing,
        );
        mirror_endpoints_once(api.client.clone(), "default", "manual")
            .await
            .unwrap();
        let requests = api.requests();
        assert!(
            requests.iter().any(|(method, path, _)| {
                method == "PUT" && path.ends_with("/endpointslices/manual")
            }),
            "changed slice must be updated with PUT"
        );
    }

    #[tokio::test]
    /// # Panics
    /// Panics when mirror pruning deletes desired or foreign slices.
    async fn mirror_delete_obsolete_deletes_only_owned_stale_slice() {
        let api = MockApi::start().await;
        let mut current = mirror_plan(&manual())
            .unwrap()
            .into_iter()
            .next()
            .expect("desired slice");
        set_path(&mut current, "/metadata/uid", json!("current-uid"));
        set_path(&mut current, "/metadata/resourceVersion", json!("5"));
        let foreign = mirrored("foreign", "other-uid");
        let stale = mirrored("stale", "ep-uid");
        route_endpoints(&api, manual());
        route_slices(&api, vec![current, foreign, stale]);
        api.route(
            "DELETE",
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/stale",
            200,
            status_ok(),
        );
        mirror_endpoints_once(api.client.clone(), "default", "manual")
            .await
            .unwrap();
        let deletes: Vec<String> = api
            .requests()
            .into_iter()
            .filter(|(method, _, _)| method == "DELETE")
            .map(|(_, path, _)| path)
            .collect();
        assert_eq!(
            deletes,
            vec!["/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/stale"],
            "only obsolete owned mirror slice is deleted"
        );
    }
}
