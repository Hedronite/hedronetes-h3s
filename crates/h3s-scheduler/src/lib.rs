//! Single-server scheduler. All reads, status writes and bindings use the scoped API.
mod placement;
use chrono::Utc;
use futures_util::StreamExt;
use k8s_openapi::api::{
    coordination::v1::Lease,
    core::v1::{Binding, Event, Node, Pod},
};
use kube::{
    api::{ListParams, PostParams},
    runtime::{reflector, watcher, WatchStreamExt},
    Api, Client, ResourceExt,
};
use serde_json::{json, Value};
use std::{
    collections::{HashSet, VecDeque},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use tokio::sync::mpsc;
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");
pub const SCHEDULER_ID: &str = "system:h3s:scheduler";
static BINDS: AtomicU64 = AtomicU64::new(0);
const SAFETY_RESYNC: Duration = Duration::from_secs(30);
trait ValueAt {
    fn at(&self, key: &str) -> &Value;
}
impl ValueAt for Value {
    fn at(&self, key: &str) -> &Value {
        self.get(key).unwrap_or(&Value::Null)
    }
}

/// Pod bindings successfully created by this scheduler process.
pub fn binds() -> u64 {
    BINDS.load(Ordering::Relaxed)
}

fn record_bind(cycle: &mut usize) {
    BINDS.fetch_add(1, Ordering::Relaxed);
    *cycle += 1;
}
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("scheduler API request: {0}")]
    Api(#[from] kube::Error),
    #[error("scheduler serialization: {0}")]
    Json(#[from] serde_json::Error),
    #[error("scheduler requires complete bounded API snapshots")]
    Snapshot,
}
#[derive(Clone, Debug, PartialEq, Eq)]
enum Wake {
    Pod { uid: String, pending: bool },
    Nodes,
    Leases,
}
#[derive(Default)]
struct Pending {
    order: VecDeque<String>,
    seen: HashSet<String>,
}
impl Pending {
    fn enqueue(&mut self, uid: &str) {
        if !uid.is_empty() && self.seen.insert(uid.to_owned()) {
            self.order.push_back(uid.to_owned());
        }
    }
    fn forget(&mut self, uid: &str) {
        if self.seen.remove(uid) {
            self.order.retain(|queued| queued != uid);
        }
    }
    fn enqueue_pending(&mut self, pods: &[Value]) {
        for pod in pods.iter().filter(|pod| placement::pending(pod)) {
            if let Some(uid) = pod.at("metadata").at("uid").as_str() {
                self.enqueue(uid);
            }
        }
    }
    fn drain(&mut self) -> HashSet<String> {
        self.seen.clear();
        self.order.drain(..).collect()
    }
}
/// Snapshot the Pod reflector as JSON values.
///
/// # Errors
/// Returns serializer errors from Pod conversion.
fn snapshot_pods(store: &reflector::Store<Pod>) -> Result<Vec<Value>, Error> {
    let mut out = Vec::new();
    for pod in store.state() {
        out.push(serde_json::to_value(pod.as_ref())?);
    }
    Ok(out)
}
/// Snapshot the Node reflector as JSON values.
///
/// # Errors
/// Returns serializer errors from Node conversion.
fn snapshot_nodes(store: &reflector::Store<Node>) -> Result<Vec<Value>, Error> {
    let mut out = Vec::new();
    for node in store.state() {
        out.push(serde_json::to_value(node.as_ref())?);
    }
    Ok(out)
}
/// Snapshot the Lease reflector as JSON values.
///
/// # Errors
/// Returns serializer errors from Lease conversion.
fn snapshot_leases(store: &reflector::Store<Lease>) -> Result<Vec<Value>, Error> {
    let mut out = Vec::new();
    for lease in store.state() {
        out.push(serde_json::to_value(lease.as_ref())?);
    }
    Ok(out)
}
async fn forward_pod(event: watcher::Event<Pod>, tx: &mpsc::Sender<Wake>) -> bool {
    let wake = match event {
        watcher::Event::Apply(pod) | watcher::Event::InitApply(pod) => {
            let pending = serde_json::to_value(&pod).is_ok_and(|value| placement::pending(&value));
            Wake::Pod {
                uid: pod.metadata.uid.unwrap_or_default(),
                pending,
            }
        }
        watcher::Event::Delete(pod) => Wake::Pod {
            uid: pod.metadata.uid.unwrap_or_default(),
            pending: false,
        },
        watcher::Event::Init | watcher::Event::InitDone => return true,
    };
    tx.send(wake).await.is_ok()
}
async fn forward_change<T>(event: watcher::Event<T>, tx: &mpsc::Sender<Wake>, wake: Wake) -> bool {
    match event {
        watcher::Event::Apply(_) | watcher::Event::InitApply(_) | watcher::Event::Delete(_) => {
            tx.send(wake).await.is_ok()
        }
        watcher::Event::Init | watcher::Event::InitDone => true,
    }
}
fn spawn_pod_watch(client: Client, tx: mpsc::Sender<Wake>) -> reflector::Store<Pod> {
    let (store, writer) = reflector::store();
    let stream = reflector(
        writer,
        watcher(Api::<Pod>::all(client), watcher::Config::default()),
    )
    .default_backoff();
    tokio::spawn(async move {
        let mut stream = std::pin::pin!(stream);
        while let Some(item) = stream.next().await {
            if let Ok(event) = item {
                if !forward_pod(event, &tx).await {
                    break;
                }
            }
        }
    });
    store
}
fn spawn_node_watch(client: Client, tx: mpsc::Sender<Wake>) -> reflector::Store<Node> {
    let (store, writer) = reflector::store();
    let stream = reflector(
        writer,
        watcher(Api::<Node>::all(client), watcher::Config::default()),
    )
    .default_backoff();
    tokio::spawn(async move {
        let mut stream = std::pin::pin!(stream);
        while let Some(item) = stream.next().await {
            if let Ok(event) = item {
                if !forward_change(event, &tx, Wake::Nodes).await {
                    break;
                }
            }
        }
    });
    store
}
fn spawn_lease_watch(client: Client, tx: mpsc::Sender<Wake>) -> reflector::Store<Lease> {
    let (store, writer) = reflector::store();
    let stream = reflector(
        writer,
        watcher(
            Api::<Lease>::namespaced(client, "kube-node-lease"),
            watcher::Config::default(),
        ),
    )
    .default_backoff();
    tokio::spawn(async move {
        let mut stream = std::pin::pin!(stream);
        while let Some(item) = stream.next().await {
            if let Ok(event) = item {
                if !forward_change(event, &tx, Wake::Leases).await {
                    break;
                }
            }
        }
    });
    store
}
fn handle_wake(wake: Wake, pods: &reflector::Store<Pod>, pending: &mut Pending) {
    match wake {
        Wake::Pod {
            uid,
            pending: is_pending,
        } => {
            if is_pending {
                pending.enqueue(&uid);
            } else {
                pending.forget(&uid);
            }
        }
        Wake::Nodes | Wake::Leases => {
            if let Ok(values) = snapshot_pods(pods) {
                pending.enqueue_pending(&values);
            }
        }
    }
}
fn priority_key(pod: &Value) -> (std::cmp::Reverse<i64>, String, String) {
    (
        std::cmp::Reverse(
            pod.pointer("/spec/priority")
                .and_then(Value::as_i64)
                .unwrap_or(0),
        ),
        pod.pointer("/metadata/creationTimestamp")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        pod.pointer("/metadata/uid")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
    )
}
fn ordered_candidates(objects: &[Value], wanted: Option<&HashSet<String>>) -> Vec<usize> {
    let mut candidates: Vec<_> = objects
        .iter()
        .enumerate()
        .filter(|(_, pod)| {
            placement::pending(pod)
                && wanted.is_none_or(|wanted| {
                    pod.pointer("/metadata/uid")
                        .and_then(Value::as_str)
                        .is_some_and(|uid| wanted.contains(uid))
                })
        })
        .map(|(index, _)| index)
        .collect();
    candidates.sort_by_key(|index| {
        objects.get(*index).map(priority_key).unwrap_or((
            std::cmp::Reverse(0),
            String::new(),
            String::new(),
        ))
    });
    candidates
}
/// Serialize typed API objects into JSON values.
///
/// # Errors
/// Returns a serializer error when an object cannot be converted.
fn typed_values<T: serde::Serialize>(items: &[T]) -> Result<Vec<Value>, Error> {
    items
        .iter()
        .map(serde_json::to_value)
        .collect::<Result<_, _>>()
        .map_err(Into::into)
}
/// Reject truncated or oversized API snapshots.
///
/// # Errors
/// Returns `Error::Snapshot` when the snapshot continues or exceeds the limit.
fn complete(cursor: &Option<String>, len: usize) -> Result<(), Error> {
    if cursor.as_deref().is_some_and(|value| !value.is_empty()) || len > 4096 {
        return Err(Error::Snapshot);
    }
    Ok(())
}
fn event_timestamp() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}
fn pod_event(
    pod: &Value,
    namespace: &str,
    name: &str,
    event_type: &str,
    reason: &str,
    message: &str,
) -> Value {
    let now = event_timestamp();
    let uid = pod.pointer("/metadata/uid").cloned().unwrap_or(Value::Null);
    json!({
        "apiVersion": "v1",
        "kind": "Event",
        "metadata": {"generateName": format!("{name}-"), "namespace": namespace},
        "involvedObject": {
            "apiVersion": "v1",
            "kind": "Pod",
            "name": name,
            "namespace": namespace,
            "uid": uid
        },
        "reason": reason,
        "message": message,
        "type": event_type,
        "source": {"component": "h3s-scheduler"},
        "reportingComponent": "h3s-scheduler",
        "firstTimestamp": now,
        "lastTimestamp": now,
        "count": 1
    })
}
fn emit_event(client: &Client, namespace: &str, value: Value) {
    let api = Api::<Event>::namespaced(client.clone(), namespace);
    tokio::spawn(async move {
        if let Ok(event) = serde_json::from_value::<Event>(value) {
            let _ = api.create(&PostParams::default(), &event).await;
        }
    });
}

/// Build a Pod binding request from the validated Pod metadata.
///
/// # Errors
/// Returns a JSON serialization/deserialization error for the binding payload.
fn binding_object(pod: &Value, name: &str, node: &str) -> Result<Binding, Error> {
    let namespace = pod
        .pointer("/metadata/namespace")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let uid = pod.pointer("/metadata/uid").cloned().unwrap_or(Value::Null);
    let resource_version = pod
        .pointer("/metadata/resourceVersion")
        .cloned()
        .unwrap_or(Value::Null);
    Ok(serde_json::from_value(
        json!({"metadata":{"name":name,"namespace":namespace,"uid":uid,"resourceVersion":resource_version},"target":{"apiVersion":"v1","kind":"Node","name":node}}),
    )?)
}
/// Create a Pod binding subresource request.
///
/// # Errors
/// Returns serialization or API failures; 404/409 are reported as retryable.
async fn binding(api: &Api<Pod>, pod: &Value, name: &str, node: &str) -> Result<bool, Error> {
    let binding = binding_object(pod, name, node)?;
    let body = serde_json::to_vec(&binding)?;
    match api
        .create_subresource::<Value>("binding", name, &PostParams::default(), body)
        .await
    {
        Ok(_) => Ok(true),
        Err(kube::Error::Api(response)) if matches!(response.code, 404 | 409) => Ok(false),
        Err(error) => Err(error.into()),
    }
}
/// Re-read a bound Pod and write its Scheduled condition when the UID still matches.
///
/// # Errors
/// Returns API or serialization failures from the fresh read or status replacement.
async fn schedule_condition(api: &Api<Pod>, pod: &Value, name: &str) -> Result<(), Error> {
    let Some(current) = api.get_opt(name).await? else {
        return Ok(());
    };
    let expected = pod.pointer("/metadata/uid").and_then(Value::as_str);
    if current.metadata.uid.as_deref() != expected {
        return Ok(());
    }
    condition(api, serde_json::to_value(current)?, true, "Scheduled").await
}
/// Apply a selected binding and update the Pod's scheduling condition.
///
/// # Errors
/// Returns binding, read, or status write failures.
async fn apply_binding(api: &Api<Pod>, pod: &Value, name: &str, node: &str) -> Result<bool, Error> {
    if !binding(api, pod, name, node).await? {
        return Ok(false);
    }
    schedule_condition(api, pod, name).await?;
    Ok(true)
}
fn mark_bound(objects: &mut [Value], index: usize, node: &str) {
    if let Some(target) = objects.get_mut(index) {
        if let Some(spec) = target.get_mut("spec").and_then(Value::as_object_mut) {
            spec.insert("nodeName".into(), node.into());
        }
    }
}
/// Extract the Pod and validated namespace/name from a snapshot position.
///
/// # Errors
/// Returns `Error::Snapshot` for missing index, namespace, or name.
fn prepare_pod(objects: &[Value], index: usize) -> Result<(Value, String, String), Error> {
    let pod = objects.get(index).cloned().ok_or(Error::Snapshot)?;
    let namespace = pod
        .pointer("/metadata/namespace")
        .and_then(Value::as_str)
        .ok_or(Error::Snapshot)?
        .to_owned();
    let name = pod
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .ok_or(Error::Snapshot)?
        .to_owned();
    Ok((pod, namespace, name))
}
/// Apply a successful placement and persist its condition.
///
/// # Errors
/// Returns binding, read, or status write failures.
async fn accepted_binding(
    api: &Api<Pod>,
    pod: &Value,
    name: &str,
    node: &str,
    objects: &mut [Value],
    index: usize,
) -> Result<bool, Error> {
    let bound = apply_binding(api, pod, name, node).await?;
    if bound {
        mark_bound(objects, index, node);
    }
    Ok(bound)
}
/// Write a rejection condition when placement cannot select a Node.
///
/// # Errors
/// Returns status replacement failures.
async fn rejected_pod(api: &Api<Pod>, pod: Value, reason: &str) -> Result<bool, Error> {
    condition(api, pod, false, reason).await?;
    Ok(false)
}
/// Reconcile one pending Pod against the current snapshot.
///
/// # Errors
/// Returns missing identity, API, or serialization failures.
async fn reconcile_pod(
    client: &Client,
    objects: &mut [Value],
    index: usize,
    nodes: &[Value],
    leases: &[Value],
    now: chrono::DateTime<Utc>,
) -> Result<bool, Error> {
    let (pod, namespace, name) = prepare_pod(objects, index)?;
    let api = Api::<Pod>::namespaced(client.clone(), &namespace);
    match placement::select(&pod, nodes, objects, leases, now) {
        Ok(node) => {
            let bound = accepted_binding(&api, &pod, &name, &node, objects, index).await?;
            if bound {
                let message = format!("Successfully assigned {namespace}/{name} to {node}");
                let event = pod_event(&pod, &namespace, &name, "Normal", "Scheduled", &message);
                emit_event(client, &namespace, event);
            }
            Ok(bound)
        }
        Err(reason) => {
            let message = format!("0/{} nodes are available: {reason}", nodes.len());
            let event = pod_event(
                &pod,
                &namespace,
                &name,
                "Warning",
                "FailedScheduling",
                &message,
            );
            emit_event(client, &namespace, event);
            rejected_pod(&api, pod, reason).await
        }
    }
}
struct ReflectorSnapshot {
    pods: Vec<Value>,
    nodes: Vec<Value>,
    leases: Vec<Value>,
}
/// Snapshot reflectors for one scheduling cycle.
///
/// # Errors
/// Returns serializer errors from reflector conversion.
fn tick_snapshots(
    pods: &reflector::Store<Pod>,
    nodes: &reflector::Store<Node>,
    leases: &reflector::Store<Lease>,
) -> Result<ReflectorSnapshot, Error> {
    Ok(ReflectorSnapshot {
        pods: snapshot_pods(pods)?,
        nodes: snapshot_nodes(nodes)?,
        leases: snapshot_leases(leases)?,
    })
}
/// Reconcile the supplied snapshot indices.
///
/// # Errors
/// Returns the first Pod reconciliation failure.
async fn reconcile_indices(
    client: &Client,
    pods: &mut [Value],
    nodes: &[Value],
    leases: &[Value],
    candidates: Vec<usize>,
    now: chrono::DateTime<Utc>,
) -> Result<usize, Error> {
    let mut bound = 0;
    for index in candidates {
        if reconcile_pod(client, pods, index, nodes, leases, now).await? {
            record_bind(&mut bound);
        }
    }
    Ok(bound)
}
/// Reconcile one snapshot's queued candidates.
///
/// # Errors
/// Returns the first Pod reconciliation failure.
async fn reconcile_candidates(
    client: &Client,
    pods: &mut [Value],
    nodes: &[Value],
    leases: &[Value],
    wanted: &HashSet<String>,
) -> Result<usize, Error> {
    let candidates = ordered_candidates(pods, Some(wanted));
    let now = chrono::DateTime::<Utc>::from(std::time::SystemTime::now());
    reconcile_indices(client, pods, nodes, leases, candidates, now).await
}
/// Reconcile the queued pending Pods against cached reflectors.
///
/// # Errors
/// Returns snapshot conversion or Pod reconciliation failures.
async fn reconcile_tick(
    client: &Client,
    pods: &reflector::Store<Pod>,
    nodes: &reflector::Store<Node>,
    leases: &reflector::Store<Lease>,
    pending: &mut Pending,
) -> Result<usize, Error> {
    let wanted = pending.drain();
    if wanted.is_empty() {
        return Ok(0);
    }
    let mut snapshot = tick_snapshots(pods, nodes, leases)?;
    reconcile_candidates(
        client,
        &mut snapshot.pods,
        &snapshot.nodes,
        &snapshot.leases,
        &wanted,
    )
    .await
}

fn enqueue_resync(pods: &reflector::Store<Pod>, pending: &mut Pending) {
    if let Ok(values) = snapshot_pods(pods) {
        pending.enqueue_pending(&values);
    }
}
/// Wait for the next reflector event or safety resync tick.
///
/// # Errors
/// Returns `Error::Snapshot` only when every reflector sender has closed.
async fn wait_for_wake(
    tick: &mut tokio::time::Interval,
    rx: &mut mpsc::Receiver<Wake>,
    pods: &reflector::Store<Pod>,
    pending: &mut Pending,
) -> Result<bool, Error> {
    tokio::select! {
        _ = tick.tick() => Ok(true),
        event = rx.recv() => {
            let Some(wake) = event else { return Err(Error::Snapshot); };
            handle_wake(wake, pods, pending);
            while let Ok(extra) = rx.try_recv() {
                handle_wake(extra, pods, pending);
            }
            Ok(false)
        }
    }
}
/// Run one bounded reconciliation cycle and report failures without stopping the loop.
async fn cycle(
    client: &Client,
    pods: &reflector::Store<Pod>,
    nodes: &reflector::Store<Node>,
    leases: &reflector::Store<Lease>,
    pending: &mut Pending,
) {
    match tokio::time::timeout(
        Duration::from_secs(60),
        reconcile_tick(client, pods, nodes, leases, pending),
    )
    .await
    {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => eprintln!("scheduler: {error}"),
        Err(_) => eprintln!("scheduler: API cycle deadline exceeded"),
    }
}

/// One event-driven scheduling loop per standalone server. Cancellation drops requests.
///
/// # Errors
/// Returns `Error::Snapshot` only when all reflector channels close.
pub async fn run(client: Client) -> Result<(), Error> {
    let (tx, mut rx) = mpsc::channel(64);
    let pods = spawn_pod_watch(client.clone(), tx.clone());
    let nodes = spawn_node_watch(client.clone(), tx.clone());
    let leases = spawn_lease_watch(client.clone(), tx);
    let mut pending = Pending::default();
    let mut tick = tokio::time::interval(SAFETY_RESYNC);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tick.tick().await;
    loop {
        if wait_for_wake(&mut tick, &mut rx, &pods, &mut pending).await? {
            enqueue_resync(&pods, &mut pending);
        }
        cycle(&client, &pods, &nodes, &leases, &mut pending).await;
    }
}

/// List one bounded API collection into JSON values.
///
/// # Errors
/// Returns API, serializer, or incomplete snapshot failures.
async fn list_objects<K>(api: &Api<K>, lp: &ListParams) -> Result<Vec<Value>, Error>
where
    K: Clone + std::fmt::Debug + serde::de::DeserializeOwned + serde::Serialize,
{
    let list = api.list(lp).await?;
    complete(&list.metadata.continue_, list.items.len())?;
    typed_values(&list.items)
}
/// Full LISTs avoid stale cache assumptions after restart or watch compaction.
/// A successful bind updates this cycle's reservations before the next candidate.
///
/// # Errors
/// Returns API, serialization, or incomplete snapshot failures.
pub async fn reconcile_once(client: Client) -> Result<usize, Error> {
    let lp = ListParams::default().limit(4096);
    let nodes = list_objects(&Api::<Node>::all(client.clone()), &lp).await?;
    let leases = list_objects(
        &Api::<Lease>::namespaced(client.clone(), "kube-node-lease"),
        &lp,
    )
    .await?;
    let mut objects = list_objects(&Api::<Pod>::all(client.clone()), &lp).await?;
    let candidates = ordered_candidates(&objects, None);
    let now = chrono::DateTime::<Utc>::from(std::time::SystemTime::now());
    reconcile_indices(&client, &mut objects, &nodes, &leases, candidates, now).await
}
fn condition_status(scheduled: bool) -> &'static str {
    if scheduled {
        "True"
    } else {
        "False"
    }
}
fn condition_message(scheduled: bool) -> &'static str {
    if scheduled {
        "bound by native h3s scheduler"
    } else {
        "no placement satisfying the supported scheduling constraints is available"
    }
}
fn condition_transition(conditions: &[Value], status: &str, now: &str) -> String {
    conditions
        .iter()
        .find(|c| c["type"] == "PodScheduled" && c["status"] == status)
        .and_then(|c| c["lastTransitionTime"].as_str())
        .unwrap_or(now)
        .to_owned()
}
/// Persist a Pod status replacement while treating 404/409 as benign retries.
///
/// # Errors
/// Returns serialization or non-conflict API failures.
async fn save_condition(api: &Api<Pod>, object: &Pod) -> Result<(), Error> {
    match api
        .replace_status(
            &object.name_any(),
            &PostParams::default(),
            serde_json::to_vec(object)?,
        )
        .await
    {
        Ok(_) => Ok(()),
        Err(kube::Error::Api(response)) if matches!(response.code, 404 | 409) => Ok(()),
        Err(error) => Err(error.into()),
    }
}
/// Replace a Pod's PodScheduled condition through the CAS status subresource.
///
/// # Errors
/// Returns API or serialization failures from the status replacement.
async fn condition(
    api: &Api<Pod>,
    mut pod: Value,
    scheduled: bool,
    reason: &str,
) -> Result<(), Error> {
    let status = condition_status(scheduled);
    let mut conditions = pod["status"]["conditions"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if conditions
        .iter()
        .any(|c| c["type"] == "PodScheduled" && c["status"] == status && c["reason"] == reason)
    {
        return Ok(());
    }
    let now = chrono::DateTime::<Utc>::from(std::time::SystemTime::now())
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let transition = condition_transition(&conditions, status, &now);
    conditions.retain(|c| c["type"] != "PodScheduled");
    conditions.push(json!({"type":"PodScheduled","status":status,"reason":reason,"message":condition_message(scheduled),"lastTransitionTime":transition}));
    pod["status"]["conditions"] = conditions.into();
    let object: Pod = serde_json::from_value(pod)?;
    save_condition(api, &object).await
}

#[cfg(test)]
mod metric_tests {
    use super::*;
    use k8s_openapi::api::core::v1::Pod as KubePod;
    use serde_json::json;
    use std::sync::Arc;

    #[test]
    fn successful_bind_increments_cycle_and_process_counters() {
        let before = binds();
        let mut cycle = 0;
        record_bind(&mut cycle);
        assert_eq!(cycle, 1);
        assert_eq!(binds(), before + 1);
    }

    #[test]
    /// # Panics
    /// Panics when a fixture assumption or assertion fails.
    fn pending_queue_deduplicates_forgets_and_drains() {
        let mut pending = Pending::default();
        pending.enqueue("");
        pending.enqueue("a");
        pending.enqueue("a");
        pending.enqueue("b");
        pending.forget("missing");
        pending.forget("a");
        let pods = vec![
            json!({"metadata":{"uid":"c"},"spec":{"containers":[{}]}}),
            json!({"metadata":{"uid":"d"},"spec":{"nodeName":"worker","containers":[{}]}}),
            json!({"metadata":{"uid":"e"},"spec":{"containers":[{}]},"status":{"phase":"Failed"}}),
        ];
        pending.enqueue_pending(&pods);
        let drained = pending.drain();
        assert!(!drained.contains(""), "empty uid ignored");
        assert!(!drained.contains("a"), "forgotten uid removed");
        assert!(drained.contains("b"), "queued uid retained");
        assert!(drained.contains("c"), "pending pod enqueued");
        assert!(!drained.contains("d"), "bound pod ignored");
        assert!(!drained.contains("e"), "terminal pod ignored");
        assert!(pending.drain().is_empty(), "drain clears queue");
    }

    #[test]
    /// # Panics
    /// Panics when a fixture assumption or assertion fails.
    fn wake_routes_pod_and_topology_changes() {
        let (store, _writer) = reflector::store::<KubePod>();
        let mut pending = Pending::default();
        handle_wake(
            Wake::Pod {
                uid: "pod-a".into(),
                pending: true,
            },
            &store,
            &mut pending,
        );
        assert!(pending.drain().contains("pod-a"));
        pending.enqueue("pod-b");
        handle_wake(
            Wake::Pod {
                uid: "pod-b".into(),
                pending: false,
            },
            &store,
            &mut pending,
        );
        assert!(pending.drain().is_empty());
        handle_wake(Wake::Nodes, &store, &mut pending);
        handle_wake(Wake::Leases, &store, &mut pending);
    }

    #[test]
    /// # Panics
    /// Panics when a fixture assumption or assertion fails.
    fn ordered_candidates_skips_missing_and_respects_wanted_set() {
        let objects = vec![
            json!({"metadata":{"uid":"low","creationTimestamp":"2026-01-01"},"spec":{"priority":1,"containers":[{}]}}),
            json!({"metadata":{"uid":"high","creationTimestamp":"2026-01-02"},"spec":{"priority":5,"containers":[{}]}}),
        ];
        let all = ordered_candidates(&objects, None);
        assert_eq!(all, vec![1, 0]);
        let mut wanted = HashSet::new();
        wanted.insert("low".to_owned());
        assert_eq!(ordered_candidates(&objects, Some(&wanted)), vec![0]);
        let empty: Vec<Value> = Vec::new();
        let mut only_index = ordered_candidates(&empty, None);
        only_index.push(99);
        only_index.sort_by_key(|index| {
            empty.get(*index).map(priority_key).unwrap_or((
                std::cmp::Reverse(0),
                String::new(),
                String::new(),
            ))
        });
        assert_eq!(only_index, vec![99]);
    }

    #[test]
    /// # Panics
    /// Panics when a fixture assumption or assertion fails.
    fn snapshot_validation_rejects_cursor_or_excess() {
        assert!(complete(&None, 4096).is_ok());
        assert!(complete(&Some(String::new()), 1).is_ok());
        assert!(matches!(
            complete(&Some("next".into()), 1),
            Err(Error::Snapshot)
        ));
        assert!(matches!(complete(&None, 4097), Err(Error::Snapshot)));
    }

    #[tokio::test]
    /// # Panics
    /// Panics when a fixture assumption or assertion fails.
    async fn watcher_forwarders_map_init_apply_delete_and_close() {
        let (tx, mut rx) = mpsc::channel(8);
        let Ok(pod) = serde_json::from_value::<KubePod>(json!({
            "metadata":{"name":"pending","namespace":"default","uid":"pod-1"},
            "spec":{"containers":[{}]}
        })) else {
            return;
        };
        assert!(forward_pod(watcher::Event::Init, &tx).await);
        assert!(forward_pod(watcher::Event::InitDone, &tx).await);
        assert!(forward_pod(watcher::Event::InitApply(pod.clone()), &tx).await);
        assert!(forward_pod(watcher::Event::Delete(pod.clone()), &tx).await);
        assert!(matches!(
            rx.try_recv(),
            Ok(Wake::Pod { uid, pending: true }) if uid == "pod-1"
        ));
        assert!(matches!(
            rx.try_recv(),
            Ok(Wake::Pod { uid, pending: false }) if uid == "pod-1"
        ));
        assert!(forward_change(watcher::Event::<KubePod>::Init, &tx, Wake::Nodes).await);
        assert!(forward_change(watcher::Event::<KubePod>::InitDone, &tx, Wake::Nodes).await);
        assert!(forward_change(watcher::Event::Apply(KubePod::default()), &tx, Wake::Nodes).await);
        assert!(matches!(rx.try_recv(), Ok(Wake::Nodes)));
        drop(rx);
        assert!(!forward_pod(watcher::Event::InitApply(pod), &tx).await);
        assert!(
            !forward_change(
                watcher::Event::Delete(KubePod::default()),
                &tx,
                Wake::Leases
            )
            .await
        );
    }

    #[tokio::test]
    /// # Panics
    /// Panics when a fixture assumption or assertion fails.
    async fn empty_reconcile_tick_is_a_noop() {
        let (pod_store, _pod_writer) = reflector::store::<KubePod>();
        let (node_store, _node_writer) = reflector::store::<Node>();
        let (lease_store, _lease_writer) = reflector::store::<Lease>();
        let mut pending = Pending::default();
        let Ok(uri) = "http://127.0.0.1:1".parse() else {
            return;
        };
        let Ok(client) = Client::try_from(kube::Config::new(uri)) else {
            return;
        };
        let result =
            reconcile_tick(&client, &pod_store, &node_store, &lease_store, &mut pending).await;
        assert!(matches!(result, Ok(0)));
    }

    struct FakeApi {
        client: Client,
        pod: Arc<std::sync::Mutex<Value>>,
        requests: Arc<std::sync::Mutex<Vec<String>>>,
        events: Arc<std::sync::Mutex<Vec<Value>>>,
    }

    /// # Panics
    /// Panics when a fixture assumption or assertion fails.
    async fn fake_api(pod: Value, node: Option<Value>, lease: Option<Value>) -> FakeApi {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let pod = Arc::new(std::sync::Mutex::new(pod));
        let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let server_pod = Arc::clone(&pod);
        let server_requests = Arc::clone(&requests);
        let server_events = Arc::clone(&events);
        let node = Arc::new(node);
        let lease = Arc::new(lease);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let pod = Arc::clone(&server_pod);
                let requests = Arc::clone(&server_requests);
                let events = Arc::clone(&server_events);
                let node = Arc::clone(&node);
                let lease = Arc::clone(&lease);
                tokio::spawn(async move {
                    let mut buffer = vec![0u8; 64 * 1024];
                    let Ok(size) = stream.read(&mut buffer).await else {
                        return;
                    };
                    if size == 0 {
                        return;
                    }
                    let text = String::from_utf8_lossy(buffer.get(..size).unwrap_or_default())
                        .into_owned();
                    let Some((head, body)) = text.split_once("\r\n\r\n") else {
                        return;
                    };
                    let mut lines = head.lines();
                    let mut request = lines.next().unwrap_or_default().split(' ');
                    let method = request.next().unwrap_or_default();
                    let target = request.next().unwrap_or_default();
                    let (path, query) = target.split_once('?').unwrap_or((target, ""));
                    requests.lock().unwrap().push(format!("{method} {path}"));
                    let response = if query.contains("watch=true") {
                        drop(stream
 .write_all(
                                b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ncontent-type: application/json\r\n\r\n",
                            )
 .await);
                        drop(stream.flush().await);
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        return;
                    } else if method == "POST" && path == "/api/v1/namespaces/default/events" {
                        let failure = pod
                            .lock()
                            .unwrap()
                            .pointer("/metadata/labels/event-failure")
                            .is_some();
                        if failure {
                            drop(stream.write_all(b"HTTP/1.1 500 Internal Server Error\r\ncontent-type: application/json\r\ncontent-length: 17\r\nconnection: close\r\n\r\n{\"kind\":\"Status\"}").await);
                            return;
                        }
                        let payload: Value =
                            serde_json::from_str(body).unwrap_or_else(|_| json!({}));
                        events.lock().unwrap().push(payload);
                        json!({"apiVersion":"v1","kind":"Event","metadata":{"name":"event-1","namespace":"default"}})
                    } else if method == "GET" && path == "/api/v1/pods" {
                        let current = pod.lock().unwrap().clone();
                        json!({"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"1"},"items":[current]})
                    } else if method == "GET" && path == "/api/v1/nodes" {
                        json!({"apiVersion":"v1","kind":"NodeList","metadata":{"resourceVersion":"1"},"items":node.as_ref().clone().into_iter().collect::<Vec<_>>()})
                    } else if method == "GET"
                        && path == "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases"
                    {
                        json!({"apiVersion":"coordination.k8s.io/v1","kind":"LeaseList","metadata":{"resourceVersion":"1"},"items":lease.as_ref().clone().into_iter().collect::<Vec<_>>()})
                    } else if method == "GET" && path == "/api/v1/namespaces/default/pods/worker" {
                        pod.lock().unwrap().clone()
                    } else if method == "POST"
                        && path == "/api/v1/namespaces/default/pods/worker/binding"
                    {
                        let payload: Value =
                            serde_json::from_str(body).unwrap_or_else(|_| json!({}));
                        let name = payload
                            .pointer("/target/name")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        let conflict = pod
                            .lock()
                            .unwrap()
                            .pointer("/metadata/labels/conflict")
                            .is_some();
                        let failure = pod
                            .lock()
                            .unwrap()
                            .pointer("/metadata/labels/error")
                            .is_some();
                        if conflict || failure {
                            let status = if conflict {
                                "409 Conflict"
                            } else {
                                "500 Internal Server Error"
                            };
                            let response = format!(
                                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: 17\r\nconnection: close\r\n\r\n{{\"kind\":\"Status\"}}"
                            );
                            drop(stream.write_all(response.as_bytes()).await);
                            return;
                        }
                        {
                            let mut guard = pod.lock().unwrap();
                            if let Some(spec) =
                                guard.pointer_mut("/spec").and_then(Value::as_object_mut)
                            {
                                spec.insert("nodeName".into(), name.into());
                            }
                        }
                        drop(stream
 .write_all(
                                b"HTTP/1.1 201 Created\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}",
                            )
 .await);
                        return;
                    } else if method == "PUT"
                        && path == "/api/v1/namespaces/default/pods/worker/status"
                    {
                        let payload: Value =
                            serde_json::from_str(body).unwrap_or_else(|_| json!({}));
                        if let Some(status) = payload
                            .pointer("/metadata/labels/status")
                            .and_then(Value::as_str)
                        {
                            if status != "200" {
                                let (code, reason, message) = match status {
                                    "404" => ("404 Not Found", "NotFound", "missing"),
                                    "409" => ("409 Conflict", "AlreadyExists", "changed"),
                                    _ => ("500 Internal Server Error", "InternalError", "failed"),
                                };
                                let body = format!(
                                    r#"{{"kind":"Status","status":"Failure","code":{},"reason":"{reason}","message":"{message}"}}"#,
                                    &code[..3]
                                );
                                let response = format!("HTTP/1.1 {code}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
                                drop(stream.write_all(response.as_bytes()).await);
                                return;
                            }
                        }
                        *pod.lock().unwrap() = payload.clone();
                        payload
                    } else {
                        drop(stream
 .write_all(
                                b"HTTP/1.1 404 Not Found\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}",
                            )
 .await);
                        return;
                    };
                    let bytes = serde_json::to_vec(&response).unwrap_or_default();
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        bytes.len()
                    );
                    drop(stream.write_all(reply.as_bytes()).await);
                    drop(stream.write_all(&bytes).await);
                });
            }
        });
        let uri = format!("http://{address}").parse().unwrap();
        let client = Client::try_from(kube::Config::new(uri)).unwrap();
        FakeApi {
            client,
            pod,
            requests,
            events,
        }
    }

    /// # Panics
    /// Panics when a fixture assumption or assertion fails.
    fn node_fixture() -> Value {
        json!({
            "apiVersion":"v1","kind":"Node",
            "metadata":{"name":"worker","uid":"node-1"},
            "spec":{},
            "status":{
                "allocatable":{"cpu":"4","memory":"8Gi","pods":"10"},
                "conditions":[{"type":"Ready","status":"True"}]
            }
        })
    }

    /// # Panics
    /// Panics when a fixture assumption or assertion fails.
    fn lease_fixture() -> Value {
        let now = chrono::DateTime::<Utc>::from(std::time::SystemTime::now());
        json!({
            "apiVersion":"coordination.k8s.io/v1","kind":"Lease",
            "metadata":{"name":"worker","namespace":"kube-node-lease","ownerReferences":[{"apiVersion":"v1","kind":"Node","uid":"node-1"}]},
            "spec":{"holderIdentity":"worker","leaseDurationSeconds":40,"renewTime":now.to_rfc3339()}
        })
    }

    /// # Panics
    /// Panics when a fixture assumption or assertion fails.
    fn pending_pod_fixture() -> Value {
        json!({
            "apiVersion":"v1","kind":"Pod",
            "metadata":{"name":"worker","namespace":"default","uid":"pod-1","resourceVersion":"1"},
            "spec":{"containers":[{"name":"web","resources":{"limits":{"cpu":"500m","memory":"64Mi"}}}]}
        })
    }
    fn pending_pod_with_status(status: &str) -> Value {
        json!({
            "apiVersion":"v1","kind":"Pod",
            "metadata":{"name":"worker","namespace":"default","uid":"pod-1","resourceVersion":"1","labels":{"status":status}},
            "spec":{"containers":[{"name":"web","resources":{"limits":{"cpu":"500m","memory":"64Mi"}}}]}
        })
    }
    fn pending_pod_with_other_condition() -> Value {
        json!({
            "apiVersion":"v1","kind":"Pod",
            "metadata":{"name":"worker","namespace":"default","uid":"pod-1","resourceVersion":"1"},
            "spec":{"containers":[{"name":"web","resources":{"limits":{"cpu":"500m","memory":"64Mi"}}}]},
            "status":{"conditions":[{"type":"Ready","status":"True"}]}
        })
    }

    #[tokio::test]
    /// # Panics
    /// Panics when a fixture assumption or assertion fails.
    async fn reconcile_once_binds_node_and_updates_condition() {
        let api = fake_api(
            pending_pod_fixture(),
            Some(node_fixture()),
            Some(lease_fixture()),
        )
        .await;
        let bound = reconcile_once(api.client.clone()).await.unwrap();
        assert_eq!(bound, 1, "one pending pod is bound");
        let pod = api.pod.lock().unwrap().clone();
        assert_eq!(pod.pointer("/spec/nodeName"), Some(&json!("worker")));
        assert_eq!(
            pod.pointer("/status/conditions/0/reason"),
            Some(&json!("Scheduled")),
            "{pod}"
        );
        let requests = api.requests.lock().unwrap().clone();
        assert!(requests
            .iter()
            .any(|path| path == "POST /api/v1/namespaces/default/pods/worker/binding"));
        assert!(requests
            .iter()
            .any(|path| path == "PUT /api/v1/namespaces/default/pods/worker/status"));
    }

    #[tokio::test]
    /// # Panics
    /// Panics when a fixture assumption or assertion fails.
    async fn reconcile_once_marks_unschedulable_pod() {
        let api = fake_api(pending_pod_fixture(), None, None).await;
        let bound = reconcile_once(api.client.clone()).await.unwrap();
        assert_eq!(bound, 0, "no node selected");
        let pod = api.pod.lock().unwrap().clone();
        assert_eq!(
            pod.pointer("/status/conditions/0/status"),
            Some(&json!("False"))
        );
        assert_eq!(
            pod.pointer("/status/conditions/0/reason"),
            Some(&json!("Unschedulable"))
        );
    }

    /// # Panics
    /// Panics when events are not recorded within the deadline.
    async fn wait_for_events(api: &FakeApi, expected: usize) -> Vec<Value> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let events = api.events.lock().unwrap().clone();
            if events.len() >= expected || tokio::time::Instant::now() >= deadline {
                return events;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    /// # Panics
    /// Panics when a scheduled event payload or emission fails.
    async fn reconcile_once_emits_scheduled_event() {
        let api = fake_api(
            pending_pod_fixture(),
            Some(node_fixture()),
            Some(lease_fixture()),
        )
        .await;
        assert_eq!(
            reconcile_once(api.client.clone()).await.unwrap(),
            1,
            "one bound pod"
        );
        let events = wait_for_events(&api, 1).await;
        let event = events.first().unwrap();
        assert_eq!(event.pointer("/type"), Some(&json!("Normal")), "type");
        assert_eq!(
            event.pointer("/reason"),
            Some(&json!("Scheduled")),
            "reason"
        );
        assert_eq!(
            event.pointer("/involvedObject/name"),
            Some(&json!("worker")),
            "involved name"
        );
        assert_eq!(
            event.pointer("/involvedObject/uid"),
            Some(&json!("pod-1")),
            "involved uid"
        );
        assert_eq!(
            event.pointer("/reportingComponent"),
            Some(&json!("h3s-scheduler")),
            "reporter"
        );
        let first = event.pointer("/firstTimestamp").and_then(Value::as_str);
        let last = event.pointer("/lastTimestamp").and_then(Value::as_str);
        let stamps = first.is_some_and(|v| chrono::DateTime::parse_from_rfc3339(v).is_ok())
            && last.is_some_and(|v| chrono::DateTime::parse_from_rfc3339(v).is_ok());
        assert!(stamps, "first and last timestamps");
    }

    #[tokio::test]
    /// # Panics
    /// Panics when a FailedScheduling event payload or emission fails.
    async fn reconcile_once_emits_failed_scheduling_event() {
        let api = fake_api(pending_pod_fixture(), None, None).await;
        assert_eq!(
            reconcile_once(api.client.clone()).await.unwrap(),
            0,
            "no placement"
        );
        let events = wait_for_events(&api, 1).await;
        let event = events.first().unwrap();
        assert_eq!(event.pointer("/type"), Some(&json!("Warning")), "type");
        assert_eq!(
            event.pointer("/reason"),
            Some(&json!("FailedScheduling")),
            "reason"
        );
        assert_eq!(
            event.pointer("/source/component"),
            Some(&json!("h3s-scheduler")),
            "source component"
        );
        assert!(
            event
                .pointer("/message")
                .and_then(Value::as_str)
                .is_some_and(|m| m.contains("Unschedulable")),
            "message"
        );
    }

    #[tokio::test]
    /// # Panics
    /// Panics when an event post failure changes scheduling success.
    async fn reconcile_once_schedules_when_event_post_fails() {
        let mut pod = pending_pod_fixture();
        if let Some(metadata) = pod.get_mut("metadata").and_then(Value::as_object_mut) {
            metadata.insert("labels".into(), json!({"event-failure": "true"}));
        }
        let api = fake_api(pod, Some(node_fixture()), Some(lease_fixture())).await;
        let bound = reconcile_once(api.client.clone()).await.unwrap();
        assert_eq!(bound, 1, "binding succeeds despite event failure");
        assert_eq!(
            api.pod.lock().unwrap().pointer("/spec/nodeName"),
            Some(&json!("worker")),
            "pod remains bound"
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !api
            .requests
            .lock()
            .unwrap()
            .iter()
            .any(|path| path == "POST /api/v1/namespaces/default/events")
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "event post was attempted"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    /// # Panics
    /// Panics when a fixture assumption or assertion fails.
    async fn run_binds_initial_pending_pod_from_watch_reflectors() {
        let api = fake_api(
            pending_pod_fixture(),
            Some(node_fixture()),
            Some(lease_fixture()),
        )
        .await;
        let task = tokio::spawn(run(api.client.clone()));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            if api.pod.lock().unwrap().pointer("/spec/nodeName") == Some(&json!("worker")) {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "pending pod was not bound by event-driven scheduler"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        task.abort();
        drop(task.await);
    }

    /// # Panics
    /// Panics when binding conflict or server failure handling diverges from the retry contract.
    #[tokio::test]
    async fn reconcile_once_handles_binding_conflict_and_server_failure() {
        let mut conflict = pending_pod_fixture();
        if let Some(metadata) = conflict.get_mut("metadata").and_then(Value::as_object_mut) {
            metadata.insert("labels".into(), json!({"conflict": "true"}));
        }
        let api = fake_api(conflict, Some(node_fixture()), Some(lease_fixture())).await;
        let bound = reconcile_once(api.client.clone()).await.unwrap();
        assert_eq!(bound, 0, "409 binding conflict is retryable, not fatal");
        assert!(api
            .pod
            .lock()
            .unwrap()
            .pointer("/spec/nodeName")
            .is_none_or(Value::is_null));
        let mut failure = pending_pod_fixture();
        if let Some(metadata) = failure.get_mut("metadata").and_then(Value::as_object_mut) {
            metadata.insert("labels".into(), json!({"error": "true"}));
        }
        let api = fake_api(failure, Some(node_fixture()), Some(lease_fixture())).await;
        let result = reconcile_once(api.client).await;
        assert!(result.is_err(), "unexpected binding failure is returned");
    }

    /// # Panics
    /// Panics when direct binding payload construction loses metadata fields.
    #[test]
    fn binding_object_preserves_metadata_and_defaults_missing_fields() {
        let pod = pending_pod_fixture();
        let binding = binding_object(&pod, "worker", "node-a").unwrap();
        let value = serde_json::to_value(binding).unwrap();
        assert_eq!(value.pointer("/metadata/name"), Some(&json!("worker")));
        assert_eq!(value.pointer("/target/name"), Some(&json!("node-a")));
        let sparse = json!({"metadata":{}});
        let binding = binding_object(&sparse, "worker", "node-a").unwrap();
        let value = serde_json::to_value(binding).unwrap();
        assert_eq!(value.pointer("/metadata/namespace"), Some(&json!("")));
        assert!(value.pointer("/metadata/uid").is_none_or(Value::is_null));
    }

    /// # Panics
    /// Panics when wake selection does not prefer queued events or report closed channels.
    #[tokio::test]
    async fn wait_for_wake_handles_tick_events_batches_and_channel_close() {
        let (store, _writer) = reflector::store::<KubePod>();
        let mut pending = Pending::default();
        let (tx, mut rx) = mpsc::channel(4);
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        let first = tokio::time::timeout(
            Duration::from_secs(1),
            wait_for_wake(&mut tick, &mut rx, &store, &mut pending),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(first, "initial interval tick triggers resync");
        tx.send(Wake::Pod {
            uid: "queued".into(),
            pending: true,
        })
        .await
        .unwrap();
        tx.send(Wake::Nodes).await.unwrap();
        let second = tokio::time::timeout(
            Duration::from_secs(1),
            wait_for_wake(&mut tick, &mut rx, &store, &mut pending),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(!second, "queued wake drains events");
        assert!(pending.drain().contains("queued"));
        drop(tx);
        let closed = tokio::time::timeout(
            Duration::from_secs(1),
            wait_for_wake(&mut tick, &mut rx, &store, &mut pending),
        )
        .await
        .unwrap();
        assert!(matches!(closed, Err(Error::Snapshot)));
        enqueue_resync(&store, &mut pending);
    }
    #[test]
    /// # Panics
    fn mark_bound_updates_local_node_placement_and_condition_helpers_cover_edges() {
        let mut objects = vec![json!({"metadata":{"name":"worker"},"spec":{}})];
        mark_bound(&mut objects, 0, "node-a");
        assert_eq!(
            objects
                .first()
                .and_then(|obj| obj.pointer("/spec/nodeName")),
            Some(&json!("node-a"))
        );
        mark_bound(&mut objects, 99, "ignored");
        assert!(condition_message(true).contains("bound"));
        assert!(condition_message(false).contains("no placement"));
        let conditions = vec![
            json!({"type":"PodScheduled","status":"True","reason":"Scheduled","lastTransitionTime":"2020-01-01T00:00:00Z"}),
            json!({"type":"PodScheduled","status":"False","reason":"Unschedulable","lastTransitionTime":"2021-01-01T00:00:00Z"}),
        ];
        assert_eq!(
            condition_transition(&conditions, "True", "now"),
            "2020-01-01T00:00:00Z"
        );
        assert_eq!(
            condition_transition(&conditions, "False", "now"),
            "2021-01-01T00:00:00Z"
        );
        assert_eq!(condition_transition(&conditions, "Unknown", "now"), "now");
        assert_eq!(condition_transition(&[], "True", "now"), "now");
    }
    #[tokio::test]
    /// # Panics
    async fn enqueue_resync_reads_pending_pods_from_reflector_store() {
        use futures_util::StreamExt;
        let (store, writer) = reflector::store::<KubePod>();
        let pod: KubePod = serde_json::from_value(pending_pod_fixture()).unwrap();
        let stream = reflector(
            writer,
            futures_util::stream::iter(vec![
                Ok::<_, watcher::Error>(watcher::Event::Init),
                Ok::<_, watcher::Error>(watcher::Event::InitApply(pod)),
                Ok::<_, watcher::Error>(watcher::Event::InitDone),
            ]),
        );
        let mut stream = std::pin::pin!(stream);
        while stream.next().await.is_some() {}
        let mut pending = Pending::default();
        enqueue_resync(&store, &mut pending);
        assert!(pending.drain().contains("pod-1"));
    }
    #[tokio::test]
    /// # Panics
    async fn save_condition_ignores_missing_or_conflicted_status_and_reports_server_error() {
        for status in ["404", "409"] {
            let api = fake_api(
                pending_pod_with_status(status),
                Some(node_fixture()),
                Some(lease_fixture()),
            )
            .await;
            assert_eq!(reconcile_once(api.client).await.unwrap(), 1);
        }
        let api = fake_api(
            pending_pod_with_status("500"),
            Some(node_fixture()),
            Some(lease_fixture()),
        )
        .await;
        assert!(reconcile_once(api.client).await.is_err());
    }
    #[tokio::test]
    /// # Panics
    async fn condition_writes_when_pod_only_has_unrelated_condition() {
        let api = fake_api(pending_pod_with_other_condition(), None, None).await;
        assert_eq!(reconcile_once(api.client).await.unwrap(), 0);
        assert!(api
            .requests
            .lock()
            .unwrap()
            .iter()
            .any(|request| request == "PUT /api/v1/namespaces/default/pods/worker/status"));
        let pod = api.pod.lock().unwrap().clone();
        let conditions = pod
            .pointer("/status/conditions")
            .and_then(Value::as_array)
            .unwrap();
        assert_eq!(conditions.len(), 2);
        assert!(conditions
            .iter()
            .any(|condition| condition.pointer("/type").and_then(Value::as_str) == Some("Ready")));
        assert!(conditions.iter().any(|condition| condition
            .pointer("/type")
            .and_then(Value::as_str)
            == Some("PodScheduled")));
    }
}
