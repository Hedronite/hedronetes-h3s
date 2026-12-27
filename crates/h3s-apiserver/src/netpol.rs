//! Sanitized, node-bound `GET /v1-h3s/netpol` projection for `NetworkPolicy` enforcement.
use crate::{Api, Failure, Result, WatchGuard};
use axum::{
    body::Body,
    http::{Method, Request, Uri},
    response::{IntoResponse, Response},
    Json,
};
use futures_util::{stream, FutureExt, StreamExt};
use h3s_storage::{EventKind, ListSelect, ResourceVersion, WatchEvent, WatchSelect, WatchStream};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    sync::Arc,
    time::Duration,
};
use tokio::time::Instant;

const PAGE_LIMIT: usize = 500;
const PODS_PREFIX: &str = "/registry/pods/";
const NS_PREFIX: &str = "/registry/namespaces/";
const NETPOL_PREFIX: &str = "/registry/networkpolicies/";

struct NetpolQuery {
    watch: bool,
    timeout: Option<Duration>,
}

/// # Errors
fn parse_watch_flag(value: &str) -> Result<bool> {
    match value {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(Failure::new(400, "BadRequest", "invalid watch flag")),
    }
}

/// # Errors
fn parse_timeout(value: &str) -> Result<Duration> {
    let secs = value
        .parse::<u64>()
        .map_err(|err| Failure::new(400, "BadRequest", format!("invalid timeoutSeconds: {err}")))?;
    Ok(Duration::from_secs(secs))
}

impl NetpolQuery {
    /// # Errors
    fn apply(&mut self, key: &str, value: &str) -> Result<()> {
        match key {
            "watch" => self.watch = parse_watch_flag(value)?,
            "timeoutSeconds" => self.timeout = Some(parse_timeout(value)?),
            _ => {
                return Err(Failure::new(
                    400,
                    "BadRequest",
                    format!("unsupported netpol query parameter: {key}"),
                ));
            }
        }
        Ok(())
    }

    /// # Errors
    fn parse(uri: &Uri) -> Result<Self> {
        let mut out = Self {
            watch: false,
            timeout: None,
        };
        for (key, value) in crate::http::Query::parse(uri)?.params {
            out.apply(&key, &value)?;
        }
        Ok(out)
    }
}

fn is_netpol_key(key: &str) -> bool {
    key.starts_with(PODS_PREFIX) || key.starts_with(NS_PREFIX) || key.starts_with(NETPOL_PREFIX)
}

fn extract_labels(obj: &Value) -> BTreeMap<String, String> {
    let mut labels = BTreeMap::new();
    let Some(map) = obj.pointer("/metadata/labels").and_then(Value::as_object) else {
        return labels;
    };
    for (k, v) in map {
        if let Some(s) = v.as_str() {
            labels.insert(k.clone(), s.to_owned());
        }
    }
    labels
}

fn collect_container_ports(list: Option<&Vec<Value>>, out: &mut BTreeSet<(u16, String, String)>) {
    for c in list.into_iter().flatten() {
        for p in c
            .get("ports")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(port) = p
                .get("containerPort")
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok())
            else {
                continue;
            };
            let proto = p.get("protocol").and_then(Value::as_str).unwrap_or("TCP");
            let name = p.get("name").and_then(Value::as_str).unwrap_or("");
            out.insert((port, proto.to_owned(), name.to_owned()));
        }
    }
}

fn extract_ports(pod: &Value) -> Vec<Value> {
    let mut set = BTreeSet::new();
    collect_container_ports(
        pod.pointer("/spec/containers").and_then(Value::as_array),
        &mut set,
    );
    collect_container_ports(
        pod.pointer("/spec/initContainers")
            .and_then(Value::as_array),
        &mut set,
    );
    set.into_iter()
        .map(|(port, protocol, name)| {
            if name.is_empty() {
                json!({"port": port, "protocol": protocol})
            } else {
                json!({"name": name, "port": port, "protocol": protocol})
            }
        })
        .collect()
}

fn valid_pod_ipv4(pod: &Value) -> Option<String> {
    let raw = pod.pointer("/status/podIP").and_then(Value::as_str)?;
    let ip: Ipv4Addr = raw.parse().ok()?;
    (!ip.is_unspecified() && !ip.is_loopback()).then(|| ip.to_string())
}

fn format_pod_item(is_local: bool, ns: &str, name: &str, ip: &str, pod: &Value) -> Value {
    let labels = extract_labels(pod);
    let ports = extract_ports(pod);
    if is_local {
        json!({"namespace": ns, "name": name, "ip": ip, "labels": labels, "ports": ports})
    } else {
        json!({"namespace": ns, "ip": ip, "labels": labels, "ports": ports})
    }
}

fn project_pod(pod: &Value, node: &str) -> Option<(bool, Value)> {
    let ip = valid_pod_ipv4(pod)?;
    let ns = pod.pointer("/metadata/namespace").and_then(Value::as_str)?;
    let name = pod.pointer("/metadata/name").and_then(Value::as_str)?;
    let is_local = pod.pointer("/spec/nodeName").and_then(Value::as_str) == Some(node);
    if is_local && pod.pointer("/spec/hostNetwork") == Some(&Value::Bool(true)) {
        return None;
    }
    Some((is_local, format_pod_item(is_local, ns, name, &ip, pod)))
}

fn project_namespace(ns: &Value) -> Option<Value> {
    let name = ns.pointer("/metadata/name").and_then(Value::as_str)?;
    Some(json!({"name": name, "labels": extract_labels(ns)}))
}

fn project_policy(np: &Value) -> Option<Value> {
    let name = np.pointer("/metadata/name").and_then(Value::as_str)?;
    let ns = np.pointer("/metadata/namespace").and_then(Value::as_str)?;
    let spec = np.get("spec").cloned().unwrap_or_else(|| json!({}));
    Some(json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": name, "namespace": ns},
        "spec": spec
    }))
}

fn str_field<'a>(v: &'a Value, ptr: &str) -> &'a str {
    v.pointer(ptr).and_then(Value::as_str).unwrap_or("")
}

fn sort_projection(local: &mut [Value], peers: &mut [Value], nss: &mut [Value], nps: &mut [Value]) {
    local.sort_by(|a, b| {
        (
            str_field(a, "/namespace"),
            str_field(a, "/ip"),
            str_field(a, "/name"),
        )
            .cmp(&(
                str_field(b, "/namespace"),
                str_field(b, "/ip"),
                str_field(b, "/name"),
            ))
    });
    peers.sort_by(|a, b| {
        (str_field(a, "/namespace"), str_field(a, "/ip"))
            .cmp(&(str_field(b, "/namespace"), str_field(b, "/ip")))
    });
    nss.sort_by(|a, b| str_field(a, "/name").cmp(str_field(b, "/name")));
    nps.sort_by(|a, b| {
        (
            str_field(a, "/metadata/namespace"),
            str_field(a, "/metadata/name"),
        )
            .cmp(&(
                str_field(b, "/metadata/namespace"),
                str_field(b, "/metadata/name"),
            ))
    });
}

fn build_projection(
    node: &str,
    rv: ResourceVersion,
    pods: &[Value],
    namespaces: &[Value],
    policies: &[Value],
) -> (Value, String) {
    let mut local = Vec::new();
    let mut peers = Vec::new();
    for pod in pods {
        if let Some((is_local, item)) = project_pod(pod, node) {
            if is_local {
                local.push(item);
            } else {
                peers.push(item);
            }
        }
    }
    let mut nss: Vec<Value> = namespaces.iter().filter_map(project_namespace).collect();
    let mut nps: Vec<Value> = policies.iter().filter_map(project_policy).collect();
    sort_projection(&mut local, &mut peers, &mut nss, &mut nps);
    let body = json!({
        "nodeName": node,
        "localPods": local,
        "peerPods": peers,
        "namespaces": nss,
        "networkPolicies": nps
    });
    let key = body.to_string();
    let mut snap = body;
    if let Some(map) = snap.as_object_mut() {
        map.insert("resourceVersion".into(), json!(rv.to_string()));
    }
    (snap, key)
}

/// # Errors
async fn list_prefix(api: &Api, prefix: &str) -> Result<(Vec<Value>, ResourceVersion)> {
    let mut out = Vec::new();
    let mut start_after = None;
    let mut at_rv = None;
    loop {
        let sel = ListSelect {
            prefix: prefix.to_owned(),
            at_revision: at_rv,
            start_after,
            limit: PAGE_LIMIT,
        };
        let page =
            api.store.list(sel).await.map_err(|e| {
                Failure::new(500, "InternalError", format!("netpol list failed: {e}"))
            })?;
        let rv = at_rv.unwrap_or(page.revision);
        at_rv = Some(rv);
        for item in page.items {
            if let Ok(val) = serde_json::from_slice::<Value>(&item.value) {
                out.push(val);
            }
        }
        let Some(next) = page.next_after else {
            return Ok((out, rv));
        };
        start_after = Some(next);
    }
}

/// # Errors
async fn load_snapshot(api: &Api, node: &str) -> Result<(Value, String, ResourceVersion)> {
    let (pods, r_pods) = list_prefix(api, PODS_PREFIX).await?;
    let (nss, r_ns) = list_prefix(api, NS_PREFIX).await?;
    let (nps, r_np) = list_prefix(api, NETPOL_PREFIX).await?;
    let cursor = r_pods.min(r_ns).min(r_np);
    let max_rv = r_pods.max(r_ns).max(r_np);
    let (snap, key) = build_projection(node, max_rv, &pods, &nss, &nps);
    Ok((snap, key, cursor))
}

fn event_matches(event: &WatchEvent) -> bool {
    if event.kind == EventKind::Bookmark {
        return false;
    }
    let obj_hit = event
        .object
        .as_ref()
        .is_some_and(|o| is_netpol_key(o.key.as_str()));
    let prev_hit = event
        .previous
        .as_ref()
        .is_some_and(|o| is_netpol_key(o.key.as_str()));
    obj_hit || prev_hit
}

fn drain_queued(stream: &mut WatchStream) -> bool {
    let mut relevant = false;
    while let Some(Some(Ok(ev))) = stream.next().now_or_never() {
        relevant |= event_matches(&ev);
    }
    relevant
}

struct WatchState {
    api: Api,
    node: String,
    stream: WatchStream,
    deadline: Option<Instant>,
    last_key: String,
    initial: Option<String>,
    _guard: WatchGuard,
}

async fn await_watch_event(
    stream: &mut WatchStream,
    deadline: Option<Instant>,
) -> Option<WatchEvent> {
    let next = match deadline {
        Some(at) => tokio::time::timeout_at(at, stream.next()).await.ok()?,
        None => stream.next().await,
    };
    next?.ok()
}

async fn next_relevant_event(stream: &mut WatchStream, deadline: Option<Instant>) -> bool {
    while let Some(ev) = await_watch_event(stream, deadline).await {
        let hit = event_matches(&ev);
        let more = drain_queued(stream);
        if hit || more {
            return true;
        }
    }
    false
}

async fn step_watch(
    mut st: WatchState,
) -> Option<(std::result::Result<String, std::io::Error>, WatchState)> {
    if let Some(line) = st.initial.take() {
        return Some((Ok(line), st));
    }
    loop {
        if !next_relevant_event(&mut st.stream, st.deadline).await {
            return None;
        }
        let Ok((snap, key, _)) = load_snapshot(&st.api, &st.node).await else {
            return None;
        };
        if key != st.last_key {
            st.last_key = key;
            let line = format!("{snap}\n");
            return Some((Ok(line), st));
        }
    }
}

/// # Errors
async fn serve_watch(api: &Api, node: &str, timeout: Option<Duration>) -> Result<Response> {
    let (snap, key, cursor) = load_snapshot(api, node).await?;
    let watch = api
        .store
        .watch(WatchSelect::new("/registry/", Some(cursor)))
        .await
        .map_err(|e| Failure::new(500, "InternalError", format!("netpol watch failed: {e}")))?;
    api.watches
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let state = WatchState {
        api: api.clone(),
        node: node.to_owned(),
        stream: watch,
        deadline: timeout.map(|d| Instant::now() + d),
        last_key: key,
        initial: Some(format!("{snap}\n")),
        _guard: WatchGuard(Arc::clone(&api.watches)),
    };
    Ok((
        [("content-type", "application/x-ndjson")],
        Body::from_stream(stream::unfold(state, step_watch)),
    )
        .into_response())
}

/// Serves the sanitized, node-bound `GET /v1-h3s/netpol` projection (and `?watch=true`).
///
/// # Errors
/// Returns `405` for non-GET methods, `403` for non-node callers, `400` for bad query
/// parameters, or `500` when the underlying store read/watch fails.
pub(crate) async fn handle(
    api: &Api,
    user: &h3s_auth::User,
    request: Request<Body>,
) -> Result<Response> {
    if request.method() != Method::GET {
        return Err(Failure::new(
            405,
            "MethodNotAllowed",
            "netpol projection requires GET",
        ));
    }
    let node = crate::bootstrap::require_node_caller(user, "netpol projection")?;
    let query = NetpolQuery::parse(request.uri())?;
    if query.watch {
        return serve_watch(api, node, query.timeout).await;
    }
    let (snap, _, _) = load_snapshot(api, node).await?;
    Ok(Json(snap).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use h3s_storage::{StoreKey, StoredObject};

    /// # Panics
    /// Panics if query parsing rejects valid flags or accepts invalid parameters.
    #[test]
    fn query_parsing_and_key_matching_hold() {
        let u1: Uri = "/v1-h3s/netpol?watch=true&timeoutSeconds=5"
            .parse()
            .expect("uri");
        let q1 = NetpolQuery::parse(&u1).expect("parse");
        assert!(q1.watch && q1.timeout == Some(Duration::from_secs(5)));
        let u2: Uri = "/v1-h3s/netpol?watch=0".parse().expect("uri");
        assert!(!NetpolQuery::parse(&u2).expect("parse").watch);
        let u2b: Uri = "/v1-h3s/netpol?watch=1".parse().expect("uri");
        assert!(NetpolQuery::parse(&u2b).expect("parse").watch);
        let u2c: Uri = "/v1-h3s/netpol?watch=false".parse().expect("uri");
        assert!(!NetpolQuery::parse(&u2c).expect("parse").watch);
        let u3: Uri = "/v1-h3s/netpol?watch=maybe".parse().expect("uri");
        assert!(NetpolQuery::parse(&u3).is_err());
        let u4: Uri = "/v1-h3s/netpol?timeoutSeconds=abc".parse().expect("uri");
        assert!(NetpolQuery::parse(&u4).is_err());
        let u5: Uri = "/v1-h3s/netpol?extra=1".parse().expect("uri");
        assert!(NetpolQuery::parse(&u5).is_err());
        assert!(is_netpol_key("/registry/pods/default/a"));
        assert!(is_netpol_key("/registry/namespaces/default"));
        assert!(is_netpol_key("/registry/networkpolicies/default/p"));
        assert!(!is_netpol_key("/registry/configmaps/default/c"));
    }

    fn sample_proj_pods() -> Vec<Value> {
        vec![
            json!({"metadata":{"name":"b","namespace":"z","labels":{"a":"1"}},"spec":{"nodeName":"w1","containers":[{"ports":[{"containerPort":80,"name":"http"},{"containerPort":53,"protocol":"UDP"}]}]},"status":{"podIP":"10.42.0.9"}}),
            json!({"metadata":{"name":"a","namespace":"z"},"spec":{"nodeName":"w1"},"status":{"podIP":"10.42.0.2"}}),
            json!({"metadata":{"name":"hn","namespace":"z"},"spec":{"nodeName":"w1","hostNetwork":true},"status":{"podIP":"10.42.0.3"}}),
            json!({"metadata":{"name":"lo","namespace":"z"},"spec":{"nodeName":"w1"},"status":{"podIP":"127.0.0.1"}}),
            json!({"metadata":{"name":"unspec","namespace":"z"},"spec":{"nodeName":"w1"},"status":{"podIP":"0.0.0.0"}}),
            json!({"metadata":{"name":"v6","namespace":"z"},"spec":{"nodeName":"w1"},"status":{"podIP":"fd00::1"}}),
            json!({"metadata":{"name":"p2","namespace":"a"},"spec":{"nodeName":"w2"},"status":{"podIP":"10.42.1.2"}}),
        ]
    }

    /// # Panics
    /// Panics if `build_projection` leaks fields, includes `hostNetwork`, or fails to sort.
    #[test]
    fn projection_filters_host_network_ipv4_and_sorts_deterministically() {
        let pods = sample_proj_pods();
        let nss = vec![
            json!({"metadata":{"name":"z","labels":{"env":"prod"}}}),
            json!({"metadata":{"name":"a","labels":{"num":1}}}),
        ];
        let nps = vec![
            json!({"metadata":{"name":"p2","namespace":"z","annotations":{"x":"y"}},"spec":{"podSelector":{}}}),
            json!({"metadata":{"name":"p1","namespace":"a"},"spec":{}}),
        ];
        let (snap, key) = build_projection("w1", 42, &pods, &nss, &nps);
        assert_eq!(snap.get("resourceVersion"), Some(&json!("42")));
        assert!(!key.contains("resourceVersion"));
        assert_eq!(snap.pointer("/localPods/0/name"), Some(&json!("a")));
        assert_eq!(snap.pointer("/localPods/1/name"), Some(&json!("b")));
        assert_eq!(snap.pointer("/localPods/1/ports/0/port"), Some(&json!(53)));
        assert!(snap.pointer("/localPods/1/ports/0/name").is_none());
        assert_eq!(
            snap.pointer("/localPods/1/ports/1/name"),
            Some(&json!("http"))
        );
        assert_eq!(
            snap.get("localPods")
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(2)
        );
        assert_eq!(
            snap.get("peerPods").and_then(Value::as_array).map(Vec::len),
            Some(1)
        );
        assert!(snap
            .pointer("/networkPolicies/0/metadata/annotations")
            .is_none());
        assert_eq!(snap.pointer("/namespaces/0/name"), Some(&json!("a")));
        assert_eq!(snap.pointer("/namespaces/0/labels"), Some(&json!({})));
    }

    /// # Panics
    /// Panics if `event_matches` accepts bookmarks or ignores relevant deletions.
    #[test]
    fn event_matches_filters_bookmarks_and_matches_object_or_previous() {
        let obj = StoredObject {
            key: StoreKey::new("/registry/pods/default/p1").expect("key"),
            value: vec![],
            revision: 1,
        };
        let other = StoredObject {
            key: StoreKey::new("/registry/secrets/default/s1").expect("key"),
            value: vec![],
            revision: 1,
        };
        assert!(!event_matches(&WatchEvent {
            previous: None,
            kind: EventKind::Bookmark,
            revision: 1,
            object: Some(obj.clone())
        }));
        assert!(event_matches(&WatchEvent {
            previous: None,
            kind: EventKind::Added,
            revision: 1,
            object: Some(obj.clone())
        }));
        assert!(event_matches(&WatchEvent {
            previous: Some(obj),
            kind: EventKind::Deleted,
            revision: 1,
            object: None
        }));
        assert!(!event_matches(&WatchEvent {
            previous: None,
            kind: EventKind::Added,
            revision: 1,
            object: Some(other)
        }));
    }

    /// # Panics
    /// Panics if `drain_queued` drops a queued relevant event or reports an empty stream.
    #[test]
    fn drain_queued_detects_ready_relevant_event_and_false_when_empty() {
        let obj = StoredObject {
            key: StoreKey::new("/registry/pods/default/p1").expect("key"),
            value: vec![],
            revision: 1,
        };
        let ev = WatchEvent {
            previous: None,
            kind: EventKind::Added,
            revision: 1,
            object: Some(obj),
        };
        let mut empty: WatchStream = Box::pin(futures_util::stream::empty());
        assert!(!drain_queued(&mut empty), "empty stream returns false");
        let mut ready: WatchStream = Box::pin(futures_util::stream::iter([Ok(ev)]));
        assert!(
            drain_queued(&mut ready),
            "queued relevant event returns true"
        );
    }
}
