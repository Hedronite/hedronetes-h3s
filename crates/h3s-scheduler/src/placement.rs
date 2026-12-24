use super::ValueAt;
use chrono::{DateTime, Utc};
use h3s_api::quantity::Quantity;
use serde_json::Value;
fn array(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}
fn populated(v: &Value) -> bool {
    !v.is_null()
        && !matches!(v,Value::Array(a) if a.is_empty())
        && !matches!(v,Value::Object(a) if a.is_empty())
}
pub fn pending(p: &Value) -> bool {
    p["metadata"]["deletionTimestamp"].is_null()
        && !p["spec"]["nodeName"]
            .as_str()
            .is_some_and(|n| !n.is_empty())
        && matches!(
            p["spec"]["schedulerName"].as_str(),
            None | Some("") | Some("default-scheduler")
        )
        && !terminal(p)
}
fn terminal(p: &Value) -> bool {
    matches!(p["status"]["phase"].as_str(), Some("Succeeded" | "Failed"))
}
#[derive(Clone, Copy, Default, Debug, PartialEq)]
struct Resources {
    cpu: i64,
    memory: i64,
    pods: i64,
}
impl Resources {
    fn add(self, other: Self) -> Option<Self> {
        Some(Self {
            cpu: self.cpu.checked_add(other.cpu)?,
            memory: self.memory.checked_add(other.memory)?,
            pods: self.pods.checked_add(other.pods)?,
        })
    }
    fn fits(self, capacity: Self) -> bool {
        self.cpu <= capacity.cpu && self.memory <= capacity.memory && self.pods <= capacity.pods
    }
}
fn optional_quantity(v: &Value, cpu: bool) -> Option<Option<i64>> {
    let Some(text) = v.as_str() else {
        return Some(None);
    };
    let q = Quantity::parse(text)?;
    let value = if cpu { q.as_milli_cpu() } else { q.as_bytes() };
    value.map(Some)
}
fn resource_request(resources: &Value, key: &str, cpu: bool) -> Option<i64> {
    let limit = optional_quantity(&resources.at("limits").at(key), cpu)?;
    let request = optional_quantity(&resources.at("requests").at(key), cpu)?
        .or(limit)
        .unwrap_or(0);
    if limit.is_some_and(|limit| request > limit) {
        return None;
    }
    Some(request)
}
fn extra_resource_keys(v: &Value) -> bool {
    v.as_object()
        .is_some_and(|map| map.keys().any(|k| !matches!(k.as_str(), "cpu" | "memory")))
}
fn container_requests(c: &Value) -> Option<Resources> {
    let resources = &c["resources"];
    if extra_resource_keys(&resources["requests"]) || extra_resource_keys(&resources["limits"]) {
        return None;
    }
    Some(Resources {
        cpu: resource_request(resources, "cpu", true)?,
        memory: resource_request(resources, "memory", false)?,
        pods: 0,
    })
}
fn overhead_requests(spec: &Value) -> Option<Resources> {
    let overhead = &spec["overhead"];
    if extra_resource_keys(overhead) {
        return None;
    }
    Some(Resources {
        cpu: optional_quantity(&overhead["cpu"], true)?.unwrap_or(0),
        memory: optional_quantity(&overhead["memory"], false)?.unwrap_or(0),
        pods: 0,
    })
}
fn unsupported_resource_shape(s: &Value) -> bool {
    populated(&s["initContainers"]) || populated(&s["resources"]) || populated(&s["resourceClaims"])
}
fn container_total(s: &Value) -> Option<Resources> {
    let containers = s["containers"].as_array().filter(|a| !a.is_empty())?;
    let mut total = Resources {
        pods: 1,
        ..Default::default()
    };
    for c in containers {
        total = total.add(container_requests(c)?)?;
    }
    Some(total)
}
fn requests(p: &Value) -> Option<Resources> {
    let s = &p["spec"];
    if unsupported_resource_shape(s) {
        return None;
    }
    let total = container_total(s)?;
    total.add(overhead_requests(s)?)
}
fn capacity_quantity(v: &Value, cpu: bool) -> Option<i64> {
    let q = Quantity::parse(v.as_str()?)?;
    if cpu {
        q.as_milli_cpu()
    } else {
        q.as_bytes()
    }
}
fn positive_pods(v: &Value) -> Option<i64> {
    v.as_str()?.parse().ok().filter(|v| *v > 0)
}
fn capacity(n: &Value) -> Option<Resources> {
    let a = &n["status"]["allocatable"];
    Some(Resources {
        cpu: capacity_quantity(&a["cpu"], true)?,
        memory: capacity_quantity(&a["memory"], false)?,
        pods: positive_pods(&a["pods"])?,
    })
}
fn alive(n: &Value, leases: &[Value], now: DateTime<Utc>) -> bool {
    if !n["metadata"]["deletionTimestamp"].is_null() || n["spec"]["unschedulable"] == true {
        return false;
    }
    let conditions = &n["status"]["conditions"];
    if !array(conditions).any(|c| c["type"] == "Ready" && c["status"] == "True")
        || array(conditions).any(|c| {
            matches!(
                c["type"].as_str(),
                Some("MemoryPressure" | "DiskPressure" | "PIDPressure" | "NetworkUnavailable")
            ) && c["status"] != "False"
        })
    {
        return false;
    }
    leases.iter().any(|l| {
        if l["metadata"]["name"] != n["metadata"]["name"]
            || l["spec"]["holderIdentity"] != n["metadata"]["name"]
            || !array(&l["metadata"]["ownerReferences"]).any(|o| {
                o["kind"] == "Node" && o["apiVersion"] == "v1" && o["uid"] == n["metadata"]["uid"]
            })
        {
            return false;
        }
        let Some(time) = l["spec"]["renewTime"]
            .as_str()
            .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
        else {
            return false;
        };
        let duration = l["spec"]["leaseDurationSeconds"]
            .as_i64()
            .unwrap_or(0)
            .clamp(0, 40);
        let age = now.signed_duration_since(time).num_milliseconds();
        age >= 0 && age <= duration * 1000 && duration > 0
    })
}
fn tolerates(p: &Value, t: &Value) -> bool {
    array(&p["spec"]["tolerations"]).any(|v| {
        let effect = v["effect"].as_str().unwrap_or("");
        if !effect.is_empty() && v["effect"] != t["effect"] {
            return false;
        }
        let key = v["key"].as_str().unwrap_or("");
        match v["operator"].as_str().unwrap_or("Equal") {
            "Exists" => key.is_empty() || v["key"] == t["key"],
            "Equal" => {
                !key.is_empty()
                    && v["key"] == t["key"]
                    && v["value"].as_str().unwrap_or("") == t["value"].as_str().unwrap_or("")
            }
            _ => false,
        }
    })
}
fn in_match(values: &[&str], value: Option<&str>) -> bool {
    !values.is_empty() && value.is_some_and(|v| values.contains(&v))
}
fn not_in_match(values: &[&str], value: Option<&str>) -> bool {
    !values.is_empty() && value.is_none_or(|v| !values.contains(&v))
}
fn exists_match(values: &[&str], value: Option<&str>) -> bool {
    values.is_empty() && value.is_some()
}
fn absent_match(values: &[&str], value: Option<&str>) -> bool {
    values.is_empty() && value.is_none()
}
fn positive_match(operator: &str, values: &[&str], value: Option<&str>) -> Option<bool> {
    match operator {
        "In" => Some(in_match(values, value)),
        "Exists" => Some(exists_match(values, value)),
        _ => None,
    }
}
fn negative_match(operator: &str, values: &[&str], value: Option<&str>) -> Option<bool> {
    match operator {
        "NotIn" => Some(not_in_match(values, value)),
        "DoesNotExist" => Some(absent_match(values, value)),
        _ => None,
    }
}
fn numeric_pair(values: &[&str], value: Option<&str>) -> Option<(i64, i64)> {
    if values.len() != 1 {
        return None;
    }
    let left = value?.parse::<i64>().ok()?;
    let right = values.first()?.parse::<i64>().ok()?;
    Some((left, right))
}
fn ordered(operator: &str, values: &[&str], value: Option<&str>) -> Option<bool> {
    let (left, right) = numeric_pair(values, value)?;
    match operator {
        "Gt" => Some(left > right),
        "Lt" => Some(left < right),
        _ => None,
    }
}
fn requirement(r: &Value, value: Option<&str>) -> bool {
    let values: Vec<_> = array(&r["values"]).filter_map(Value::as_str).collect();
    let operator = r["operator"].as_str().unwrap_or("");
    if matches!(operator, "Gt" | "Lt") {
        return ordered(operator, &values, value).unwrap_or(false);
    }
    negative_match(operator, &values, value)
        .or_else(|| positive_match(operator, &values, value))
        .unwrap_or(false)
}
fn term(t: &Value, n: &Value) -> bool {
    let labels = &n["metadata"]["labels"];
    let expressions: Vec<_> = array(&t["matchExpressions"]).collect();
    let fields: Vec<_> = array(&t["matchFields"]).collect();
    (!expressions.is_empty() || !fields.is_empty())
        && expressions.iter().all(|r| {
            r["key"]
                .as_str()
                .is_some_and(|k| requirement(r, labels[k].as_str()))
        })
        && fields
            .iter()
            .all(|r| r["key"] == "metadata.name" && requirement(r, n["metadata"]["name"].as_str()))
}
fn node_selector_matches(p: &Value, n: &Value) -> bool {
    p.at("spec").at("nodeSelector").as_object().is_none_or(|m| {
        m.iter()
            .all(|(k, v)| n.at("metadata").at("labels").at(k) == v)
    })
}
fn required_affinity_ok(a: &Value, n: &Value) -> bool {
    let required = &a["requiredDuringSchedulingIgnoredDuringExecution"];
    required.is_null() || array(&required["nodeSelectorTerms"]).any(|t| term(t, n))
}
fn preference_weight(pref: &Value) -> Option<i64> {
    pref.get("weight")
        .and_then(Value::as_i64)
        .filter(|weight| (1..=100).contains(weight))
}
fn preferred_score(a: &Value, n: &Value) -> Option<i64> {
    let mut score = 0i64;
    for pref in array(&a["preferredDuringSchedulingIgnoredDuringExecution"]) {
        let weight = preference_weight(pref)?;
        if term(&pref["preference"], n) {
            score = score.checked_add(weight)?;
        }
    }
    Some(score)
}
fn affinity(p: &Value, n: &Value) -> Option<i64> {
    let a = &p.at("spec").at("affinity").at("nodeAffinity");
    if !node_selector_matches(p, n) || !required_affinity_ok(a, n) {
        return None;
    }
    preferred_score(a, n)
}
fn has_unsupported_volume(s: &Value) -> bool {
    array(&s["volumes"]).any(|v| {
        ![
            "configMap",
            "secret",
            "projected",
            "downwardAPI",
            "emptyDir",
            "persistentVolumeClaim",
        ]
        .iter()
        .any(|k| !v[k].is_null())
    })
}
fn has_host_port(s: &Value) -> bool {
    array(&s["containers"])
        .any(|c| array(&c["ports"]).any(|p| p["hostPort"].as_i64().unwrap_or(0) != 0))
}
fn unsupported_constraints(s: &Value) -> bool {
    populated(&s.at("affinity").at("podAffinity"))
        || populated(&s.at("affinity").at("podAntiAffinity"))
        || populated(&s["topologySpreadConstraints"])
        || has_unsupported_volume(s)
        || has_host_port(s)
}
fn select_error(s: &Value) -> Option<&'static str> {
    if populated(&s["schedulingGates"]) {
        return Some("SchedulingGated");
    }
    unsupported_constraints(s).then_some("UnsupportedScheduling")
}
fn taint_penalty(p: &Value, node: &Value) -> Option<usize> {
    let taints = &node.at("spec").at("taints");
    if array(taints).any(|t| {
        matches!(t["effect"].as_str(), Some("NoSchedule" | "NoExecute")) && !tolerates(p, t)
    }) {
        return None;
    }
    Some(
        array(taints)
            .filter(|t| t["effect"] == "PreferNoSchedule" && !tolerates(p, t))
            .count(),
    )
}
fn used_resources(pods: &[Value], name: &str) -> Option<Resources> {
    pods.iter()
        .filter(|other| other.at("spec").at("nodeName") == name && !terminal(other))
        .try_fold(Resources::default(), |sum, p| sum.add(requests(p)?))
}
fn node_shape(
    p: &Value,
    node: &Value,
    leases: &[Value],
    now: DateTime<Utc>,
) -> Option<(String, Resources, i64, usize)> {
    if !alive(node, leases, now) {
        return None;
    }
    let name = node
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .filter(|n| !n.is_empty())?;
    let capacity = capacity(node)?;
    let preference = affinity(p, node)?;
    let soft = taint_penalty(p, node)?;
    Some((name.to_owned(), capacity, preference, soft))
}
fn candidate(
    p: &Value,
    node: &Value,
    pods: &[Value],
    leases: &[Value],
    now: DateTime<Utc>,
    requested: Resources,
) -> Option<(usize, std::cmp::Reverse<i64>, i64, String)> {
    let (name, capacity, preference, soft) = node_shape(p, node, leases, now)?;
    let used = used_resources(pods, &name)?;
    if !used.add(requested).is_some_and(|r| r.fits(capacity)) {
        return None;
    }
    Some((soft, std::cmp::Reverse(preference), used.pods, name))
}
/// Choose the best feasible Node for a pending Pod.
///
/// # Errors
/// Returns a scheduling failure reason when no supported placement exists.
pub fn select(
    p: &Value,
    nodes: &[Value],
    pods: &[Value],
    leases: &[Value],
    now: DateTime<Utc>,
) -> Result<String, &'static str> {
    let s = &p["spec"];
    if let Some(reason) = select_error(s) {
        return Err(reason);
    }
    let requested = requests(p).ok_or("UnsupportedResources")?;
    let mut choices: Vec<_> = nodes
        .iter()
        .filter_map(|node| candidate(p, node, pods, leases, now, requested))
        .collect();
    choices.sort();
    choices
        .into_iter()
        .next()
        .map(|c| c.3)
        .ok_or("Unschedulable")
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn fixture() -> (Value, Value, Value, DateTime<Utc>) {
        let time = chrono::DateTime::<Utc>::from(std::time::SystemTime::now());
        (
            json!({"metadata":{"uid":"pod"},"spec":{"containers":[{"resources":{"limits":{"cpu":"500m","memory":"64Mi"}}}]}}),
            json!({"metadata":{"name":"worker","uid":"node","labels":{"zone":"a","size":"4"}},"spec":{},"status":{"allocatable":{"cpu":"1","memory":"128Mi","pods":"2"},"conditions":[{"type":"Ready","status":"True"}]}}),
            json!({"metadata":{"name":"worker","ownerReferences":[{"apiVersion":"v1","kind":"Node","uid":"node"}]},"spec":{"holderIdentity":"worker","leaseDurationSeconds":40,"renewTime":time.to_rfc3339()}}),
            time,
        )
    }
    #[test]
    fn reservations_limits_defaults_and_terminal_release() {
        let (p, n, l, t) = fixture();
        assert_eq!(
            select(
                &p,
                std::slice::from_ref(&n),
                &[],
                std::slice::from_ref(&l),
                t
            )
            .unwrap(),
            "worker"
        );
        let mut used = p.clone();
        used["spec"]["nodeName"] = "worker".into();
        assert!(select(
            &p,
            std::slice::from_ref(&n),
            std::slice::from_ref(&used),
            std::slice::from_ref(&l),
            t
        )
        .is_ok());
        assert_eq!(
            select(
                &p,
                std::slice::from_ref(&n),
                &[used.clone(), used.clone()],
                std::slice::from_ref(&l),
                t
            ),
            Err("Unschedulable")
        );
        used["status"]["phase"] = "Succeeded".into();
        assert!(select(&p, &[n], &[used.clone(), used], &[l], t).is_ok());
    }
    #[test]
    fn stale_lease_cordon_pressure_and_missing_capacity_reject() {
        let (p, n, l, t) = fixture();
        assert!(select(
            &p,
            std::slice::from_ref(&n),
            &[],
            std::slice::from_ref(&l),
            t + chrono::Duration::seconds(41)
        )
        .is_err());
        let mut bad = l.clone();
        bad["metadata"]["ownerReferences"][0]["uid"] = "old-node".into();
        assert!(select(&p, std::slice::from_ref(&n), &[], &[bad], t).is_err());
        let mut cordoned = n.clone();
        cordoned["spec"]["unschedulable"] = true.into();
        let mut deleted = n.clone();
        deleted["metadata"]["deletionTimestamp"] = "now".into();
        let mut missing = n.clone();
        missing["status"]["allocatable"] = Value::Null;
        let mut pressure = n.clone();
        pressure["status"]["conditions"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type":"MemoryPressure","status":"True"}));
        for bad in [cordoned, deleted, missing, pressure] {
            assert!(select(&p, &[bad], &[], std::slice::from_ref(&l), t).is_err());
        }
    }
    #[test]
    fn selectors_affinity_and_tolerations_are_enforced() {
        let (mut p, mut n, l, t) = fixture();
        p["spec"]["nodeSelector"] = json!({"zone":"b"});
        assert!(select(
            &p,
            std::slice::from_ref(&n),
            &[],
            std::slice::from_ref(&l),
            t
        )
        .is_err());
        p["spec"]["nodeSelector"] = json!({"zone":"a"});
        p["spec"]["affinity"] = json!({"nodeAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":{"nodeSelectorTerms":[{"matchExpressions":[{"key":"size","operator":"Gt","values":["2"]}]}]}}});
        assert!(select(
            &p,
            std::slice::from_ref(&n),
            &[],
            std::slice::from_ref(&l),
            t
        )
        .is_ok());
        n["spec"]["taints"] = json!([{"key":"dedicated","value":"lab","effect":"NoSchedule"}]);
        assert!(select(
            &p,
            std::slice::from_ref(&n),
            &[],
            std::slice::from_ref(&l),
            t
        )
        .is_err());
        p["spec"]["tolerations"] =
            json!([{"key":"dedicated","operator":"Equal","value":"lab","effect":"NoSchedule"}]);
        assert!(select(&p, &[n], &[], &[l], t).is_ok());
    }
    #[test]
    fn unsupported_constraints_gates_and_resources_do_not_bind() {
        let (p, n, l, t) = fixture();
        for (key, value) in [
            ("schedulingGates", json!([{"name":"gate"}])),
            ("topologySpreadConstraints", json!([{}])),
            (
                "affinity",
                json!({"podAntiAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":[{}]}}),
            ),
            ("initContainers", json!([{}])),
        ] {
            let mut bad = p.clone();
            bad["spec"][key] = value;
            assert!(select(
                &bad,
                std::slice::from_ref(&n),
                &[],
                std::slice::from_ref(&l),
                t
            )
            .is_err());
        }
        let mut bad = p.clone();
        bad["spec"]["containers"][0]["resources"]["requests"] = json!({"cpu":"2"});
        assert!(select(&bad, &[n], &[], &[l], t).is_err());
    }
    fn runtime_class_node(name: &str, uid: &str, labels: &Value, taints: &Value) -> Value {
        json!({
            "metadata": {"name": name, "uid": uid, "labels": labels},
            "spec": {"taints": taints},
            "status": {
                "allocatable": {"cpu": "1", "memory": "128Mi", "pods": "2"},
                "conditions": [{"type": "Ready", "status": "True"}]
            }
        })
    }
    fn runtime_class_lease(name: &str, uid: &str, time: DateTime<Utc>) -> Value {
        json!({
            "metadata": {
                "name": name,
                "ownerReferences": [{"apiVersion": "v1", "kind": "Node", "uid": uid}]
            },
            "spec": {
                "holderIdentity": name,
                "leaseDurationSeconds": 40,
                "renewTime": time.to_rfc3339()
            }
        })
    }
    fn runtime_class_pod(runtime_class: &str, selector: &Value, tolerations: &Value) -> Value {
        json!({
            "metadata": {"uid": "pod"},
            "spec": {
                "runtimeClassName": runtime_class,
                "nodeSelector": selector,
                "tolerations": tolerations,
                "containers": [{"resources": {"limits": {"cpu": "500m", "memory": "64Mi"}}}]
            }
        })
    }
    fn runtime_class_cluster(time: DateTime<Utc>) -> (Vec<Value>, Vec<Value>) {
        let matching = runtime_class_node(
            "matching",
            "matching-node",
            &json!({"runtime": "kata", "pool": "lab"}),
            &json!([{"key": "dedicated", "value": "lab", "effect": "NoSchedule"}]),
        );
        let other = runtime_class_node(
            "other",
            "other-node",
            &json!({"runtime": "kata", "pool": "other"}),
            &json!([]),
        );
        let leases = vec![
            runtime_class_lease("matching", "matching-node", time),
            runtime_class_lease("other", "other-node", time),
        ];
        (vec![other, matching], leases)
    }
    #[test]
    /// # Panics
    /// Panics when the schedule result differs from the expected node or error.
    fn runtime_class_pods_schedule_only_onto_matching_tolerated_nodes() {
        let time = chrono::DateTime::<Utc>::from(std::time::SystemTime::now());
        let (nodes, leases) = runtime_class_cluster(time);
        let tolerations = json!([
            {"key": "dedicated", "operator": "Equal", "value": "lab", "effect": "NoSchedule"}
        ]);
        let pod = runtime_class_pod(
            "kata-clh",
            &json!({"runtime": "kata", "pool": "lab"}),
            &tolerations,
        );
        assert_eq!(
            select(&pod, &nodes, &[], &leases, time),
            Ok("matching".to_owned())
        );
        let no_match = runtime_class_pod("kata-clh", &json!({"runtime": "none"}), &tolerations);
        assert_eq!(
            select(&no_match, &nodes, &[], &leases, time),
            Err("Unschedulable")
        );
        let untolerated = runtime_class_pod(
            "kata-clh",
            &json!({"runtime": "kata", "pool": "lab"}),
            &json!([]),
        );
        assert_eq!(
            select(&untolerated, &nodes, &[], &leases, time),
            Err("Unschedulable")
        );
    }
    #[test]
    /// # Panics
    /// Panics when a runtimeClassName-only Pod is not scheduled onto an untainted node.
    fn runtime_class_without_scheduling_constraints_is_schedulable() {
        let time = chrono::DateTime::<Utc>::from(std::time::SystemTime::now());
        let untainted = runtime_class_node(
            "matching",
            "matching-node",
            &json!({"runtime": "kata", "pool": "lab"}),
            &json!([]),
        );
        let lease = runtime_class_lease("matching", "matching-node", time);
        let plain = runtime_class_pod("kata-clh", &json!({}), &json!([]));
        assert_eq!(
            select(&plain, &[untainted], &[], &[lease], time),
            Ok("matching".to_owned())
        );
    }
    #[test]
    /// # Panics
    /// Panics when selector operators, preferences, or unsupported shape checks disagree.
    fn selector_operators_preferences_resources_and_unsupported_shapes_cover_edges() {
        let node =
            json!({"metadata":{"name":"worker","labels":{"zone":"a","size":"4","team":"x"}}});
        let in_rule = json!({"key":"zone","operator":"In","values":["a","b"]});
        assert!(requirement(&in_rule, Some("a")));
        assert!(!requirement(&in_rule, Some("c")));
        assert!(!requirement(&in_rule, None));
        let not_in = json!({"key":"zone","operator":"NotIn","values":["a"]});
        assert!(!requirement(&not_in, Some("a")));
        assert!(requirement(&not_in, None));
        assert!(!requirement(
            &json!({"key":"zone","operator":"In","values":[]}),
            Some("a")
        ));
        assert!(requirement(
            &json!({"key":"team","operator":"Exists","values":[]}),
            Some("x")
        ));
        assert!(requirement(
            &json!({"key":"team","operator":"DoesNotExist","values":[]}),
            None
        ));
        assert!(!requirement(
            &json!({"key":"team","operator":"Bogus"}),
            Some("x")
        ));
        assert!(requirement(
            &json!({"key":"size","operator":"Lt","values":["5"]}),
            Some("4")
        ));
        assert!(!requirement(
            &json!({"key":"size","operator":"Gt","values":["5","6"]}),
            Some("7")
        ));
        assert!(!requirement(
            &json!({"key":"size","operator":"Gt","values":["not-number"]}),
            Some("7")
        ));
        assert_eq!(ordered("Bogus", &["1"], Some("2")), None);
        assert_eq!(numeric_pair(&["1"], None), None);
        assert_eq!(numeric_pair(&["bad"], Some("2")), None);
        let field_selector = json!({
            "matchFields":[{"key":"metadata.name","operator":"In","values":["worker"]}],
            "matchExpressions":[{"key":"size","operator":"Gt","values":["2"]}]
        });
        assert!(term(&field_selector, &node));
        assert!(!term(&json!({}), &node));
        let preferences = json!({"preferredDuringSchedulingIgnoredDuringExecution":[
            {"weight":10,"preference":{"matchExpressions":[{"key":"zone","operator":"In","values":["a"]}]}},
            {"weight":5,"preference":{"matchExpressions":[{"key":"zone","operator":"In","values":["b"]}]}}
        ]});
        assert_eq!(preferred_score(&preferences, &node), Some(10));
        assert_eq!(
            preferred_score(
                &json!({"preferredDuringSchedulingIgnoredDuringExecution":[{"weight":0,"preference":{}}]}),
                &node
            ),
            None
        );
        assert_eq!(
            affinity(&json!({"spec":{"nodeSelector":{"zone":"b"}}}), &node),
            None
        );
        let preferred_pod = json!({
            "metadata":{"uid":"preferred"},
            "spec":{
                "affinity":{"nodeAffinity":preferences},
                "containers":[{"resources":{"requests":{"cpu":"100m","memory":"1Mi"},"limits":{"cpu":"200m"}}}],
                "overhead":{"cpu":"100m","memory":"1Mi"}
            }
        });
        assert!(requests(&preferred_pod).is_some());
        assert_eq!(
            select_error(&json!({"schedulingGates":[{}]})),
            Some("SchedulingGated")
        );
        assert_eq!(
            select_error(&json!({"volumes":[{"hostPath":{}}]})),
            Some("UnsupportedScheduling")
        );
        assert_eq!(
            select_error(&json!({"containers":[{"ports":[{"hostPort":80}]}]})),
            Some("UnsupportedScheduling")
        );
        assert_eq!(
            select_error(&json!({"containers":[{"ports":[{"hostPort":0}]}]})),
            None
        );
        assert!(
            requests(&json!({"spec":{"containers":[{"resources":{"requests":{"gpu":"1"}}}]}}))
                .is_none()
        );
        assert!(requests(&json!({"spec":{"containers":[{"resources":{"limits":{"cpu":"1"},"requests":{"cpu":"2"}}}]}})).is_none());
        assert!(requests(
            &json!({"spec":{"containers":[{"resources":{}}],"overhead":{"gpu":"1"}}})
        )
        .is_none());
        assert!(
            capacity(&json!({"status":{"allocatable":{"cpu":"1","memory":"1Gi","pods":"0"}}}))
                .is_none()
        );
        assert!(
            capacity(&json!({"status":{"allocatable":{"cpu":"1","memory":"1Gi","pods":"2"}}}))
                .is_some()
        );
        let time = chrono::DateTime::<Utc>::from(std::time::SystemTime::now());
        let lease = runtime_class_lease("worker", "worker-node", time);
        let mut preferred_node =
            runtime_class_node("worker", "worker-node", &json!({"zone":"a"}), &json!([]));
        if let Some(allocatable) = preferred_node
            .pointer_mut("/status/allocatable")
            .and_then(Value::as_object_mut)
        {
            allocatable.insert("memory".into(), json!("1Gi"));
        }
        let other_node =
            runtime_class_node("other", "other-node", &json!({"zone":"b"}), &json!([]));
        let other_lease = runtime_class_lease("other", "other-node", time);
        assert_eq!(
            select(
                &preferred_pod,
                &[other_node, preferred_node],
                &[],
                &[other_lease, lease],
                time
            ),
            Ok("worker".to_owned())
        );
    }
    #[test]
    /// # Panics
    fn requirement_operators_affinity_boundaries_and_taints_cover_mutations() {
        assert!(unsupported_resource_shape(&json!({"initContainers":[{}]})));
        assert!(unsupported_resource_shape(
            &json!({"resources":{"cpu":"1"}})
        ));
        assert!(unsupported_resource_shape(&json!({"resourceClaims":[{}]})));
        assert!(!unsupported_resource_shape(&json!({})));
        assert!(exists_match(&[], Some("a")));
        assert!(!exists_match(&[], None));
        assert!(!exists_match(&["a"], Some("a")));
        assert!(absent_match(&[], None));
        assert!(!absent_match(&[], Some("a")));
        assert!(!absent_match(&["a"], None));
        assert!(!ordered("Gt", &["5"], Some("5")).unwrap());
        assert!(!ordered("Lt", &["5"], Some("5")).unwrap());
        assert!(ordered("Gt", &["4"], Some("5")).unwrap());
        assert!(ordered("Lt", &["6"], Some("5")).unwrap());
        let node = json!({"metadata":{"name":"n","labels":{"size":"4"}}});
        let required = json!({"requiredDuringSchedulingIgnoredDuringExecution":{"nodeSelectorTerms":[{"matchExpressions":[{"key":"size","operator":"Gt","values":["9"]}]}]}});
        assert!(!required_affinity_ok(&required, &node));
        assert!(required_affinity_ok(&json!({}), &node));
        let pod_tol =
            json!({"spec":{"tolerations":[{"key":"k","operator":"Exists","effect":"NoSchedule"}]}});
        let no_sched = json!({"spec":{"taints":[{"key":"k","effect":"NoSchedule"}]}});
        assert_eq!(taint_penalty(&pod_tol, &no_sched), Some(0));
        assert_eq!(
            taint_penalty(
                &json!({"spec":{}}),
                &json!({"spec":{"taints":[{"key":"k","effect":"NoExecute"}]}})
            ),
            None
        );
        assert_eq!(
            taint_penalty(
                &json!({"spec":{}}),
                &json!({"spec":{"taints":[{"key":"x","effect":"PreferNoSchedule"}]}})
            ),
            Some(1)
        );
        assert_eq!(
            taint_penalty(
                &json!({"spec":{"tolerations":[{"key":"x","operator":"Exists","effect":"PreferNoSchedule"}]}}),
                &json!({"spec":{"taints":[{"key":"x","effect":"PreferNoSchedule"}]}})
            ),
            Some(0)
        );
    }
}
