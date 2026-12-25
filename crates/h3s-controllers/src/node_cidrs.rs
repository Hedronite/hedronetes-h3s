//! Native allocator: all reads and mutations use its scoped authenticated client.
use crate::Error;
use futures_util::StreamExt;
use h3s_api::network::{NodeCidrAllocations, NODE_CIDR_PATH};
use k8s_openapi::api::core::v1::Node;
use kube::{
    api::{ListParams, Patch, PatchParams},
    runtime::{controller::Action, watcher, Controller},
    Api, Client,
};
use serde_json::json;
use std::{sync::Arc, time::Duration};

/// # Errors
async fn load_allocation(client: &Client) -> Result<NodeCidrAllocations, Error> {
    let request = http::Request::get(NODE_CIDR_PATH)
        .body(Vec::new())
        .map_err(|error| {
            let _ = error;
            Error::Invalid("constant node CIDR request")
        })?;
    let allocation: NodeCidrAllocations = client.request(request).await?;
    allocation.validate().map_err(Error::Invalid)?;
    Ok(allocation)
}
#[derive(Clone, Copy)]
struct NodeIdentity<'a> {
    name: &'a str,
    uid: &'a str,
    rv: &'a str,
}
/// # Errors
fn node_identity(node: &Node) -> Result<NodeIdentity<'_>, Error> {
    let name = node
        .metadata
        .name
        .as_deref()
        .ok_or(Error::Invalid("Node name missing"))?;
    let uid = node
        .metadata
        .uid
        .as_deref()
        .ok_or(Error::Invalid("Node UID missing"))?;
    let rv = node
        .metadata
        .resource_version
        .as_deref()
        .ok_or(Error::Invalid("Node resourceVersion missing"))?;
    Ok(NodeIdentity { name, uid, rv })
}
/// # Errors
fn desired_cidr(
    name: &str,
    existing: Option<&str>,
    allocation: &mut NodeCidrAllocations,
) -> Result<String, Error> {
    match existing {
        Some(cidr) => {
            allocation.reserve(name, cidr).map_err(Error::Invalid)?;
            Ok(cidr.to_owned())
        }
        None => allocation.next(name).map_err(Error::Invalid),
    }
}
fn already_assigned(node: &Node, existing: Option<&str>, cidr: &str) -> bool {
    existing == Some(cidr)
        && node.spec.as_ref().and_then(|spec| spec.pod_cidrs.as_ref())
            == Some(&vec![cidr.to_owned()])
}
fn existing_cidr(node: &Node) -> Option<&str> {
    node.spec
        .as_ref()
        .and_then(|spec| spec.pod_cidr.as_deref())
        .filter(|cidr| !cidr.is_empty())
}
/// # Errors
async fn commit_node_cidr(
    nodes: &Api<Node>,
    identity: NodeIdentity<'_>,
    cidr: &str,
    allocation: &mut NodeCidrAllocations,
) -> Result<(), Error> {
    nodes
        .patch(
            identity.name,
            &PatchParams::default(),
            &Patch::Merge(json!({
                "metadata":{"uid":identity.uid,"resourceVersion":identity.rv},
                "spec":{"podCIDR":cidr,"podCIDRs":[cidr]}
            })),
        )
        .await?;
    allocation
        .reserve(identity.name, cidr)
        .map_err(Error::Invalid)?;
    Ok(())
}
/// # Errors
async fn assign_node(
    nodes: &Api<Node>,
    node: Node,
    allocation: &mut NodeCidrAllocations,
) -> Result<(), Error> {
    if node.metadata.deletion_timestamp.is_some() {
        return Ok(());
    }
    let identity = node_identity(&node)?;
    let existing = existing_cidr(&node);
    let cidr = desired_cidr(identity.name, existing, allocation)?;
    if already_assigned(&node, existing, &cidr) {
        return Ok(());
    }
    commit_node_cidr(nodes, identity, &cidr, allocation).await
}
/// # Errors
pub async fn node_cidrs_once(client: Client) -> Result<(), Error> {
    let mut allocation = load_allocation(&client).await?;
    let nodes = Api::<Node>::all(client);
    let current = nodes.list(&ListParams::default().limit(4096)).await?;
    // Reject an incomplete topology before choosing or writing any subnet.
    if current
        .metadata
        .continue_
        .as_ref()
        .is_some_and(|value| !value.is_empty())
        || current.items.len() > 4096
    {
        return Err(Error::Invalid(
            "node CIDR controller requires a complete bounded Node snapshot",
        ));
    }
    for node in current.items {
        assign_node(&nodes, node, &mut allocation).await?;
    }
    Ok(())
}
/// # Errors
async fn reconcile_cycle(client: Client) -> Result<Action, Error> {
    let outcome = tokio::time::timeout(Duration::from_secs(60), node_cidrs_once(client))
        .await
        .map_err(|error| {
            let _ = error;
            Error::Invalid("node CIDR reconciliation timed out")
        })?;
    outcome?;
    Ok(Action::requeue(Duration::from_secs(45)))
}
/// # Errors
pub async fn run_node_cidr_controller(client: Client) -> Result<(), Error> {
    let ctx = Arc::new(client);
    Controller::new(Api::<Node>::all((*ctx).clone()), watcher::Config::default())
        .run(
            |_, client: Arc<Client>| async move { reconcile_cycle((*client).clone()).await },
            |_, _: &Error, _| Action::requeue(Duration::from_secs(5)),
            ctx,
        )
        .for_each(|result| async move {
            if let Err(error) = result {
                eprintln!("node CIDR controller: {error}");
            }
        })
        .await;
    Err(Error::Stopped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{list, MockApi};
    use serde_json::{json, Value};

    fn allocation() -> Value {
        json!({
            "version":1,
            "cluster_cidr":"10.42.0.0/16",
            "node_prefix":24,
            "reservations":{}
        })
    }
    /// # Panics
    fn node_fixture(name: &str, cidr: Option<&str>) -> Node {
        serde_json::from_value(json!({
            "apiVersion":"v1",
            "kind":"Node",
            "metadata":{"name":name,"uid":format!("{name}-uid"),"resourceVersion":"7"},
            "spec": cidr.map_or(json!({}), |value| json!({"podCIDR":value,"podCIDRs":[value]}))
        }))
        .unwrap()
    }

    #[tokio::test]
    /// # Panics
    async fn assigns_missing_and_repairs_partial_cidr_while_skipping_deleting_and_perfect_nodes() {
        let api = MockApi::start().await;
        api.route("GET", NODE_CIDR_PATH, 200, allocation());
        api.route(
            "GET",
            "/api/v1/nodes",
            200,
            list(
                vec![
                    json!({"apiVersion":"v1","kind":"Node","metadata":{"name":"missing","uid":"missing-uid","resourceVersion":"3"},"spec":{}}),
                    json!({"apiVersion":"v1","kind":"Node","metadata":{"name":"present","uid":"present-uid","resourceVersion":"4"},"spec":{"podCIDR":"10.42.1.0/24","podCIDRs":["10.42.1.0/24"]}}),
                    json!({"apiVersion":"v1","kind":"Node","metadata":{"name":"deleting","uid":"delete-uid","resourceVersion":"5","deletionTimestamp":"2026-01-01T00:00:00Z"}}),
                ],
                "9",
            ),
        );
        api.route(
            "PATCH",
            "/api/v1/nodes/missing",
            200,
            json!({"apiVersion":"v1","kind":"Node","metadata":{"name":"missing","uid":"missing-uid"},"spec":{"podCIDR":"10.42.1.0/24","podCIDRs":["10.42.1.0/24"]}}),
        );
        node_cidrs_once(api.client.clone()).await.unwrap();
        let requests = api.requests();
        assert!(requests
            .iter()
            .any(|(method, path, _)| method == "PATCH" && path == "/api/v1/nodes/missing"));
        assert!(!requests
            .iter()
            .any(|(_, path, _)| path == "/api/v1/nodes/present"));
        assert!(!requests
            .iter()
            .any(|(_, path, _)| path == "/api/v1/nodes/deleting"));
    }

    #[tokio::test]
    /// # Panics
    async fn rejects_incomplete_snapshot_and_identity_errors() {
        let api = MockApi::start().await;
        api.route("GET", NODE_CIDR_PATH, 200, allocation());
        api.route(
            "GET",
            "/api/v1/nodes",
            200,
            json!({"apiVersion":"v1","kind":"NodeList","metadata":{"resourceVersion":"1","continue":"next"},"items":[]}),
        );
        assert!(node_cidrs_once(api.client.clone()).await.is_err());
        let mut missing_name = node_fixture("missing", None);
        missing_name.metadata.name = None;
        assert!(node_identity(&missing_name).is_err());
        let mut missing_uid = node_fixture("missing", None);
        missing_uid.metadata.uid = None;
        assert!(node_identity(&missing_uid).is_err());
        let mut missing_rv = node_fixture("missing", None);
        missing_rv.metadata.resource_version = None;
        assert!(node_identity(&missing_rv).is_err());
        let mut allocation = NodeCidrAllocations::new("10.42.0.0/16", 24).unwrap();
        assert_eq!(
            desired_cidr("worker", Some("10.42.0.0/24"), &mut allocation).unwrap(),
            "10.42.0.0/24"
        );
        assert!(desired_cidr("worker", Some("10.42.1.0/24"), &mut allocation).is_err());
        assert_eq!(
            desired_cidr("fresh", None, &mut allocation).unwrap(),
            "10.42.1.0/24"
        );
        let assigned = node_fixture("present", Some("10.42.0.0/24"));
        assert!(already_assigned(
            &assigned,
            Some("10.42.0.0/24"),
            "10.42.0.0/24"
        ));
        assert!(!already_assigned(&assigned, None, "10.42.0.0/24"));
    }

    #[tokio::test]
    /// # Panics
    async fn reconcile_cycle_reports_success_and_api_failure() {
        let api = MockApi::start().await;
        api.route("GET", NODE_CIDR_PATH, 200, allocation());
        api.route("GET", "/api/v1/nodes", 200, list(vec![], "1"));
        assert!(reconcile_cycle(api.client.clone()).await.is_ok());
        let missing = MockApi::start().await;
        assert!(reconcile_cycle(missing.client).await.is_err());
    }
}

#[cfg(test)]
mod mutation_tests {
    use super::*;
    use crate::test_support::MockApi;

    #[tokio::test]
    /// # Panics
    async fn node_cidr_controller_stays_pending_until_cancelled() {
        let api = MockApi::start().await;
        let mut task = tokio::spawn(run_node_cidr_controller(api.client.clone()));
        let outcome = tokio::time::timeout(Duration::from_millis(80), &mut task).await;
        assert!(outcome.is_err(), "controller loop returned early");
        task.abort();
        drop(task.await);
    }
}
