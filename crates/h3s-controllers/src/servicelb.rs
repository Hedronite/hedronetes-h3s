//! ServiceLB: assigns the local node's address to LoadBalancer Services, the
//! way k3s does it in-tree. No cloud provider, no external binary.
use crate::Error;
use futures_util::StreamExt;
use k8s_openapi::api::core::v1::{Node, Service};
use kube::{
    api::{Api, ListParams, Patch, PatchParams},
    runtime::{watcher, WatchStreamExt},
    Client, Resource, ResourceExt,
};
use serde_json::json;
use std::time::Duration;

pub const SERVICELB_CONTROLLER_ID: &str = "system:h3s:servicelb";
type Address = String;

/// True when the Service awaits an address: type LoadBalancer, no external
/// load-balancer class delegated elsewhere, and no published ingress yet.
pub fn needs_address(service: &Service) -> bool {
    let Some(spec) = service.spec.as_ref() else {
        return false;
    };
    spec.type_.as_deref() == Some("LoadBalancer")
        && spec.load_balancer_class.is_none()
        && service
            .status
            .as_ref()
            .and_then(|status| status.load_balancer.as_ref())
            .and_then(|load_balancer| load_balancer.ingress.as_ref())
            .is_none_or(|ingress| ingress.is_empty())
}

fn node_address(node: &Node) -> Option<String> {
    node.status
        .as_ref()?
        .addresses
        .as_ref()?
        .iter()
        .find_map(|address| (address.type_ == "InternalIP").then(|| address.address.clone()))
}
fn selected_address(nodes: &[Node], node_name: Option<&str>) -> Option<Address> {
    nodes
        .iter()
        .filter(|node| node_name.is_none_or(|name| node.name_any() == name))
        .find_map(node_address)
}
fn service_patch(service: &Service, address: &str) -> serde_json::Value {
    json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"resourceVersion": service.resource_version()},
        "spec": {"type": "LoadBalancer"},
        "status": {"loadBalancer": {"ingress": [{"ip": address}]}}
    })
}
/// # Errors
async fn assign_address(
    services: &Api<Service>,
    service: &Service,
    address: &str,
) -> Result<(), Error> {
    let namespace = service.namespace().unwrap_or_default();
    Api::<Service>::namespaced(services.clone().into_client(), &namespace)
        .patch_status(
            &service.name_any(),
            &PatchParams::default(),
            &Patch::Merge(service_patch(service, address)),
        )
        .await?;
    Ok(())
}

/// # Errors
pub async fn servicelb_once(client: Client, node_name: Option<String>) -> Result<(), Error> {
    let nodes = Api::<Node>::all(client.clone());
    let node_items = nodes.list(&ListParams::default()).await?.items;
    let Some(address) = selected_address(&node_items, node_name.as_deref()) else {
        // A cluster whose nodes carry no InternalIP has no address to hand
        // out yet; a later tick will.
        return Ok(());
    };
    let services = Api::<Service>::all(client);
    for service in services.list(&ListParams::default()).await?.items {
        if service.meta().deletion_timestamp.is_some() || !needs_address(&service) {
            continue;
        }
        assign_address(&services, &service, &address).await?;
    }
    Ok(())
}

/// # Errors
pub async fn run_servicelb(client: Client, node_name: Option<String>) -> Result<(), Error> {
    let mut services = Box::pin(
        watcher(
            Api::<Service>::all(client.clone()),
            watcher::Config::default(),
        )
        .default_backoff(),
    );
    let mut nodes = Box::pin(
        watcher(Api::<Node>::all(client.clone()), watcher::Config::default()).default_backoff(),
    );
    let mut tick = tokio::time::interval(Duration::from_secs(45));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = services.next() => {}
            _ = nodes.next() => {}
            _ = tick.tick() => {}
        }
        let outcome = tokio::time::timeout(
            Duration::from_secs(60),
            servicelb_once(client.clone(), node_name.clone()),
        )
        .await
        .map_err(|error| {
            let _ = error;
            Error::Invalid("servicelb reconciliation timed out")
        })?;
        if let Err(error) = outcome {
            eprintln!("servicelb controller: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{from_value, json};

    #[test]
    /// # Panics
    fn only_undelegated_load_balancers_wait_for_an_address() {
        let waiting: Service =
            from_value(json!({"metadata": {"name": "lb"}, "spec": {"type": "LoadBalancer"}}))
                .unwrap();
        assert!(needs_address(&waiting));
        let assigned: Service = from_value(json!({
            "metadata": {"name": "lb"},
            "spec": {"type": "LoadBalancer"},
            "status": {"loadBalancer": {"ingress": [{"ip": "192.0.2.10"}]}}
        }))
        .unwrap();
        assert!(!needs_address(&assigned));
        let delegated: Service = from_value(json!({
            "metadata": {"name": "lb"},
            "spec": {"type": "LoadBalancer", "loadBalancerClass": "example.com/custom"}
        }))
        .unwrap();
        assert!(!needs_address(&delegated));
        let cluster_ip: Service =
            from_value(json!({"metadata": {"name": "web"}, "spec": {"type": "ClusterIP"}}))
                .unwrap();
        assert!(!needs_address(&cluster_ip));
    }

    #[test]
    /// # Panics
    fn node_address_selection_filters_names_and_prefers_internal_ip() {
        let first: Node = from_value(json!({
            "metadata": {"name": "other"},
            "status": {"addresses": [{"type": "InternalIP", "address": "192.0.2.10"}]}
        }))
        .unwrap();
        let second: Node = from_value(json!({
            "metadata": {"name": "worker"},
            "status": {"addresses": [
                {"type": "Hostname", "address": "worker"},
                {"type": "ExternalIP", "address": "192.0.2.20"},
                {"type": "InternalIP", "address": "192.0.2.30"}
            ]}
        }))
        .unwrap();
        let empty: Node = from_value(json!({"metadata": {"name": "empty"}})).unwrap();
        let nodes = vec![empty, first, second];
        assert_eq!(
            selected_address(&nodes, Some("worker")),
            Some("192.0.2.30".into())
        );
        assert_eq!(selected_address(&nodes, Some("missing")), None);
        assert_eq!(selected_address(&nodes, None), Some("192.0.2.10".into()));
    }

    #[tokio::test]
    /// # Panics
    async fn servicelb_once_patches_waiting_services_and_skips_others() {
        let api = crate::test_support::MockApi::start().await;
        let node = json!({
            "apiVersion":"v1","kind":"Node","metadata":{"name":"worker"},
            "status":{"addresses":[{"type":"InternalIP","address":"192.0.2.30"}]}
        });
        api.route(
            "GET",
            "/api/v1/nodes",
            200,
            crate::test_support::list(vec![node], "1"),
        );
        api.route(
            "GET",
            "/api/v1/services",
            200,
            crate::test_support::list(
                vec![
                    json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"lb","namespace":"default"},"spec":{"type":"LoadBalancer"}}),
                    json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"done","namespace":"default"},"spec":{"type":"LoadBalancer"},"status":{"loadBalancer":{"ingress":[{"ip":"192.0.2.1"}]}}}),
                    json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"deleting","namespace":"default","deletionTimestamp":"2026-01-01T00:00:00Z"},"spec":{"type":"LoadBalancer"}}),
                ],
                "1",
            ),
        );
        api.route(
            "PATCH",
            "/api/v1/namespaces/default/services/lb/status",
            200,
            json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"lb","namespace":"default"}}),
        );
        servicelb_once(api.client.clone(), Some("worker".into()))
            .await
            .unwrap();
        let requests = api.requests();
        assert!(requests.iter().any(|(method, path, _)| method == "PATCH"
            && path == "/api/v1/namespaces/default/services/lb/status"));
        assert!(!requests
            .iter()
            .any(|(_, path, _)| path.contains("/services/done/")));
    }
    /// # Panics
    #[tokio::test]
    async fn servicelb_once_skips_when_no_node_address_is_available() {
        let empty = crate::test_support::MockApi::start().await;
        empty.route(
            "GET",
            "/api/v1/nodes",
            200,
            crate::test_support::list(vec![], "1"),
        );
        servicelb_once(empty.client, None).await.unwrap();
    }
}

#[cfg(test)]
mod mutation_tests {
    use super::*;
    use crate::test_support::{list, MockApi};
    use serde_json::{json, Value};

    #[tokio::test]
    /// # Panics
    async fn service_patch_body_carries_resource_version_and_address() {
        let api = MockApi::start().await;
        let node = json!({
            "apiVersion":"v1","kind":"Node","metadata":{"name":"worker"},
            "status":{"addresses":[{"type":"InternalIP","address":"192.0.2.30"}]}
        });
        api.route("GET", "/api/v1/nodes", 200, list(vec![node], "1"));
        api.route(
            "GET",
            "/api/v1/services",
            200,
            list(
                vec![
                    json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"lb","namespace":"default","resourceVersion":"7"},"spec":{"type":"LoadBalancer"}}),
                ],
                "1",
            ),
        );
        api.route(
            "PATCH",
            "/api/v1/namespaces/default/services/lb/status",
            200,
            json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"lb","namespace":"default"}}),
        );
        servicelb_once(api.client.clone(), Some("worker".into()))
            .await
            .unwrap();
        let body = api
            .requests()
            .into_iter()
            .find_map(|(method, path, body)| {
                (method == "PATCH" && path == "/api/v1/namespaces/default/services/lb/status")
                    .then_some(body)
            })
            .unwrap_or(Value::Null);
        assert_eq!(body.pointer("/spec/type"), Some(&json!("LoadBalancer")));
        assert_eq!(body.pointer("/metadata/resourceVersion"), Some(&json!("7")));
        assert_eq!(
            body.pointer("/status/loadBalancer/ingress/0/ip"),
            Some(&json!("192.0.2.30"))
        );
    }

    #[tokio::test]
    /// # Panics
    async fn servicelb_controller_stays_pending_until_cancelled() {
        let api = MockApi::start().await;
        let mut task = tokio::spawn(run_servicelb(api.client.clone(), None));
        let outcome = tokio::time::timeout(Duration::from_millis(80), &mut task).await;
        assert!(outcome.is_err(), "servicelb loop returned early");
        task.abort();
        drop(task.await);
    }
}
