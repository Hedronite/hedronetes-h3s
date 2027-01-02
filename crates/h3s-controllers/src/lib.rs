//! In-tree kube-rs reconciliation. This crate has no registry storage dependency.
pub mod coredns;
mod node_cidrs;
mod servicelb;
mod traefik;
mod workload;
pub use coredns::{
    ensure_coredns, run_coredns_addon, COREDNS_ADDON_ID, COREDNS_CLUSTER_IP, COREDNS_IMAGE,
};
use futures_util::StreamExt;
pub use h3s_api::network::NODE_CIDR_CONTROLLER_ID;
use k8s_openapi::api::{
    apps::v1::{DaemonSet, Deployment, ReplicaSet, StatefulSet},
    batch::v1::{CronJob, Job},
    coordination::v1::Lease,
    core::v1::{ConfigMap, Namespace, Pod, Secret, Service, ServiceAccount},
    discovery::v1::EndpointSlice,
    rbac::v1::{Role, RoleBinding},
};
use kube::core::NamespaceResourceScope;
use kube::{
    api::{DeleteParams, ListParams, ObjectMeta, PostParams},
    config::{KubeConfigOptions, Kubeconfig},
    runtime::{controller::Action, reflector::ObjectRef, watcher, Controller},
    Api, Client, Config, Resource, ResourceExt,
};
pub use node_cidrs::{node_cidrs_once, run_node_cidr_controller};
use serde::de::DeserializeOwned;
pub use servicelb::{run_servicelb, servicelb_once, SERVICELB_CONTROLLER_ID};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
pub use traefik::{run_traefik, Gateway as TraefikGateway, TRAEFIK_CONTROLLER_ID};
pub use workload::{
    cronjob_once, cronjob_once_at_epoch, daemonset_once, deployment_once, disruption_once,
    endpoint_gc_once, endpoints_once, gc_once, job_once, mirror_endpoints_once, replicaset_once,
    run_cronjob_controller, run_daemonset_controller, run_deployment_controller,
    run_disruption_controller, run_endpoint_controller, run_job_controller,
    run_replicaset_controller, run_statefulset_controller, run_workload_gc, statefulset_once,
    CronSchedule, CRONJOB_CONTROLLER_ID, DAEMONSET_CONTROLLER_ID, DEPLOYMENT_CONTROLLER_ID,
    DISRUPTION_CONTROLLER_ID, ENDPOINT_CONTROLLER_ID, JOB_CONTROLLER_ID, REPLICASET_CONTROLLER_ID,
    STATEFULSET_CONTROLLER_ID, WORKLOAD_GC_ID,
};

pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");
pub const NAMESPACE_CONTROLLER_ID: &str = "system:h3s:namespace-controller";
pub(crate) type ResourceCount = usize;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("controller API request: {0}")]
    Api(#[from] kube::Error),
    #[error("controller serialization: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Invalid(&'static str),
    #[error("controller stream ended unexpectedly")]
    Stopped,
}

/// Uses only the supplied in-memory kubeconfig; never discovers host credentials.
/// # Errors
pub async fn client_from_kubeconfig(
    contents: &str,
) -> Result<Client, Box<dyn std::error::Error + Send + Sync>> {
    let mut config = Config::from_custom_kubeconfig(
        Kubeconfig::from_yaml(contents)?,
        &KubeConfigOptions::default(),
    )
    .await?;
    config.connect_timeout = Some(Duration::from_secs(10));
    config.read_timeout = Some(Duration::from_secs(330));
    Ok(Client::try_from(config)?)
}
struct Context {
    client: Client,
    ca_pem: String,
}

/// Watches namespace lifecycle and child changes, restoring only the default
/// account and public root-CA ConfigMap. Existing account configuration is owned
/// by operators and is never overwritten. Cancellation drops the controller.
/// # Errors
pub async fn run_namespace_controller(client: Client, ca_pem: String) -> Result<(), Error> {
    let ctx = Arc::new(Context {
        client: client.clone(),
        ca_pem,
    });
    Controller::new(
        Api::<Namespace>::all(client.clone()),
        watcher::Config::default(),
    )
    .watches(
        Api::<ServiceAccount>::all(client.clone()),
        watcher::Config::default().fields("metadata.name=default"),
        |sa| sa.namespace().map(|ns| ObjectRef::<Namespace>::new(&ns)),
    )
    .watches(
        Api::<ConfigMap>::all(client),
        watcher::Config::default().fields("metadata.name=kube-root-ca.crt"),
        |cm| cm.namespace().map(|ns| ObjectRef::<Namespace>::new(&ns)),
    )
    .run(
        reconcile_namespace,
        |_, _, _| Action::requeue(Duration::from_secs(5)),
        ctx,
    )
    .for_each(|result| async move {
        if let Err(error) = result {
            eprintln!("namespace controller: {error}");
        }
    })
    .await;
    Err(Error::Stopped)
}

fn terminating(namespace: &Namespace) -> bool {
    namespace.metadata.deletion_timestamp.is_some()
        || namespace.status.as_ref().and_then(|s| s.phase.as_deref()) == Some("Terminating")
}
fn default_account() -> ServiceAccount {
    ServiceAccount {
        metadata: ObjectMeta {
            name: Some("default".into()),
            ..Default::default()
        },
        ..Default::default()
    }
}
fn root_ca(ca_pem: &str) -> ConfigMap {
    ConfigMap {
        metadata: ObjectMeta {
            name: Some("kube-root-ca.crt".into()),
            ..Default::default()
        },
        data: Some(BTreeMap::from([("ca.crt".into(), ca_pem.to_owned())])),
        ..Default::default()
    }
}
/// # Errors
async fn create_ignoring_conflict<T>(api: &Api<T>, object: &T) -> Result<(), Error>
where
    T: Clone
        + std::fmt::Debug
        + kube::Resource<DynamicType = ()>
        + serde::Serialize
        + serde::de::DeserializeOwned,
{
    match api.create(&PostParams::default(), object).await {
        Ok(_) => Ok(()),
        Err(kube::Error::Api(response)) if response.code == 409 => Ok(()),
        Err(error) => Err(error.into()),
    }
}
/// # Errors
async fn ensure_default_account(ctx: &Context, name: &str) -> Result<(), Error> {
    let accounts = Api::<ServiceAccount>::namespaced(ctx.client.clone(), name);
    if accounts.get_opt("default").await?.is_some() {
        return Ok(());
    }
    create_ignoring_conflict(&accounts, &default_account()).await
}
/// # Errors
async fn reconcile_root_ca(
    maps: &Api<ConfigMap>,
    current: Option<ConfigMap>,
    ca_pem: &str,
) -> Result<(), Error> {
    let Some(mut cm) = current else {
        return create_ignoring_conflict(maps, &root_ca(ca_pem)).await;
    };
    if cm
        .data
        .as_ref()
        .and_then(|data| data.get("ca.crt"))
        .map(String::as_str)
        == Some(ca_pem)
    {
        return Ok(());
    }
    cm.data
        .get_or_insert_with(BTreeMap::new)
        .insert("ca.crt".into(), ca_pem.to_owned());
    maps.replace("kube-root-ca.crt", &PostParams::default(), &cm)
        .await?;
    Ok(())
}
/// # Errors
async fn reconcile_namespace(
    namespace: Arc<Namespace>,
    ctx: Arc<Context>,
) -> Result<Action, Error> {
    let name = namespace.name_any();
    // Re-read through the API before creating content in a possibly terminating
    // namespace. Admission is the final guard against a concurrent transition.
    let Some(current) = Api::<Namespace>::all(ctx.client.clone())
        .get_opt(&name)
        .await?
    else {
        return Ok(Action::await_change());
    };
    if terminating(&current) {
        return collect_terminating_namespace(&name, ctx).await;
    }
    ensure_default_account(&ctx, &name).await?;
    let maps = Api::<ConfigMap>::namespaced(ctx.client.clone(), &name);
    reconcile_root_ca(&maps, maps.get_opt("kube-root-ca.crt").await?, &ctx.ca_pem).await?;
    Ok(Action::requeue(Duration::from_secs(300)))
}

/// # Errors
async fn remove_batch_controllers(client: &Client, name: &str) -> Result<ResourceCount, Error> {
    let sts = gc_namespaced::<StatefulSet>(client, name).await?;
    let jobs = gc_namespaced::<Job>(client, name).await?;
    let cronjobs = gc_namespaced::<CronJob>(client, name).await?;
    Ok(sts + jobs + cronjobs)
}
/// # Errors
async fn remove_app_controllers(client: &Client, name: &str) -> Result<ResourceCount, Error> {
    let deployments = gc_namespaced::<Deployment>(client, name).await?;
    let daemonsets = gc_namespaced::<DaemonSet>(client, name).await?;
    let sets = gc_namespaced::<ReplicaSet>(client, name).await?;
    let batch = remove_batch_controllers(client, name).await?;
    Ok(deployments + daemonsets + sets + batch)
}
/// # Errors
async fn remove_workload_objects(client: &Client, name: &str) -> Result<ResourceCount, Error> {
    let apps = remove_app_controllers(client, name).await?;
    let pods = gc_namespaced::<Pod>(client, name).await?;
    let services = gc_namespaced::<Service>(client, name).await?;
    Ok(apps + pods + services)
}
/// # Errors
async fn remove_config_objects(client: &Client, name: &str) -> Result<ResourceCount, Error> {
    let slices = gc_namespaced::<EndpointSlice>(client, name).await?;
    let maps = gc_namespaced::<ConfigMap>(client, name).await?;
    let secrets = gc_namespaced::<Secret>(client, name).await?;
    let accounts = gc_namespaced::<ServiceAccount>(client, name).await?;
    Ok(slices + maps + secrets + accounts)
}
/// # Errors
async fn remove_access_objects(client: &Client, name: &str) -> Result<ResourceCount, Error> {
    let roles = gc_namespaced::<Role>(client, name).await?;
    let bindings = gc_namespaced::<RoleBinding>(client, name).await?;
    let leases = gc_namespaced::<Lease>(client, name).await?;
    Ok(roles + bindings + leases)
}
/// # Errors
async fn clear_finalizers(client: &Client, name: &str) -> Result<(), Error> {
    let namespaces = Api::<Namespace>::all(client.clone());
    let Some(mut current) = namespaces.get_opt(name).await? else {
        return Ok(());
    };
    if current
        .metadata
        .finalizers
        .as_ref()
        .is_none_or(|finalizers| finalizers.is_empty())
    {
        return Ok(());
    }
    current.metadata.finalizers = Some(Vec::new());
    namespaces
        .replace(name, &PostParams::default(), &current)
        .await?;
    Ok(())
}
/// # Errors
async fn collect_terminating_namespace(name: &str, ctx: Arc<Context>) -> Result<Action, Error> {
    let remaining = remove_workload_objects(&ctx.client, name).await?
        + remove_config_objects(&ctx.client, name).await?
        + remove_access_objects(&ctx.client, name).await?;
    if remaining > 0 {
        return Ok(Action::requeue(Duration::from_secs(2)));
    }
    clear_finalizers(&ctx.client, name).await?;
    Ok(Action::await_change())
}

/// # Errors
async fn gc_namespaced<K>(client: &Client, ns: &str) -> Result<ResourceCount, Error>
where
    K: Clone + std::fmt::Debug + DeserializeOwned + Resource<Scope = NamespaceResourceScope>,
    <K as Resource>::DynamicType: Default,
{
    let api = Api::<K>::namespaced(client.clone(), ns);
    let list = api.list(&ListParams::default()).await?;
    let mut deleted = 0;
    for item in list.items {
        match api.delete(&item.name_any(), &DeleteParams::default()).await {
            Ok(_) => deleted += 1,
            Err(kube::Error::Api(error)) if error.code == 404 => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(deleted)
}

#[cfg(test)]
pub(crate) mod test_support {
    use kube::Client;
    use serde_json::{json, Value};
    use std::{
        collections::HashMap,
        sync::{Arc, Mutex},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };

    #[derive(Clone)]
    struct State {
        routes: Arc<Mutex<HashMap<String, (u16, Value)>>>,
        requests: Arc<Mutex<Vec<(String, String, Value)>>>,
    }

    pub(crate) struct MockApi {
        pub client: Client,
        state: State,
    }

    fn content_length(lines: &mut std::str::Lines<'_>) -> usize {
        lines
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0)
    }
    async fn read_request(stream: &mut TcpStream) -> Option<(String, String, Value)> {
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 4096];
        let header_end;
        loop {
            let read = stream.read(&mut chunk).await.ok()?;
            if read == 0 {
                return None;
            }
            buffer.extend(chunk.iter().take(read));
            if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                header_end = position + 4;
                break;
            }
        }
        let head = String::from_utf8_lossy(buffer.get(..header_end)?).into_owned();
        let mut lines = head.lines();
        let mut parts = lines.next()?.split(' ');
        let method = parts.next()?.to_owned();
        let target = parts.next()?.to_owned();
        let path = target.split('?').next().unwrap_or(&target).to_owned();
        let length = content_length(&mut lines);
        while buffer.len() < header_end + length {
            let read = stream.read(&mut chunk).await.ok()?;
            if read == 0 {
                break;
            }
            buffer.extend(chunk.iter().take(read));
        }
        let body = buffer
            .get(header_end..header_end + length)
            .and_then(|bytes| serde_json::from_slice(bytes).ok())
            .unwrap_or(Value::Null);
        Some((method, path, body))
    }

    fn empty_state() -> State {
        State {
            routes: Arc::new(Mutex::new(HashMap::new())),
            requests: Arc::new(Mutex::new(Vec::new())),
        }
    }
    impl MockApi {
        /// # Panics
        pub(crate) async fn start() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let state = empty_state();
            let server_state = state.clone();
            tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let state = server_state.clone();
                    tokio::spawn(async move {
                        let Some((method, path, body)) = read_request(&mut stream).await else {
                            return;
                        };
                        let key = format!("{method} {path}");
                        state
                            .requests
                            .lock()
                            .unwrap()
                            .push((method, path.clone(), body));
                        let response = state.routes.lock().unwrap().get(&key).cloned();
                        let (status, value) = response.unwrap_or_else(|| {
                            (
                                404,
                                json!({"kind":"Status","status":"Failure","code":404,"reason":"NotFound","message":"not found"}),
                            )
                        });
                        let bytes = serde_json::to_vec(&value).unwrap_or_default();
                        let reply = format!(
                            "HTTP/1.1 {status} Status\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                            bytes.len()
                        );
                        let _write = stream.write_all(reply.as_bytes()).await;
                        let _write = stream.write_all(&bytes).await;
                    });
                }
            });
            let uri = format!("http://{address}").parse().unwrap();
            let client = Client::try_from(kube::Config::new(uri)).unwrap();
            Self { client, state }
        }
        /// # Panics
        pub(crate) fn route(&self, method: &str, path: &str, status: u16, value: Value) {
            self.state
                .routes
                .lock()
                .unwrap()
                .insert(format!("{method} {path}"), (status, value));
        }
        /// # Panics
        pub(crate) fn requests(&self) -> Vec<(String, String, Value)> {
            self.state.requests.lock().unwrap().clone()
        }
    }

    /// # Panics
    pub(crate) fn set_path(root: &mut Value, path: &str, value: Value) {
        let mut current = root;
        for segment in path.trim_start_matches('/').split('/') {
            if let Ok(index) = segment.parse::<usize>() {
                if !current.is_array() {
                    *current = Value::Array(Vec::new());
                }
                let array = current.as_array_mut().unwrap();
                while array.len() <= index {
                    array.push(Value::Null);
                }
                current = array.get_mut(index).unwrap();
            } else {
                if !current.is_object() {
                    *current = Value::Object(Default::default());
                }
                current = current
                    .as_object_mut()
                    .unwrap()
                    .entry(segment.to_owned())
                    .or_insert(Value::Null);
            }
        }
        *current = value;
    }
    pub(crate) fn list(items: Vec<Value>, revision: &str) -> Value {
        let items = Value::Array(items);
        json!({"apiVersion":"v1","kind":"List","metadata":{"resourceVersion":revision},"items":items})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{list, MockApi};
    use serde_json::json;

    #[test]
    /// # Panics
    fn namespace_helpers_cover_defaults_and_termination_shapes() {
        let active: Namespace =
            serde_json::from_value(json!({"metadata":{"name":"demo"},"status":{"phase":"Active"}}))
                .unwrap();
        assert!(!terminating(&active));
        let deleting: Namespace = serde_json::from_value(json!({
            "metadata":{"name":"demo","deletionTimestamp":"2026-01-01T00:00:00Z"}
        }))
        .unwrap();
        assert!(terminating(&deleting));
        let mut terminating_phase = active;
        terminating_phase.status.as_mut().unwrap().phase = Some("Terminating".into());
        assert!(terminating(&terminating_phase));
        assert_eq!(default_account().metadata.name.as_deref(), Some("default"));
        assert_eq!(
            root_ca("pem")
                .data
                .unwrap()
                .get("ca.crt")
                .map(String::as_str),
            Some("pem")
        );
    }

    #[tokio::test]
    /// # Panics
    async fn reconcile_namespace_creates_defaults_and_updates_root_ca() {
        let api = MockApi::start().await;
        let namespace_value = json!({"apiVersion":"v1","kind":"Namespace","metadata":{"name":"demo","uid":"n1","resourceVersion":"1"},"status":{"phase":"Active"}});
        let namespace: Namespace = serde_json::from_value(namespace_value.clone()).unwrap();
        api.route(
            "GET",
            "/api/v1/namespaces/demo",
            200,
            namespace_value.clone(),
        );
        api.route("GET", "/api/v1/namespaces/demo/serviceaccounts/default", 200, json!({"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"default","namespace":"demo"}}));
        api.route("GET", "/api/v1/namespaces/demo/configmaps/kube-root-ca.crt", 200, json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"kube-root-ca.crt","namespace":"demo"},"data":{"ca.crt":"old"}}));
        api.route("PUT", "/api/v1/namespaces/demo/configmaps/kube-root-ca.crt", 200, json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"kube-root-ca.crt","namespace":"demo"},"data":{"ca.crt":"new"}}));
        let ctx = Arc::new(Context {
            client: api.client.clone(),
            ca_pem: "new".into(),
        });
        let action = reconcile_namespace(Arc::new(namespace), ctx).await.unwrap();
        assert_eq!(action, Action::requeue(Duration::from_secs(300)));
        assert!(api
            .requests()
            .iter()
            .any(|(method, path, _)| method == "PUT"
                && path.ends_with("/configmaps/kube-root-ca.crt")));

        let api = MockApi::start().await;
        api.route("GET", "/api/v1/namespaces/demo/serviceaccounts/default", 404, json!({"kind":"Status","status":"Failure","code":404,"reason":"NotFound","message":"not found"}));
        api.route("POST", "/api/v1/namespaces/demo/serviceaccounts", 409, json!({"kind":"Status","status":"Failure","code":409,"reason":"AlreadyExists","message":"exists"}));
        api.route("GET", "/api/v1/namespaces/demo/configmaps/kube-root-ca.crt", 404, json!({"kind":"Status","status":"Failure","code":404,"reason":"NotFound","message":"not found"}));
        api.route("POST", "/api/v1/namespaces/demo/configmaps", 409, json!({"kind":"Status","status":"Failure","code":409,"reason":"AlreadyExists","message":"exists"}));
        api.route(
            "GET",
            "/api/v1/namespaces/demo",
            200,
            namespace_value.clone(),
        );
        let namespace: Namespace = serde_json::from_value(namespace_value).unwrap();
        let ctx = Arc::new(Context {
            client: api.client.clone(),
            ca_pem: "new".into(),
        });
        assert!(reconcile_namespace(Arc::new(namespace), ctx).await.is_ok());
        assert!(api.requests().iter().any(|(method, _, _)| method == "POST"));
    }

    #[tokio::test]
    /// # Panics
    async fn collect_terminating_namespace_drains_and_clears_finalizers() {
        let api = MockApi::start().await;
        for (path, _, _) in mutation_tests::NAMESPACE_ROUTES {
            api.route("GET", path, 200, list(vec![], "1"));
        }
        api.route(
            "GET",
            "/api/v1/namespaces/demo",
            200,
            json!({"apiVersion":"v1","kind":"Namespace","metadata":{"name":"demo","finalizers":["kubernetes"]}}),
        );
        api.route(
            "PUT",
            "/api/v1/namespaces/demo",
            200,
            json!({"apiVersion":"v1","kind":"Namespace","metadata":{"name":"demo","finalizers":[]}}),
        );
        let ctx = Arc::new(Context {
            client: api.client.clone(),
            ca_pem: "new".into(),
        });
        let action = collect_terminating_namespace("demo", ctx).await.unwrap();
        assert_eq!(action, Action::await_change());
        assert!(api
            .requests()
            .iter()
            .any(|(method, path, _)| method == "PUT" && path == "/api/v1/namespaces/demo"));
    }
}

#[cfg(test)]
mod mutation_tests {
    use super::*;
    use crate::test_support::{list, MockApi};
    use serde_json::{json, Value};

    pub(super) const NAMESPACE_ROUTES: [(&str, &str, &str); 15] = [
        (
            "/apis/apps/v1/namespaces/demo/deployments",
            "apps/v1",
            "Deployment",
        ),
        (
            "/apis/apps/v1/namespaces/demo/daemonsets",
            "apps/v1",
            "DaemonSet",
        ),
        (
            "/apis/apps/v1/namespaces/demo/replicasets",
            "apps/v1",
            "ReplicaSet",
        ),
        (
            "/apis/apps/v1/namespaces/demo/statefulsets",
            "apps/v1",
            "StatefulSet",
        ),
        ("/apis/batch/v1/namespaces/demo/jobs", "batch/v1", "Job"),
        (
            "/apis/batch/v1/namespaces/demo/cronjobs",
            "batch/v1",
            "CronJob",
        ),
        ("/api/v1/namespaces/demo/pods", "v1", "Pod"),
        ("/api/v1/namespaces/demo/services", "v1", "Service"),
        (
            "/apis/discovery.k8s.io/v1/namespaces/demo/endpointslices",
            "discovery.k8s.io/v1",
            "EndpointSlice",
        ),
        ("/api/v1/namespaces/demo/configmaps", "v1", "ConfigMap"),
        ("/api/v1/namespaces/demo/secrets", "v1", "Secret"),
        (
            "/api/v1/namespaces/demo/serviceaccounts",
            "v1",
            "ServiceAccount",
        ),
        (
            "/apis/rbac.authorization.k8s.io/v1/namespaces/demo/roles",
            "rbac.authorization.k8s.io/v1",
            "Role",
        ),
        (
            "/apis/rbac.authorization.k8s.io/v1/namespaces/demo/rolebindings",
            "rbac.authorization.k8s.io/v1",
            "RoleBinding",
        ),
        (
            "/apis/coordination.k8s.io/v1/namespaces/demo/leases",
            "coordination.k8s.io/v1",
            "Lease",
        ),
    ];

    /// # Panics
    fn route_namespace_lists(api: &MockApi, counts: [usize; 15]) {
        for (index, (path, api_version, kind)) in NAMESPACE_ROUTES.iter().enumerate() {
            let count = counts.get(index).copied().unwrap_or(0);
            let items: Vec<Value> = (0..count)
                .map(|item| {
                    let name = format!("{}-{item}", kind.to_lowercase());
                    json!({"apiVersion":api_version,"kind":kind,"metadata":{"name":name,"namespace":"demo","uid":format!("{name}-uid"),"resourceVersion":"1"}})
                })
                .collect();
            api.route("GET", path, 200, list(items, "1"));
            for item in 0..count {
                let delete_path = format!("{path}/{}-{item}", kind.to_lowercase());
                api.route(
                    "DELETE",
                    &delete_path,
                    200,
                    json!({"kind":"Status","status":"Success","code":200}),
                );
            }
        }
    }

    #[test]
    /// # Panics
    fn helpers_preserve_root_ca_identity_and_respect_conflict_guards() {
        let root = root_ca("pem");
        assert_eq!(root.metadata.name.as_deref(), Some("kube-root-ca.crt"));
        assert_eq!(
            root.data
                .as_ref()
                .and_then(|data| data.get("ca.crt"))
                .map(String::as_str),
            Some("pem")
        );
    }

    #[tokio::test]
    /// # Panics
    async fn conflict_guard_rejects_non_409_and_default_account_creation_is_observable() {
        let api = MockApi::start().await;
        api.route(
            "POST",
            "/api/v1/namespaces/demo/serviceaccounts",
            500,
            json!({"kind":"Status","status":"Failure","code":500,"reason":"InternalError","message":"boom"}),
        );
        let accounts = Api::<ServiceAccount>::namespaced(api.client.clone(), "demo");
        assert!(create_ignoring_conflict(&accounts, &default_account())
            .await
            .is_err());

        let api = MockApi::start().await;
        api.route(
            "GET",
            "/api/v1/namespaces/demo/serviceaccounts/default",
            404,
            json!({"kind":"Status","status":"Failure","code":404,"reason":"NotFound","message":"missing"}),
        );
        api.route(
            "POST",
            "/api/v1/namespaces/demo/serviceaccounts",
            201,
            json!({"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"default","namespace":"demo"}}),
        );
        let ctx = Context {
            client: api.client.clone(),
            ca_pem: "pem".into(),
        };
        ensure_default_account(&ctx, "demo").await.unwrap();
        assert!(api.requests().iter().any(|(method, path, _)| {
            method == "POST" && path == "/api/v1/namespaces/demo/serviceaccounts"
        }));
    }

    #[tokio::test]
    /// # Panics
    async fn namespace_removal_helpers_sum_each_resource_group() {
        let cases: [([usize; 15], u8); 3] = [
            ([1, 1, 2, 1, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0], 0),
            ([0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 0, 0, 0], 1),
            ([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3], 2),
        ];
        for (counts, which) in cases {
            let api = MockApi::start().await;
            route_namespace_lists(&api, counts);
            let removed = match which {
                0 => remove_workload_objects(&api.client, "demo").await.unwrap(),
                1 => remove_config_objects(&api.client, "demo").await.unwrap(),
                _ => remove_access_objects(&api.client, "demo").await.unwrap(),
            };
            let expected = match which {
                0 => 15,
                1 => 10,
                _ => 6,
            };
            assert_eq!(removed, expected);
        }
    }

    #[tokio::test]
    /// # Panics
    async fn terminating_namespace_requeues_for_each_nonzero_remainder_branch() {
        let cases: [[usize; 15]; 5] = [
            [1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0],
            [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0],
        ];
        for counts in cases {
            let api = MockApi::start().await;
            route_namespace_lists(&api, counts);
            api.route(
                "GET",
                "/api/v1/namespaces/demo",
                200,
                json!({"apiVersion":"v1","kind":"Namespace","metadata":{"name":"demo","finalizers":["kubernetes"]}}),
            );
            api.route(
                "PUT",
                "/api/v1/namespaces/demo",
                200,
                json!({"apiVersion":"v1","kind":"Namespace","metadata":{"name":"demo","finalizers":[]}}),
            );
            let ctx = Arc::new(Context {
                client: api.client.clone(),
                ca_pem: "pem".into(),
            });
            let action = collect_terminating_namespace("demo", ctx).await.unwrap();
            assert_eq!(action, Action::requeue(Duration::from_secs(2)));
            assert!(!api
                .requests()
                .iter()
                .any(|(method, path, _)| method == "PUT" && path == "/api/v1/namespaces/demo"));
        }
    }
}
