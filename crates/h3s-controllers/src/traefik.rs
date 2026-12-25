//! Traefik: in-process HTTP Ingress serving. It is an h3s controller, not an
//! upstream binary or image: every reconciliation lists Ingresses and
//! Services, then the listener proxies a matching HTTP request to its Service.
use crate::Error;
use futures_util::StreamExt;
use k8s_openapi::api::{
    core::v1::Service,
    networking::v1::{Ingress, IngressBackend},
};
use kube::{
    api::{Api, ListParams},
    runtime::{watcher, WatchStreamExt},
    Client,
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

pub const TRAEFIK_CONTROLLER_ID: &str = "system:h3s:traefik";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PortRef {
    Number(u16),
    Name(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub host: String,
    pub path: String,
    pub namespace: String,
    pub service: String,
    pub port: PortRef,
}

#[derive(Default)]
struct Table {
    routes: Vec<Route>,
    addresses: HashMap<(String, String), String>,
    ports: HashMap<(String, String), Vec<(String, u16)>>,
}

/// # Errors
fn resolve_port(ports: Option<&Vec<(String, u16)>>, port: &PortRef) -> Result<u16, String> {
    match port {
        PortRef::Number(number) => Ok(*number),
        PortRef::Name(wanted) => ports
            .and_then(|ports| {
                ports
                    .iter()
                    .find(|(name, _)| name == wanted)
                    .map(|(_, number)| *number)
            })
            .ok_or_else(|| status_line(503, "Service Unavailable", "backend port not published")),
    }
}

type BackendTarget = (String, u16);

/// Route table shared by a polling reconciler and every HTTP connection.
#[derive(Clone, Default)]
pub struct Gateway(Arc<Mutex<Table>>);

impl Gateway {
    pub fn new() -> Self {
        Self(Arc::new(Mutex::new(Table::default())))
    }

    fn table(&self) -> MutexGuard<'_, Table> {
        match self.0.lock() {
            Ok(table) => table,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    pub fn rebuild(&self, ingresses: &[Ingress], services: &[Service]) {
        let mut table = self.table();
        table.addresses.clear();
        table.ports.clear();
        for service in services {
            let namespace = service.metadata.namespace.clone().unwrap_or_default();
            let name = service.metadata.name.clone().unwrap_or_default();
            let key = (namespace, name);
            if let Some(spec) = service.spec.as_ref() {
                if let Some(ip) = spec.cluster_ip.as_ref().filter(|ip| ip.as_str() != "None") {
                    table.addresses.insert(key.clone(), ip.clone());
                }
                table.ports.insert(
                    key,
                    spec.ports
                        .iter()
                        .flatten()
                        .filter_map(|port| {
                            u16::try_from(port.port)
                                .ok()
                                .map(|number| (port.name.clone().unwrap_or_default(), number))
                        })
                        .collect(),
                );
            }
        }
        table.routes = ingresses
            .iter()
            .flat_map(ingress_routes)
            .collect::<Vec<_>>();
    }

    pub fn select(&self, host: &str, path: &str) -> Option<Route> {
        self.table()
            .routes
            .iter()
            .filter(|route| route.host.is_empty() || route.host == host)
            .filter(|route| path.starts_with(route.path.as_str()))
            .max_by_key(|route| (usize::from(route.host == host), route.path.len()))
            .cloned()
    }

    /// # Errors
    fn endpoint(&self, route: &Route) -> Result<BackendTarget, String> {
        let table = self.table();
        let key = (route.namespace.clone(), route.service.clone());
        let port = resolve_port(table.ports.get(&key), &route.port)?;
        let address = table
            .addresses
            .get(&key)
            .cloned()
            .ok_or_else(|| status_line(503, "Service Unavailable", "backend has no address"))?;
        if port == 0 {
            return Err(status_line(
                503,
                "Service Unavailable",
                "backend has no port",
            ));
        }
        Ok((address, port))
    }
}

fn backend(backend: &IngressBackend, _namespace: &str) -> Option<(String, PortRef)> {
    let service = backend.service.as_ref()?;
    let port = match service.port.as_ref() {
        Some(port) if port.number.is_some() => {
            PortRef::Number(u16::try_from(port.number.unwrap_or_default()).ok()?)
        }
        Some(port) if port.name.is_some() => PortRef::Name(port.name.clone().unwrap_or_default()),
        _ => return None,
    };
    Some((service.name.clone(), port))
}

/// Routes all valid rules from one Ingress; an optional default backend is a
/// host-less `/` route.
pub fn ingress_routes(ingress: &Ingress) -> Vec<Route> {
    let Some(spec) = ingress.spec.as_ref() else {
        return Vec::new();
    };
    let namespace = ingress.metadata.namespace.clone().unwrap_or_default();
    let mut routes = Vec::new();
    for rule in spec.rules.iter().flatten() {
        let Some(http) = rule.http.as_ref() else {
            continue;
        };
        let host = rule.host.clone().unwrap_or_default().to_ascii_lowercase();
        for path in &http.paths {
            let Some((service, port)) = backend(&path.backend, &namespace) else {
                continue;
            };
            routes.push(Route {
                host: host.clone(),
                path: path
                    .path
                    .as_deref()
                    .filter(|path| !path.is_empty())
                    .unwrap_or("/")
                    .to_owned(),
                namespace: namespace.clone(),
                service,
                port,
            });
        }
    }
    if let Some(default) = spec.default_backend.as_ref() {
        if let Some((service, port)) = backend(default, &namespace) {
            routes.push(Route {
                host: String::new(),
                path: "/".to_owned(),
                namespace,
                service,
                port,
            });
        }
    }
    routes
}

fn status_line(status: u16, reason: &str, message: &str) -> String {
    let body = format!("{status} {reason}: {message}\n");
    format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// # Errors
async fn request_head(stream: &mut TcpStream) -> Result<(String, String, String), String> {
    let mut bytes = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte).await {
            Ok(0) => return Err(status_line(400, "Bad Request", "empty request")),
            Ok(_) => bytes.push(byte[0]),
            Err(_) => return Err(status_line(400, "Bad Request", "unreadable request")),
        }
        if bytes.ends_with(b"\r\n\r\n") || bytes.ends_with(b"\n\n") {
            break;
        }
        if bytes.len() > 64 * 1024 {
            return Err(status_line(
                431,
                "Request Header Fields Too Large",
                "headers too large",
            ));
        }
    }
    let text = String::from_utf8_lossy(&bytes);
    let mut lines = text.lines();
    let mut request = lines.next().unwrap_or_default().split(' ');
    let (Some(method), Some(target), Some(_)) = (request.next(), request.next(), request.next())
    else {
        return Err(status_line(400, "Bad Request", "malformed request line"));
    };
    let host = lines
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("host")
                .then(|| value.trim().to_ascii_lowercase())
        })
        .unwrap_or_default();
    let host = host.split(':').next().unwrap_or(host.as_str()).to_owned();
    let path = target.split(['?', '#']).next().unwrap_or(target).to_owned();
    Ok((method.to_owned(), path, host))
}

async fn write_raw(stream: &mut TcpStream, response: &str) {
    let _write = stream.write_all(response.as_bytes()).await;
}
async fn write_status(stream: &mut TcpStream, status: u16, reason: &str, message: &str) {
    write_raw(stream, &status_line(status, reason, message)).await;
}
/// # Errors
async fn forward(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    address: &str,
) -> std::io::Result<()> {
    let mut backend = TcpStream::connect(address).await?;
    backend
        .write_all(
            format!("{method} {path} HTTP/1.0\r\nhost: {address}\r\nconnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await?;
    backend.flush().await?;
    backend.shutdown().await?;
    tokio::io::copy(&mut backend, stream).await?;
    Ok(())
}
async fn proxy_to(stream: &mut TcpStream, method: &str, path: &str, address: &str) {
    let outcome = tokio::time::timeout(
        Duration::from_secs(30),
        forward(stream, method, path, address),
    )
    .await;
    match outcome {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            write_status(
                stream,
                502,
                "Bad Gateway",
                &format!("backend {address}: {error}"),
            )
            .await;
        }
        Err(_) => {
            write_status(
                stream,
                502,
                "Bad Gateway",
                &format!("backend {address} timed out"),
            )
            .await;
        }
    }
}
async fn route_request(
    stream: &mut TcpStream,
    gateway: &Gateway,
    method: &str,
    path: &str,
    host: &str,
) {
    let Some(route) = gateway.select(host, path) else {
        write_status(stream, 404, "Not Found", "no such host on this gateway").await;
        return;
    };
    match gateway.endpoint(&route) {
        Ok((ip, port)) => proxy_to(stream, method, path, &format!("{ip}:{port}")).await,
        Err(response) => write_raw(stream, &response).await,
    }
}
/// Route one request and proxy it to its backend Service's cluster IP.
pub async fn serve(mut stream: TcpStream, gateway: Gateway) {
    let (method, path, host) = match request_head(&mut stream).await {
        Ok(head) => head,
        Err(response) => {
            write_raw(&mut stream, &response).await;
            return;
        }
    };
    route_request(&mut stream, &gateway, &method, &path, &host).await;
}

/// # Errors
async fn reconcile(
    gateway: &Gateway,
    ingresses: &Api<Ingress>,
    services: &Api<Service>,
) -> Result<(), Error> {
    let ingresses = ingresses.list(&ListParams::default()).await?;
    let services = services.list(&ListParams::default()).await?;
    gateway.rebuild(&ingresses.items, &services.items);
    Ok(())
}
async fn reconcile_report(gateway: &Gateway, ingresses: &Api<Ingress>, services: &Api<Service>) {
    if let Err(error) = reconcile(gateway, ingresses, services).await {
        eprintln!("traefik controller: {error}");
    }
}
async fn accept_client(listener: &TcpListener, gateway: &Gateway) {
    match listener.accept().await {
        Ok((stream, _)) => {
            let gateway = gateway.clone();
            tokio::spawn(async move { serve(stream, gateway).await });
        }
        Err(error) => eprintln!("traefik accept failed: {error}"),
    }
}

/// Reconciles Ingresses and Services from watches with a slow safety resync and
/// accepts matching HTTP requests. Cancellation drops the listener with the server process.
/// # Errors
pub async fn run_traefik(client: Client, listener: TcpListener) -> Result<(), Error> {
    let gateway = Gateway::new();
    let ingresses = Api::<Ingress>::all(client.clone());
    let services = Api::<Service>::all(client.clone());
    let mut ingress_watch = Box::pin(
        watcher(
            Api::<Ingress>::all(client.clone()),
            watcher::Config::default(),
        )
        .default_backoff(),
    );
    let mut service_watch = Box::pin(
        watcher(
            Api::<Service>::all(client.clone()),
            watcher::Config::default(),
        )
        .default_backoff(),
    );
    let mut tick = tokio::time::interval(Duration::from_secs(45));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let reconcile_now = tokio::select! {
            _ = ingress_watch.next() => true,
            _ = service_watch.next() => true,
            _ = tick.tick() => true,
            _ = accept_client(&listener, &gateway) => false,
        };
        if reconcile_now {
            reconcile_report(&gateway, &ingresses, &services).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{from_value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    /// # Panics
    fn routes_prefer_exact_host_then_longest_path_then_default_backend() {
        let ingress: Ingress = from_value(json!({
            "metadata": {"name": "web", "namespace": "default"},
            "spec": {
                "defaultBackend": {"service": {"name": "fallback", "port": {"number": 8080}}},
                "rules": [
                    {"host": "app.example", "http": {"paths": [
                        {"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "root", "port": {"number": 80}}}},
                        {"path": "/api", "pathType": "Prefix", "backend": {"service": {"name": "api", "port": {"number": 9000}}}}
                    ]}}
                ]
            }
        }))
        .unwrap();
        let routes = ingress_routes(&ingress);
        assert_eq!(routes.len(), 3);
        let gateway = Gateway::new();
        let service: Service = from_value(json!({
            "metadata": {"name": "api", "namespace": "default"},
            "spec": {"clusterIP": "10.43.0.20", "ports": [{"port": 9000}]}
        }))
        .unwrap();
        gateway.rebuild(&[ingress], &[service]);
        let route = gateway.select("app.example", "/api/v1").unwrap();
        assert_eq!(route.service, "api");
        assert_eq!(route.path, "/api");
        let route = gateway.select("elsewhere", "/").unwrap();
        assert_eq!(route.service, "fallback");
    }

    #[tokio::test]
    /// # Panics
    async fn matched_requests_reach_backend_and_unmatched_return_404() {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = origin.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = origin.accept().await {
                let mut bytes = Vec::new();
                let _ = stream.read_to_end(&mut bytes).await;
                let _ = stream
                    .write_all(b"HTTP/1.0 200 OK\r\ncontent-length: 4\r\n\r\nfrom")
                    .await;
            }
        });
        let ingress: Ingress = from_value(json!({
            "metadata": {"name": "web", "namespace": "default"},
            "spec": {"rules": [{"host": "app.example", "http": {"paths": [
                {"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "echo", "port": {"number": port}}}}
            ]}}]}
        })).unwrap();
        let service: Service = from_value(json!({
            "metadata": {"name": "echo", "namespace": "default"},
            "spec": {"clusterIP": "127.0.0.1", "ports": [{"port": port}]}
        }))
        .unwrap();
        let gateway = Gateway::new();
        gateway.rebuild(&[ingress], &[service]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let served = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            serve(stream, gateway).await;
        });
        let mut client = TcpStream::connect(address).await.unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nhost: app.example\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.0 200"), "{response}");
        assert!(response.ends_with("from"), "{response}");
        served.await.unwrap();
    }

    #[test]
    /// # Panics
    fn endpoint_reports_missing_ports_addresses_and_zero_port() {
        let gateway = Gateway::new();
        let no_port: Service = from_value(json!({
            "metadata": {"name": "no-port", "namespace": "default"},
            "spec": {"clusterIP": "10.43.0.10", "ports": []}
        }))
        .unwrap();
        let zero: Service = from_value(json!({
            "metadata": {"name": "zero", "namespace": "default"},
            "spec": {"clusterIP": "10.43.0.10", "ports": [{"port": 0, "name": "http"}]}
        }))
        .unwrap();
        gateway.rebuild(&[], &[no_port, zero]);
        let named = Route {
            host: String::new(),
            path: "/".into(),
            namespace: "default".into(),
            service: "no-port".into(),
            port: PortRef::Name("http".into()),
        };
        assert!(gateway.endpoint(&named).unwrap_err().contains("503"));
        let missing = Route {
            service: "missing".into(),
            port: PortRef::Number(80),
            ..named.clone()
        };
        assert!(gateway.endpoint(&missing).unwrap_err().contains("503"));
        let zero_route = Route {
            service: "zero".into(),
            port: PortRef::Name("http".into()),
            ..named
        };
        assert!(gateway.endpoint(&zero_route).unwrap_err().contains("503"));
    }

    #[tokio::test]
    /// # Panics
    async fn serve_reports_bad_requests_unmatched_routes_and_unreachable_backends() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let gateway = Gateway::new();
        let served = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            serve(stream, gateway).await;
        });
        let mut client = TcpStream::connect(address).await.unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nhost: missing\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 404"), "{response}");
        served.await.unwrap();

        let gateway = Gateway::new();
        let ingress: Ingress = from_value(json!({
            "metadata": {"name": "web", "namespace": "default"},
            "spec": {"rules": [{"host": "app.example", "http": {"paths": [
                {"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "down", "port": {"number": 1}}}}
            ]}}]}
        }))
        .unwrap();
        let service: Service = from_value(json!({
            "metadata": {"name": "down", "namespace": "default"},
            "spec": {"clusterIP": "127.0.0.1", "ports": [{"port": 1}]}
        }))
        .unwrap();
        gateway.rebuild(&[ingress], &[service]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let served = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            serve(stream, gateway).await;
        });
        let mut client = TcpStream::connect(address).await.unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nhost: app.example\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 502"), "{response}");
        served.await.unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let served = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            serve(stream, Gateway::new()).await;
        });
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(b"BAD\r\n\r\n").await.unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 400"), "{response}");
        served.await.unwrap();
    }

    #[tokio::test]
    /// # Panics
    async fn reconcile_rebuilds_gateway_and_accept_client_accepts_connections() {
        let api = crate::test_support::MockApi::start().await;
        api.route(
            "GET",
            "/apis/networking.k8s.io/v1/ingresses",
            200,
            crate::test_support::list(
                vec![json!({
                    "metadata":{"name":"web","namespace":"default"},
                    "spec":{"rules":[{"host":"app.example","http":{"paths":[
                        {"path":"/","pathType":"Prefix","backend":{"service":{"name":"echo","port":{"number":80}}}}
                    ]}}]}
                })],
                "1",
            ),
        );
        api.route(
            "GET",
            "/api/v1/services",
            200,
            crate::test_support::list(
                vec![json!({
                    "metadata":{"name":"echo","namespace":"default"},
                    "spec":{"clusterIP":"10.43.0.20","ports":[{"port":80}]}
                })],
                "1",
            ),
        );
        let gateway = Gateway::new();
        let ingresses = Api::<Ingress>::all(api.client.clone());
        let services = Api::<Service>::all(api.client.clone());
        reconcile(&gateway, &ingresses, &services).await.unwrap();
        assert_eq!(gateway.select("app.example", "/").unwrap().service, "echo");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let client = TcpStream::connect(address);
        let (connected, _) = tokio::join!(client, accept_client(&listener, &gateway));
        assert!(connected.is_ok());
    }
}

#[cfg(test)]
mod mutation_tests {
    use super::*;
    use crate::test_support::{list, MockApi};
    use serde_json::json;

    #[test]
    /// # Panics
    fn port_resolution_rejects_unknown_named_ports() {
        let ports = vec![("other".into(), 8080u16)];
        assert_eq!(
            resolve_port(Some(&ports), &PortRef::Name("http".into())),
            Err(status_line(
                503,
                "Service Unavailable",
                "backend port not published"
            ))
        );
        assert_eq!(
            resolve_port(Some(&ports), &PortRef::Name("other".into())),
            Ok(8080)
        );
    }

    #[tokio::test]
    /// # Panics
    async fn reconcile_report_rebuilds_routes_and_accept_client_serves_http() {
        let api = MockApi::start().await;
        api.route(
            "GET",
            "/apis/networking.k8s.io/v1/ingresses",
            200,
            list(
                vec![json!({"metadata":{"name":"web","namespace":"default"},"spec":{"rules":[{"host":"app.example","http":{"paths":[{"path":"/","pathType":"Prefix","backend":{"service":{"name":"echo","port":{"number":80}}}}]}}]}})],
                "1",
            ),
        );
        api.route(
            "GET",
            "/api/v1/services",
            200,
            list(
                vec![json!({"metadata":{"name":"echo","namespace":"default"},"spec":{"clusterIP":"10.43.0.20","ports":[{"port":80}]}})],
                "1",
            ),
        );
        let gateway = Gateway::new();
        let ingresses = Api::<Ingress>::all(api.client.clone());
        let services = Api::<Service>::all(api.client.clone());
        reconcile_report(&gateway, &ingresses, &services).await;
        assert_eq!(gateway.select("app.example", "/").unwrap().service, "echo");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accept_gateway = Gateway::new();
        let accept = tokio::spawn(async move {
            accept_client(&listener, &accept_gateway).await;
        });
        let mut client = TcpStream::connect(address).await.unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nhost: missing\r\n\r\n")
            .await
            .unwrap();
        let mut buffer = vec![0u8; 256];
        let read = tokio::time::timeout(Duration::from_secs(1), client.read(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        let response = String::from_utf8_lossy(buffer.get(..read).unwrap_or_default()).into_owned();
        assert!(response.starts_with("HTTP/1.1 404"), "{response}");
        accept.abort();
        drop(accept.await);
    }

    #[tokio::test]
    /// # Panics
    async fn traefik_controller_stays_pending_until_cancelled() {
        let api = MockApi::start().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut task = tokio::spawn(run_traefik(api.client.clone(), listener));
        let outcome = tokio::time::timeout(Duration::from_millis(80), &mut task).await;
        assert!(outcome.is_err(), "traefik loop returned early");
        task.abort();
        drop(task.await);
    }
}
