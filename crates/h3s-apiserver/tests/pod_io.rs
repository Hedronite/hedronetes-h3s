#![expect(
    clippy::expect_used,
    reason = "test fixtures operate on known-good API objects"
)]
mod common;
use common::{Server, JOIN_TOKEN};
use h3s_kubelet::{Agent, Config};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::{fs, path::Path, time::Duration};
use tokio::task::JoinHandle;

struct Running(JoinHandle<()>);
impl Drop for Running {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn config(s: &Server, dir: &Path, runtime: bool) -> Config {
    fs::write(dir.join("ca.pem"), s.pki.ca_pem()).unwrap();
    Config {
        servers: vec![s.endpoint()],
        ca_file: dir.join("ca.pem"),
        node_name: "worker".into(),
        node_ip: "192.0.2.2".parse().unwrap(),
        data_dir: dir.join("state"),
        token: Some(JOIN_TOKEN.into()),
        kubelet_port: 0,
        runtime_endpoint: runtime
            .then(|| format!("unix://{}", dir.join("containerd.sock").display())),
        default_runtime_handler: "youki".into(),
        service_proxy_nft: None,
        cluster_dns: None,
        join_mode: h3s_kubelet::JoinMode::H3s,
        kubeconfig: None,
        node_labels: Default::default(),
        token_audience: None,
    }
}

async fn text(s: &Server, method: &str, path: &str) -> (u16, String) {
    let response = s.raw(s.admin(), method, path, json!({}), &[]).await;
    let code = response.status().as_u16();
    let body = String::from_utf8(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    (code, body)
}

fn pod_spec(name: &str) -> Value {
    json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":name},"spec":{"automountServiceAccountToken":false,"securityContext":{"runAsNonRoot":true,"runAsUser":65534,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"web","image":"example.invalid/web:v1","securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}})
}

async fn healthy(s: &Server) {
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let (code, _) = text(s, "GET", "/api/v1/nodes/worker/proxy/healthz").await;
            if code == 200 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("kubelet health");
}

#[tokio::test]
async fn discovery_advertises_pod_log_and_exec() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let (_, discovery) = s.json(s.admin(), "GET", "/api/v1", json!({})).await;
    let names: Vec<_> = discovery["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["name"].as_str().unwrap().to_owned())
        .collect();
    assert!(names.contains(&"pods/log".into()), "{names:?}");
    assert!(names.contains(&"pods/exec".into()), "{names:?}");
}

#[tokio::test]
async fn log_follow_and_missing_pod_and_unassigned_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let (code, body) = text(
        &s,
        "GET",
        "/api/v1/namespaces/default/pods/missing/log?follow=true",
    )
    .await;
    assert_eq!(code, 400, "{body}");
    assert!(body.contains("follow"), "{body}");
    let (code, body) = text(&s, "GET", "/api/v1/namespaces/default/pods/missing/log").await;
    assert_eq!(code, 404, "{body}");
    let (code, created) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/default/pods",
            pod_spec("web"),
        )
        .await;
    assert_eq!(code, 201, "{created}");
    let (code, body) = text(&s, "GET", "/api/v1/namespaces/default/pods/web/log").await;
    assert_eq!(code, 400, "{body}");
    assert!(body.contains("assigned"), "{body}");
    let (code, body) = text(&s, "GET", "/api/v1/namespaces/default/pods/web/exec").await;
    assert_eq!(code, 400, "{body}");
    assert!(body.contains("command"), "{body}");
}

#[tokio::test]
async fn assigned_pod_logs_read_kubelet_container_log_file() {
    let root = tempfile::tempdir().unwrap();
    let s = Server::start(root.path()).await;
    let dir = tempfile::tempdir().unwrap();
    let agent = Agent::connect(config(&s, dir.path(), true)).await.unwrap();
    let _agent = Running(tokio::spawn(async move {
        agent.run().await.unwrap();
    }));
    healthy(&s).await;
    let (code, created) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/default/pods",
            pod_spec("web"),
        )
        .await;
    assert_eq!(code, 201, "{created}");
    let (code, bound) = s
        .json(
            s.admin(),
            "POST",
            "/api/v1/namespaces/default/pods/web/binding",
            json!({"apiVersion":"v1","kind":"Binding","metadata":{"name":"web","namespace":"default"},"target":{"apiVersion":"v1","kind":"Node","name":"worker"}}),
        )
        .await;
    assert_eq!(code, 201, "{bound}");
    let (code, mut pod) = s
        .json(
            s.admin(),
            "GET",
            "/api/v1/namespaces/default/pods/web",
            json!({}),
        )
        .await;
    assert_eq!(code, 200, "{pod}");
    let uid = pod["metadata"]["uid"].as_str().unwrap().to_owned();
    pod["status"]["containerStatuses"] = json!([{
        "name":"web",
        "image":"example.invalid/web:v1",
        "imageID":"example.invalid/web@sha256:0",
        "containerID":"containerd://abcdef0123456789",
        "ready":true,
        "restartCount":0,
        "started":true,
        "state":{"running":{"startedAt":"2026-09-08T00:00:00Z"}}
    }]);
    let (code, status) = s
        .json(
            s.admin(),
            "PUT",
            "/api/v1/namespaces/default/pods/web/status",
            pod,
        )
        .await;
    assert_eq!(code, 200, "{status}");
    let log = dir
        .path()
        .join("state/agent/pods")
        .join(&uid)
        .join("logs/web-0.log");
    fs::create_dir_all(log.parent().unwrap()).unwrap();
    fs::write(
        &log,
        "2026-09-08T00:00:00.000000000Z stdout F ready from cri\n",
    )
    .unwrap();
    let (code, body) = text(&s, "GET", "/api/v1/namespaces/default/pods/web/log").await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(body, "ready from cri\n");
    let (code, body) = text(
        &s,
        "GET",
        "/api/v1/namespaces/default/pods/web/log?timestamps=true",
    )
    .await;
    assert_eq!(code, 200, "{body}");
    assert!(
        body.contains("2026-09-08T00:00:00.000000000Z ready from cri"),
        "{body}"
    );
}
