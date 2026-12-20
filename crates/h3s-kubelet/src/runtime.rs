#![expect(
    clippy::expect_used,
    reason = "kubelet state is validated by the pod/volume lifecycle before this module unwraps it"
)]
//! Desired Pods are fetched through the node-authorized API; CRI is authoritative
//! for observed processes. A failed/incomplete LIST never triggers orphan GC.
use crate::{dns, inputs, invalid, now, pod, probe, runtime_class, volumes, Agent, Error, Result};
use h3s_certs::private;
use h3s_cri::{v1::*, Cri};
use reqwest::Method;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::{Path, PathBuf},
    time::Duration,
};
macro_rules! rpc {
    ($e:expr) => {
        $e.await.map_err(h3s_cri::Error::from)?.into_inner()
    };
}
/// CRI log file name under the Pod log directory. Keep in lockstep with
/// containerd's log_path assignment so kubectl logs can find the file.
pub fn container_log_relpath(container_name: &str, attempt: u32) -> String {
    format!("{container_name}-{attempt}.log")
}

pub struct Runtime {
    endpoint: String,
    cluster_dns: Option<dns::ClusterDns>,
    default_runtime_handler: String,
    root: PathBuf,
    probes: tokio::sync::Mutex<probe::State>,
    seen: std::sync::Mutex<HashSet<String>>,
}
fn valid_endpoint_path(path: &str) -> bool {
    Path::new(path).is_absolute()
        && !path.contains('\0')
        && !Path::new(path)
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
}
impl Runtime {
    pub fn new(
        endpoint: String,
        root: PathBuf,
        cluster_dns: Option<dns::ClusterDns>,
        default_runtime_handler: String,
    ) -> Result<Self> {
        let path = endpoint.strip_prefix("unix://").unwrap_or(&endpoint);
        if !valid_endpoint_path(path) {
            return Err(invalid("runtime endpoint must be an absolute Unix socket"));
        }
        if !runtime_class::valid_handler(&default_runtime_handler) {
            return Err(invalid(
                "default runtime handler must be a lowercase DNS label",
            ));
        }
        private::directory(&root)?;
        Ok(Self {
            endpoint,
            cluster_dns,
            default_runtime_handler,
            root,
            probes: tokio::sync::Mutex::new(probe::State::default()),
            seen: std::sync::Mutex::new(HashSet::new()),
        })
    }
    /// Absolute log file for a container attempt under this runtime root.
    pub fn container_log_file(&self, pod_uid: &str, container_name: &str, attempt: u32) -> PathBuf {
        self.root
            .join(pod_uid)
            .join("logs")
            .join(container_log_relpath(container_name, attempt))
    }
    pub fn read_container_log(
        &self,
        pod_uid: &str,
        container_name: &str,
        attempt: u32,
    ) -> Result<Vec<u8>> {
        let path = self.container_log_file(pod_uid, container_name, attempt);
        std::fs::read(&path).map_err(Error::from)
    }
    pub async fn exec_sync(
        &self,
        container_id: &str,
        cmd: Vec<String>,
        timeout: i64,
    ) -> Result<ExecSyncResponse> {
        if container_id.is_empty() || cmd.is_empty() {
            return Err(invalid("exec requires a container id and command"));
        }
        let cri = Cri::connect(&self.endpoint).await?;
        Ok(cri
            .runtime()
            .exec_sync(ExecSyncRequest {
                container_id: container_id.into(),
                cmd,
                timeout,
            })
            .await
            .map_err(h3s_cri::Error::from)?
            .into_inner())
    }
    pub async fn healthy(&self) -> bool {
        tokio::time::timeout(Duration::from_secs(5), async {
            let cri = Cri::connect(&self.endpoint).await?;
            let status = cri
                .runtime()
                .status(StatusRequest { verbose: false })
                .await
                .map_err(h3s_cri::Error::from)?
                .into_inner()
                .status;
            Ok::<bool, h3s_cri::Error>(status.is_some_and(|s| {
                ["RuntimeReady", "NetworkReady"]
                    .iter()
                    .all(|kind| s.conditions.iter().any(|c| c.r#type == *kind && c.status))
            }))
        })
        .await
        .is_ok_and(|v| v.unwrap_or(false))
    }
    pub async fn sweep(&self, agent: &Agent) -> Result<()> {
        let path = format!("api/v1/pods?fieldSelector=spec.nodeName%3D{}", agent.name);
        let (code, list) = agent.request(Method::GET, &path, None).await?;
        if code != 200 {
            return Err(Error::Status(code));
        }
        if list["metadata"]["continue"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
        {
            return Err(invalid("incomplete assigned Pod list"));
        }
        let pods = list["items"]
            .as_array()
            .filter(|p| p.len() <= 256)
            .ok_or_else(|| invalid("invalid or oversized assigned Pod list"))?;
        let mut desired = HashSet::new();
        for p in pods {
            if pod::text(&p["spec"], "nodeName")? != agent.name {
                return Err(invalid("assigned list contains foreign Pod"));
            }
            for key in ["name", "namespace"] {
                if !pod::safe_component(pod::text(&p["metadata"], key)?) {
                    return Err(invalid("invalid Pod path identity"));
                }
            }
            let uid = pod::text(&p["metadata"], "uid")?;
            if !pod::safe_component(uid) || !desired.insert(uid.to_owned()) {
                return Err(invalid("invalid or duplicate Pod UID"));
            }
        }
        let cri = Cri::connect(&self.endpoint).await?;
        let filter = PodSandboxFilter {
            label_selector: HashMap::from([(pod::NODE.into(), agent.name.clone())]),
            ..Default::default()
        };
        let sandboxes = rpc!(cri.runtime().list_pod_sandbox(ListPodSandboxRequest {
            filter: Some(filter)
        }))
        .items;
        let mut probes = self.probes.lock().await;
        let mut observed_ids = HashSet::new();
        for p in pods {
            let uid = pod::text(&p["metadata"], "uid")?;
            let own: Vec<_> = sandboxes
                .iter()
                .filter(|s| {
                    pod::owned(&s.labels, &agent.name)
                        && s.labels.get(pod::UID).is_some_and(|id| id == uid)
                })
                .cloned()
                .collect();
            if !p["metadata"]["deletionTimestamp"].is_null() {
                for s in own {
                    remove(&cri, &s, &agent.name).await?;
                }
                let dir = self.root.join(uid);
                if dir.try_exists()? {
                    private::directory(&dir)?;
                    volumes::cleanup(&dir)?;
                    std::fs::remove_dir_all(dir)?;
                }
                continue;
            }
            match self.sync(&cri, agent, p, own, &mut probes).await {
                Ok(status) => {
                    for c in status["containerStatuses"].as_array().into_iter().flatten() {
                        if let Some(id) = c["containerID"]
                            .as_str()
                            .and_then(|s| s.strip_prefix("containerd://"))
                        {
                            observed_ids.insert(id.to_owned());
                        }
                    }
                    publish(agent, p, status).await?;
                }
                Err(e) => {
                    eprintln!("h3s Pod {uid}: {e}; retrying");
                    let mut status = if p["status"].is_object() {
                        p["status"].clone()
                    } else {
                        json!({})
                    };
                    if status["phase"].is_null() {
                        status["phase"] = json!("Pending");
                    }
                    status["reason"] = json!("PodSyncError");
                    status["message"] =
                        json!("Pod configuration or runtime operation failed; retrying");
                    conditions(&mut status, p, false, false);
                    publish(agent, p, status).await?;
                }
            }
        }
        // Only the complete, validated API snapshot can establish absence.
        for s in &sandboxes {
            if pod::owned(&s.labels, &agent.name) && !desired.contains(&s.labels[pod::UID]) {
                remove(&cri, s, &agent.name).await?;
            }
        }
        // Include directories left by a failed sync before sandbox creation.
        // This runs only after successful CRI removal of all orphan sandboxes.
        for entry in std::fs::read_dir(&self.root)? {
            let entry = entry?;
            let name = entry.file_name();
            let uid = name
                .to_str()
                .filter(|s| pod::safe_component(s))
                .ok_or_else(|| invalid("invalid local Pod directory identity"))?;
            if !desired.contains(uid) {
                private::directory(&entry.path())?;
                volumes::cleanup(&entry.path())?;
                std::fs::remove_dir_all(entry.path())?;
            }
        }
        probes.retain(&observed_ids);
        self.seen
            .lock()
            .expect("runtime observation lock")
            .retain(|id| observed_ids.contains(id));
        Ok(())
    }
    async fn sync(
        &self,
        cri: &Cri,
        agent: &Agent,
        p: &Value,
        mut sandboxes: Vec<PodSandbox>,
        probes: &mut probe::State,
    ) -> Result<Value> {
        pod::validate(p, &agent.name)?;
        let handler =
            runtime_class::resolve_handler(agent, cri, p, &self.default_runtime_handler).await?;
        let dns_config = dns::for_pod(p, self.cluster_dns.as_ref())?;
        let uid = pod::text(&p["metadata"], "uid")?;
        let name = pod::text(&p["metadata"], "name")?;
        let ns = pod::text(&p["metadata"], "namespace")?;
        let root = self.root.join(uid);
        private::directory(&root)?;
        let logs = root.join("logs");
        private::directory(&logs)?;
        volumes::prepare(agent, p, &root).await?;
        let mut prepared = vec![];
        for c in p["spec"]["containers"]
            .as_array()
            .expect("validated containers")
        {
            let mut identity = json!({"container":c,"podSecurityContext":p["spec"]["securityContext"],"runtimeProfile":h3s_api::pod_profile::PodRuntimeProfile::NAME,"runtimeHandler":handler.as_str()});
            if p["spec"]["volumes"]
                .as_array()
                .is_some_and(|v| !v.is_empty())
            {
                identity["volumes"] = p["spec"]["volumes"].clone();
            }
            let hash = format!(
                "{:x}",
                Sha256::digest(serde_json::to_vec(&identity).expect("container JSON"))
            );
            let mut labels = pod::labels(&agent.name, uid);
            labels.insert(pod::HASH.into(), hash);
            let config = ContainerConfig {
                metadata: Some(ContainerMetadata {
                    name: pod::text(c, "name")?.into(),
                    attempt: 0,
                }),
                image: Some(ImageSpec {
                    image: pod::text(c, "image")?.into(),
                    ..Default::default()
                }),
                command: pod::strings(&c["command"])?,
                args: pod::strings(&c["args"])?,
                working_dir: c["workingDir"].as_str().unwrap_or("").into(),
                mounts: volumes::mounts(p, c, &root)?,
                labels,
                linux: Some(LinuxContainerConfig {
                    resources: Some(pod::resources(c)?),
                    security_context: Some(pod::security(p, c)?),
                }),
                ..Default::default()
            };
            prepared.push((c, config));
        }
        sandboxes.sort_by_key(|s| std::cmp::Reverse(s.created_at));
        let sandbox_attempt = sandboxes
            .iter()
            .filter_map(|s| s.metadata.as_ref().map(|m| m.attempt))
            .max()
            .map(|n| n.saturating_add(1))
            .unwrap_or(0);
        let existing = sandboxes
            .iter()
            .find(|s| runtime_class::sandbox_reusable(s, &handler))
            .map(|s| s.id.clone());
        for s in &sandboxes {
            if Some(&s.id) != existing.as_ref() {
                remove(cri, s, &agent.name).await?;
            }
        }
        let sandbox = PodSandboxConfig {
            metadata: Some(PodSandboxMetadata {
                name: name.into(),
                namespace: ns.into(),
                uid: uid.into(),
                attempt: sandbox_attempt,
            }),
            hostname: p["spec"]["hostname"].as_str().unwrap_or(name).into(),
            log_directory: logs
                .to_str()
                .ok_or_else(|| invalid("non UTF-8 Pod log path"))?
                .into(),
            dns_config: Some(dns_config),
            labels: pod::labels(&agent.name, uid),
            linux: Some(LinuxPodSandboxConfig {
                cgroup_parent: "h3s-pods.slice".into(),
                security_context: Some(LinuxSandboxSecurityContext {
                    namespace_options: Some(NamespaceOption {
                        network: NamespaceMode::Pod as i32,
                        pid: NamespaceMode::Container as i32,
                        ipc: NamespaceMode::Pod as i32,
                        ..Default::default()
                    }),
                    seccomp: Some(SecurityProfile {
                        profile_type: security_profile::ProfileType::RuntimeDefault as i32,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let sandbox_id = if let Some(id) = existing {
            id
        } else {
            rpc!(cri.runtime().run_pod_sandbox(RunPodSandboxRequest {
                config: Some(sandbox.clone()),
                runtime_handler: handler.clone()
            }))
            .pod_sandbox_id
        };
        let ps = rpc!(cri.runtime().pod_sandbox_status(PodSandboxStatusRequest {
            pod_sandbox_id: sandbox_id.clone(),
            verbose: false
        }))
        .status
        .ok_or_else(|| invalid("runtime omitted sandbox status"))?;
        let ip = ps.network.map(|n| n.ip).unwrap_or_default();
        let all = rpc!(cri.runtime().list_containers(ListContainersRequest {
            filter: Some(ContainerFilter {
                pod_sandbox_id: sandbox_id.clone(),
                label_selector: pod::labels(&agent.name, uid),
                ..Default::default()
            })
        }))
        .containers;
        let mut statuses = vec![];
        let mut all_ready = true;
        let mut any_running = false;
        let mut all_terminated = true;
        let mut all_success = true;
        for (c, mut config) in prepared {
            let container_name = pod::text(c, "name")?;
            let mut matches: Vec<_> = all
                .iter()
                .filter(|r| {
                    pod::owned(&r.labels, &agent.name)
                        && r.labels.get(pod::UID).is_some_and(|s| s == uid)
                        && r.metadata
                            .as_ref()
                            .is_some_and(|m| m.name == container_name)
                })
                .collect();
            matches.sort_by_key(|r| {
                std::cmp::Reverse(r.metadata.as_ref().map(|m| m.attempt).unwrap_or(0))
            });
            let mut current = None;
            if let Some(r) = matches.first() {
                current = rpc!(cri.runtime().container_status(ContainerStatusRequest {
                    container_id: r.id.clone(),
                    verbose: false
                }))
                .status;
            }
            let old_restart = p["status"]["containerStatuses"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|s| s["name"] == container_name)
                .and_then(|s| s["restartCount"].as_u64())
                .unwrap_or(0)
                .min(u32::MAX as u64) as u32;
            let same = matches
                .first()
                .is_some_and(|r| r.labels.get(pod::HASH) == config.labels.get(pod::HASH));
            let restart = should_restart(
                current.as_ref(),
                same,
                p["spec"]["restartPolicy"].as_str().unwrap_or("Always"),
            );
            if restart
                && current.as_ref().is_none_or(|s| {
                    s.state != ContainerState::ContainerExited as i32 || !same || retry_due(s)
                })
            {
                let attempt = current
                    .as_ref()
                    .and_then(|s| s.metadata.as_ref())
                    .map(|m| m.attempt.saturating_add(1))
                    .unwrap_or(old_restart);
                config.metadata.as_mut().expect("metadata").attempt = attempt;
                config.log_path = container_log_relpath(container_name, attempt);
                let env = inputs::env(agent, p, c).await?;
                let vars: BTreeMap<_, _> = env
                    .iter()
                    .map(|e| (e.key.clone(), e.value.clone()))
                    .collect();
                config.command = config
                    .command
                    .iter()
                    .map(|s| inputs::expand(s, &vars))
                    .collect();
                config.args = config
                    .args
                    .iter()
                    .map(|s| inputs::expand(s, &vars))
                    .collect();
                config.envs = env;
                pull(cri, c, &sandbox).await?;
                if let Some(s) = &current {
                    stop(cri, &s.id, p).await?;
                }
                let id = rpc!(cri.runtime().create_container(CreateContainerRequest {
                    pod_sandbox_id: sandbox_id.clone(),
                    config: Some(config),
                    sandbox_config: Some(sandbox.clone())
                }))
                .container_id;
                rpc!(cri.runtime().start_container(StartContainerRequest {
                    container_id: id.clone()
                }));
                current = rpc!(cri.runtime().container_status(ContainerStatusRequest {
                    container_id: id,
                    verbose: false
                }))
                .status;
            } else if current
                .as_ref()
                .is_some_and(|s| same && s.state == ContainerState::ContainerCreated as i32)
            {
                let id = current.as_ref().expect("created").id.clone();
                rpc!(cri.runtime().start_container(StartContainerRequest {
                    container_id: id.clone()
                }));
                current = rpc!(cri.runtime().container_status(ContainerStatusRequest {
                    container_id: id,
                    verbose: false
                }))
                .status;
            }
            let Some(s) = current else {
                return Err(invalid("runtime omitted container status"));
            };
            if self
                .seen
                .lock()
                .expect("runtime observation lock")
                .insert(s.id.clone())
            {
                eprintln!(
                    "h3s Pod {uid}: observed container={} state={}",
                    s.id, s.state
                );
            }
            // Retain the latest observation for recovery/restart counts; reclaim
            // superseded containers only after a replacement is observed.
            for old in matches {
                if old.id != s.id {
                    stop(cri, &old.id, p).await?;
                    rpc!(cri.runtime().remove_container(RemoveContainerRequest {
                        container_id: old.id.clone()
                    }));
                }
            }
            let running = s.state == ContainerState::ContainerRunning as i32;
            let terminated = s.state == ContainerState::ContainerExited as i32;
            let ready = running && probes.ready(cri, &s.id, c, &ip, s.started_at).await?;
            any_running |= running;
            all_ready &= ready;
            all_terminated &= terminated;
            all_success &= terminated && s.exit_code == 0;
            let state = if running {
                json!({"running":{"startedAt":stamp(s.started_at)}})
            } else if terminated {
                json!({"terminated":{"exitCode":s.exit_code,"reason":if s.exit_code==0{"Completed"}else{"Error"},"startedAt":stamp(s.started_at),"finishedAt":stamp(s.finished_at),"containerID":format!("containerd://{}",s.id)}})
            } else {
                json!({"waiting":{"reason":"ContainerCreating"}})
            };
            statuses.push(json!({"name":container_name,"image":c["image"],"imageID":s.image_ref,"containerID":format!("containerd://{}",s.id),"ready":ready,"started":running,"restartCount":s.metadata.map(|m|m.attempt).unwrap_or(old_restart),"state":state}));
        }
        let policy = p["spec"]["restartPolicy"].as_str().unwrap_or("Always");
        let phase = if all_terminated && policy != "Always" && (policy == "Never" || all_success) {
            if all_success {
                "Succeeded"
            } else {
                "Failed"
            }
        } else if any_running || all_terminated {
            "Running"
        } else {
            "Pending"
        };
        let mut status = json!({"phase":phase,"hostIP":agent.ip.to_string(),"containerStatuses":statuses,"startTime":p["status"]["startTime"].as_str().map(str::to_owned).unwrap_or_else(now)});
        if !ip.is_empty() {
            status["podIP"] = json!(ip);
            status["podIPs"] = json!([{"ip":ip}]);
        }
        conditions(&mut status, p, all_ready, true);
        Ok(status)
    }
}
async fn pull(cri: &Cri, c: &Value, sandbox: &PodSandboxConfig) -> Result<()> {
    let image = ImageSpec {
        image: pod::text(c, "image")?.into(),
        ..Default::default()
    };
    let policy = c["imagePullPolicy"].as_str().unwrap_or("IfNotPresent");
    if policy != "Always"
        && rpc!(cri.images().image_status(ImageStatusRequest {
            image: Some(image.clone()),
            verbose: false
        }))
        .image
        .is_some()
    {
        return Ok(());
    }
    if policy == "Never" {
        return Err(invalid("image is absent and pull policy is Never"));
    }
    rpc!(cri.images().pull_image(PullImageRequest {
        image: Some(image),
        sandbox_config: Some(sandbox.clone()),
        ..Default::default()
    }));
    Ok(())
}
fn retry_due(s: &ContainerStatus) -> bool {
    let attempt = s.metadata.as_ref().map(|m| m.attempt).unwrap_or(0);
    let delay = 10u64.saturating_mul(1u64 << attempt.min(5)).min(300);
    time::OffsetDateTime::now_utc().unix_timestamp_nanos() - i128::from(s.finished_at)
        >= i128::from(delay) * 1_000_000_000
}
fn should_restart(s: Option<&ContainerStatus>, same: bool, policy: &str) -> bool {
    match s {
        None => true,
        Some(_) if !same => true,
        Some(s) if s.state == ContainerState::ContainerExited as i32 => {
            policy == "Always" || (policy == "OnFailure" && s.exit_code != 0)
        }
        Some(s) => s.state == ContainerState::ContainerUnknown as i32,
    }
}
async fn stop(cri: &Cri, id: &str, p: &Value) -> Result<()> {
    rpc!(cri.runtime().stop_container(StopContainerRequest {
        container_id: id.into(),
        timeout: p["spec"]["terminationGracePeriodSeconds"]
            .as_i64()
            .unwrap_or(30)
            .clamp(0, 30)
    }));
    Ok(())
}
async fn remove(cri: &Cri, s: &PodSandbox, node: &str) -> Result<()> {
    if !pod::owned(&s.labels, node) {
        return Err(invalid("refusing foreign sandbox cleanup"));
    }
    let containers = rpc!(cri.runtime().list_containers(ListContainersRequest {
        filter: Some(ContainerFilter {
            pod_sandbox_id: s.id.clone(),
            ..Default::default()
        })
    }))
    .containers;
    for c in &containers {
        if !pod::owned(&c.labels, node) || c.labels.get(pod::UID) != s.labels.get(pod::UID) {
            return Err(invalid("sandbox contains foreign container"));
        }
    }
    for c in containers {
        stop(cri, &c.id, &json!({})).await?;
        rpc!(cri
            .runtime()
            .remove_container(RemoveContainerRequest { container_id: c.id }));
    }
    rpc!(cri.runtime().stop_pod_sandbox(StopPodSandboxRequest {
        pod_sandbox_id: s.id.clone()
    }));
    rpc!(cri.runtime().remove_pod_sandbox(RemovePodSandboxRequest {
        pod_sandbox_id: s.id.clone()
    }));
    Ok(())
}
fn conditions(status: &mut Value, p: &Value, ready: bool, initialized: bool) {
    let now = now();
    let values:Vec<_> = [("PodScheduled",true),("Initialized",initialized),("ContainersReady",ready),("Ready",ready)]
        .into_iter().map(|(kind,ok)|{
            let value=if ok{"True"}else{"False"};
            let old=p["status"]["conditions"].as_array().into_iter().flatten()
                .find(|c|c["type"]==kind&&c["status"]==value)
                .and_then(|c|c["lastTransitionTime"].as_str()).unwrap_or(&now);
            json!({"type":kind,"status":value,"lastTransitionTime":old,"reason":if ok{"KubeletObservedReady"}else{"ContainersNotReady"}})
        }).collect();
    status["conditions"] = json!(values);
}

async fn publish(agent: &Agent, p: &Value, status: Value) -> Result<()> {
    if p["status"] == status {
        return Ok(());
    }
    let mut updated = p.clone();
    updated["status"] = status;
    let path = format!(
        "api/v1/namespaces/{}/pods/{}/status",
        pod::text(&p["metadata"], "namespace")?,
        pod::text(&p["metadata"], "name")?
    );
    let (code, _) = agent.request(Method::PUT, &path, Some(updated)).await?;
    if !matches!(code, 200 | 404 | 409) {
        return Err(Error::Status(code));
    }
    Ok(())
}
/// Convert CRI log lines (`timestamp stream P|F message`) or raw bytes into
/// kubectl log output. Partial (`P`) lines are concatenated until a full (`F`).
pub fn format_container_log(bytes: &[u8], timestamps: bool, tail_lines: Option<usize>) -> Vec<u8> {
    let mut lines = Vec::new();
    let mut partial = String::new();
    for raw in bytes.split_inclusive(|b| *b == b'\n') {
        let line = std::str::from_utf8(raw)
            .unwrap_or("")
            .trim_end_matches(['\n', '\r']);
        match parse_cri(line) {
            Some((ts, tag, content)) => {
                if tag == "P" {
                    partial.push_str(content);
                } else {
                    let mut body = std::mem::take(&mut partial);
                    body.push_str(content);
                    lines.push(if timestamps {
                        format!("{ts} {body}")
                    } else {
                        body
                    });
                }
            }
            None => {
                if !partial.is_empty() {
                    lines.push(std::mem::take(&mut partial));
                }
                if !line.is_empty() {
                    lines.push(line.to_string());
                }
            }
        }
    }
    if !partial.is_empty() {
        lines.push(partial);
    }
    if let Some(n) = tail_lines {
        let start = lines.len().saturating_sub(n);
        lines = lines.split_off(start);
    }
    let mut out = lines.join("\n").into_bytes();
    if !out.is_empty() {
        out.push(b'\n');
    }
    out
}
fn parse_cri(line: &str) -> Option<(&str, &str, &str)> {
    let (ts, rest) = line.split_once(' ')?;
    if !ts.contains('T') {
        return None;
    }
    let (stream, rest) = rest.split_once(' ')?;
    if stream != "stdout" && stream != "stderr" {
        return None;
    }
    let (tag, content) = rest.split_once(' ').unwrap_or((rest, ""));
    if tag != "P" && tag != "F" {
        return None;
    }
    Some((ts, tag, content))
}
fn stamp(ns: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ns))
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
        .format(&time::format_description::well_known::Rfc3339)
        .expect("UTC")
}
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[test]
    fn container_log_relpath_matches_cri_log_path() {
        assert_eq!(container_log_relpath("coredns", 0), "coredns-0.log");
        assert_eq!(container_log_relpath("web", 2), "web-2.log");
    }
    #[test]
    fn read_container_log_returns_bytes_from_runtime_root() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = Runtime::new(
            "unix:///run/hedronetes/containerd/containerd.sock".into(),
            dir.path().join("pods"),
            None,
            "youki".into(),
        )
        .unwrap();
        let path = runtime.container_log_file("pod-uid", "web", 1);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"ready\n").unwrap();
        assert_eq!(
            runtime.read_container_log("pod-uid", "web", 1).unwrap(),
            b"ready\n"
        );
        assert!(runtime.read_container_log("pod-uid", "missing", 0).is_err());
    }
    #[test]
    fn format_container_log_strips_cri_prefix_and_honors_tail() {
        let raw = concat!(
            "2026-01-01T00:00:00.000000000Z stdout F hello\n",
            "2026-01-01T00:00:01.000000000Z stdout P wo\n",
            "2026-01-01T00:00:01.100000000Z stdout F rld\n",
        );
        assert_eq!(
            format_container_log(raw.as_bytes(), false, None),
            b"hello\nworld\n"
        );
        assert_eq!(
            format_container_log(raw.as_bytes(), true, Some(1)),
            b"2026-01-01T00:00:01.100000000Z world\n"
        );
        assert_eq!(format_container_log(b"ready\n", false, None), b"ready\n");
        assert_eq!(format_container_log(b"", false, None), b"");
    }
    #[test]
    fn restart_policy_adopts_created_running_and_terminal_containers() {
        for state in [
            ContainerState::ContainerCreated,
            ContainerState::ContainerRunning,
        ] {
            let s = ContainerStatus {
                state: state as i32,
                ..Default::default()
            };
            assert!(!should_restart(Some(&s), true, "Always"));
            assert!(should_restart(Some(&s), false, "Always"));
        }
        for (code, policy, want) in [
            (0, "Never", false),
            (1, "Never", false),
            (0, "OnFailure", false),
            (1, "OnFailure", true),
            (0, "Always", true),
            (1, "Always", true),
        ] {
            let s = ContainerStatus {
                state: ContainerState::ContainerExited as i32,
                exit_code: code,
                ..Default::default()
            };
            assert_eq!(should_restart(Some(&s), true, policy), want);
        }
        let recent = ContainerStatus {
            state: ContainerState::ContainerExited as i32,
            finished_at: time::OffsetDateTime::now_utc().unix_timestamp_nanos() as i64,
            ..Default::default()
        };
        assert!(!retry_due(&recent));
        let old = ContainerStatus {
            finished_at: recent.finished_at - 11_000_000_000,
            ..recent
        };
        assert!(retry_due(&old));
    }
    #[test]
    fn readiness_transition_time_changes_only_with_condition_status() {
        let p = json!({"status":{"conditions":[{"type":"Ready","status":"True","lastTransitionTime":"2026-09-08T00:00:00Z"}]}});
        let mut status = json!({});
        conditions(&mut status, &p, true, true);
        assert_eq!(
            status["conditions"][3]["lastTransitionTime"],
            "2026-09-08T00:00:00Z"
        );
        conditions(&mut status, &p, false, false);
        assert_eq!(status["conditions"][1]["status"], "False");
        assert_ne!(
            status["conditions"][3]["lastTransitionTime"],
            "2026-09-08T00:00:00Z"
        );
    }
    #[test]
    /// # Panics
    /// Panics when Runtime::new accepts an invalid default handler.
    fn runtime_new_rejects_invalid_default_runtime_handler() {
        let dir = tempfile::tempdir().unwrap();
        let invalid_values = vec![
            String::new(),
            "Youki".to_owned(),
            "kata_clh".to_owned(),
            "kata.clh".to_owned(),
            "a".repeat(64),
        ];
        for invalid in invalid_values {
            let result = Runtime::new(
                "unix:///run/hedronetes/containerd/containerd.sock".into(),
                dir.path().join("pods"),
                None,
                invalid,
            );
            assert!(result.is_err(), "invalid handler accepted");
        }
        assert!(Runtime::new(
            "unix:///run/hedronetes/containerd/containerd.sock".into(),
            dir.path().join("pods"),
            None,
            "kata-clh".into(),
        )
        .is_ok());
        for endpoint in [
            "relative.sock",
            "unix:///run/../containerd.sock",
            "unix:///run/bad\0.sock",
        ] {
            assert!(
                Runtime::new(
                    endpoint.into(),
                    dir.path().join("pods"),
                    None,
                    "youki".into(),
                )
                .is_err(),
                "{endpoint:?}"
            );
        }
    }

    use h3s_cri::v1;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct FakeState {
        handlers: Vec<String>,
        sandboxes: Vec<v1::PodSandbox>,
        containers: Vec<(String, v1::ContainerStatus)>,
        runs: Vec<String>,
        next: u64,
    }

    impl FakeState {
        fn allocate(&mut self, prefix: &str) -> String {
            self.next += 1;
            format!("{prefix}-{}", self.next)
        }
    }

    #[derive(Clone)]
    struct FakeRuntime {
        state: Arc<Mutex<FakeState>>,
    }

    impl FakeRuntime {
        /// # Panics
        /// Panics when the fake CRI state lock is poisoned.
        fn lock(&self) -> std::sync::MutexGuard<'_, FakeState> {
            self.state.lock().expect("fake cri state")
        }
    }

    #[tonic::async_trait]
    impl h3s_cri::v1::runtime_service_server::RuntimeService for FakeRuntime {
        async fn version(
            &self,
            _request: tonic::Request<v1::VersionRequest>,
        ) -> std::result::Result<tonic::Response<v1::VersionResponse>, tonic::Status> {
            Ok(tonic::Response::new(v1::VersionResponse {
                version: "0.1.0".into(),
                runtime_name: "fake-cri".into(),
                runtime_version: "1.0.0".into(),
                runtime_api_version: "v1".into(),
            }))
        }

        async fn status(
            &self,
            _request: tonic::Request<v1::StatusRequest>,
        ) -> std::result::Result<tonic::Response<v1::StatusResponse>, tonic::Status> {
            let state = self.lock();
            let runtime_handlers = state
                .handlers
                .iter()
                .map(|name| v1::RuntimeHandler {
                    name: name.clone(),
                    ..Default::default()
                })
                .collect();
            Ok(tonic::Response::new(v1::StatusResponse {
                status: Some(v1::RuntimeStatus {
                    conditions: vec![
                        v1::RuntimeCondition {
                            r#type: "RuntimeReady".into(),
                            status: true,
                            ..Default::default()
                        },
                        v1::RuntimeCondition {
                            r#type: "NetworkReady".into(),
                            status: true,
                            ..Default::default()
                        },
                    ],
                }),
                runtime_handlers,
                ..Default::default()
            }))
        }

        async fn list_pod_sandbox(
            &self,
            _request: tonic::Request<v1::ListPodSandboxRequest>,
        ) -> std::result::Result<tonic::Response<v1::ListPodSandboxResponse>, tonic::Status>
        {
            Ok(tonic::Response::new(v1::ListPodSandboxResponse {
                items: self.lock().sandboxes.clone(),
            }))
        }

        async fn run_pod_sandbox(
            &self,
            request: tonic::Request<v1::RunPodSandboxRequest>,
        ) -> std::result::Result<tonic::Response<v1::RunPodSandboxResponse>, tonic::Status>
        {
            let request = request.into_inner();
            let mut state = self.lock();
            state.runs.push(request.runtime_handler.clone());
            let id = state.allocate("sandbox");
            let config = request.config.unwrap_or_default();
            let sandbox = v1::PodSandbox {
                id: id.clone(),
                metadata: config.metadata,
                state: v1::PodSandboxState::SandboxReady as i32,
                created_at: 1,
                labels: config.labels,
                runtime_handler: request.runtime_handler,
                ..Default::default()
            };
            state.sandboxes.push(sandbox);
            Ok(tonic::Response::new(v1::RunPodSandboxResponse {
                pod_sandbox_id: id,
            }))
        }

        async fn pod_sandbox_status(
            &self,
            request: tonic::Request<v1::PodSandboxStatusRequest>,
        ) -> std::result::Result<tonic::Response<v1::PodSandboxStatusResponse>, tonic::Status>
        {
            let id = request.into_inner().pod_sandbox_id;
            let state = self.lock();
            let sandbox = state
                .sandboxes
                .iter()
                .find(|sandbox| sandbox.id == id)
                .ok_or_else(|| tonic::Status::not_found("sandbox missing"))?;
            Ok(tonic::Response::new(v1::PodSandboxStatusResponse {
                status: Some(v1::PodSandboxStatus {
                    id: sandbox.id.clone(),
                    metadata: sandbox.metadata.clone(),
                    state: sandbox.state,
                    created_at: sandbox.created_at,
                    network: Some(v1::PodSandboxNetworkStatus {
                        ip: "10.42.0.10".into(),
                        ..Default::default()
                    }),
                    labels: sandbox.labels.clone(),
                    annotations: sandbox.annotations.clone(),
                    runtime_handler: sandbox.runtime_handler.clone(),
                    linux: None,
                }),
                ..Default::default()
            }))
        }

        async fn list_containers(
            &self,
            request: tonic::Request<v1::ListContainersRequest>,
        ) -> std::result::Result<tonic::Response<v1::ListContainersResponse>, tonic::Status>
        {
            let filter = request
                .into_inner()
                .filter
                .unwrap_or_default()
                .pod_sandbox_id;
            let state = self.lock();
            let containers = state
                .containers
                .iter()
                .filter(|(sandbox, _)| filter.is_empty() || *sandbox == filter)
                .map(|(sandbox, status)| v1::Container {
                    id: status.id.clone(),
                    pod_sandbox_id: sandbox.clone(),
                    metadata: status.metadata.clone(),
                    image: status.image.clone(),
                    image_ref: status.image_ref.clone(),
                    state: status.state,
                    created_at: status.created_at,
                    labels: status.labels.clone(),
                    annotations: status.annotations.clone(),
                    image_id: status.image_id.clone(),
                })
                .collect();
            Ok(tonic::Response::new(v1::ListContainersResponse {
                containers,
            }))
        }

        async fn create_container(
            &self,
            request: tonic::Request<v1::CreateContainerRequest>,
        ) -> std::result::Result<tonic::Response<v1::CreateContainerResponse>, tonic::Status>
        {
            let request = request.into_inner();
            let mut state = self.lock();
            let id = state.allocate("container");
            let config = request.config.unwrap_or_default();
            state.containers.push((
                request.pod_sandbox_id,
                v1::ContainerStatus {
                    id: id.clone(),
                    metadata: config.metadata,
                    state: v1::ContainerState::ContainerCreated as i32,
                    created_at: 1,
                    image: config.image,
                    image_ref: "img".into(),
                    image_id: "img".into(),
                    labels: config.labels,
                    annotations: config.annotations,
                    ..Default::default()
                },
            ));
            Ok(tonic::Response::new(v1::CreateContainerResponse {
                container_id: id,
            }))
        }

        async fn start_container(
            &self,
            request: tonic::Request<v1::StartContainerRequest>,
        ) -> std::result::Result<tonic::Response<v1::StartContainerResponse>, tonic::Status>
        {
            let id = request.into_inner().container_id;
            let mut state = self.lock();
            if let Some((_, status)) = state
                .containers
                .iter_mut()
                .find(|(_, status)| status.id == id)
            {
                status.state = v1::ContainerState::ContainerRunning as i32;
                status.started_at = 1;
            }
            Ok(tonic::Response::new(v1::StartContainerResponse {}))
        }

        async fn container_status(
            &self,
            request: tonic::Request<v1::ContainerStatusRequest>,
        ) -> std::result::Result<tonic::Response<v1::ContainerStatusResponse>, tonic::Status>
        {
            let id = request.into_inner().container_id;
            let state = self.lock();
            let status = state
                .containers
                .iter()
                .find(|(_, status)| status.id == id)
                .map(|(_, status)| status.clone())
                .ok_or_else(|| tonic::Status::not_found("container missing"))?;
            Ok(tonic::Response::new(v1::ContainerStatusResponse {
                status: Some(status),
                ..Default::default()
            }))
        }

        async fn stop_pod_sandbox(
            &self,
            request: tonic::Request<v1::StopPodSandboxRequest>,
        ) -> std::result::Result<tonic::Response<v1::StopPodSandboxResponse>, tonic::Status>
        {
            let id = request.into_inner().pod_sandbox_id;
            let mut state = self.lock();
            if let Some(sandbox) = state.sandboxes.iter_mut().find(|sandbox| sandbox.id == id) {
                sandbox.state = v1::PodSandboxState::SandboxNotready as i32;
            }
            Ok(tonic::Response::new(v1::StopPodSandboxResponse {}))
        }

        async fn remove_pod_sandbox(
            &self,
            request: tonic::Request<v1::RemovePodSandboxRequest>,
        ) -> std::result::Result<tonic::Response<v1::RemovePodSandboxResponse>, tonic::Status>
        {
            let id = request.into_inner().pod_sandbox_id;
            self.lock().sandboxes.retain(|sandbox| sandbox.id != id);
            Ok(tonic::Response::new(v1::RemovePodSandboxResponse {}))
        }
    }

    struct FakeImages;

    #[tonic::async_trait]
    impl h3s_cri::v1::image_service_server::ImageService for FakeImages {
        async fn image_status(
            &self,
            _request: tonic::Request<v1::ImageStatusRequest>,
        ) -> std::result::Result<tonic::Response<v1::ImageStatusResponse>, tonic::Status> {
            Ok(tonic::Response::new(v1::ImageStatusResponse {
                image: Some(v1::Image {
                    id: "img".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }))
        }
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        runtime: Runtime,
        agent: Agent,
        cri: Cri,
        state: Arc<Mutex<FakeState>>,
        tasks: Vec<tokio::task::JoinHandle<()>>,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            for task in &self.tasks {
                task.abort();
            }
        }
    }

    /// # Panics
    /// Panics when the fake CRI socket cannot be bound or connected.
    async fn start_fake_cri(
        socket: &Path,
        handlers: &[&str],
        tasks: &mut Vec<tokio::task::JoinHandle<()>>,
    ) -> (Cri, Arc<Mutex<FakeState>>) {
        let listener = tokio::net::UnixListener::bind(socket).expect("fake cri socket");
        let state = Arc::new(Mutex::new(FakeState {
            handlers: handlers.iter().map(|name| (*name).to_owned()).collect(),
            ..Default::default()
        }));
        let service = FakeRuntime {
            state: Arc::clone(&state),
        };
        let task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(
                    h3s_cri::v1::runtime_service_server::RuntimeServiceServer::new(service),
                )
                .add_service(h3s_cri::v1::image_service_server::ImageServiceServer::new(
                    FakeImages,
                ))
                .serve_with_incoming(tokio_stream::wrappers::UnixListenerStream::new(listener))
                .await
                .expect("fake cri server");
        });
        tasks.push(task);
        let cri = Cri::connect(&format!("unix://{}", socket.display()))
            .await
            .expect("fake cri connect");
        (cri, state)
    }

    /// # Panics
    /// Panics when the fake API certificate, listener or TLS server cannot start.
    async fn start_fake_api(
        dir: &Path,
        routes: Vec<(&str, Value)>,
        tasks: &mut Vec<tokio::task::JoinHandle<()>>,
    ) -> (h3s_certs::ClusterPki, String) {
        let pki = h3s_certs::ClusterPki::open_or_create(
            &dir.join("tls"),
            &["localhost".into(), "127.0.0.1".into()],
        )
        .expect("fake api pki");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("fake api listener");
        let address = listener.local_addr().expect("fake api address");
        let acceptor =
            tokio_rustls::TlsAcceptor::from(Arc::new(pki.server_config().expect("fake api tls")));
        let routes: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(
            routes
                .into_iter()
                .map(|(path, body)| (path.to_owned(), body))
                .collect(),
        ));
        tasks.push(tokio::spawn(serve_fake_api(listener, acceptor, routes)));
        (pki, format!("https://{address}/"))
    }

    /// # Panics
    /// Panics when the fake API route lock is poisoned or JSON formatting fails.
    async fn serve_fake_api(
        listener: tokio::net::TcpListener,
        acceptor: tokio_rustls::TlsAcceptor,
        routes: Arc<Mutex<Vec<(String, Value)>>>,
    ) {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            let routes = Arc::clone(&routes);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buffer = vec![0_u8; 8192];
                let read = tls.read(&mut buffer).await.unwrap_or(0);
                let request =
                    String::from_utf8_lossy(buffer.get(..read).unwrap_or(&[])).into_owned();
                let path = request.split_whitespace().nth(1).unwrap_or("").to_owned();
                let found = {
                    let routes = routes.lock().expect("fake api routes");
                    routes
                        .iter()
                        .find(|(candidate, _)| *candidate == path)
                        .map(|(_, body)| body.clone())
                };
                let (status, body) = match found {
                    Some(body) => ("200 OK", body),
                    None => (
                        "404 Not Found",
                        json!({"apiVersion":"v1","kind":"Status","message":"not found"}),
                    ),
                };
                let body = serde_json::to_string(&body).expect("fake api json");
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                tls.write_all(response.as_bytes()).await.unwrap_or(());
                tls.shutdown().await.unwrap_or(());
            });
        }
    }

    /// # Panics
    /// Panics when the agent TLS client or identity file cannot be built.
    fn fake_agent(dir: &Path, endpoint: &str, pki: &h3s_certs::ClusterPki) -> Agent {
        let cert = reqwest::Certificate::from_pem(pki.ca_pem().as_bytes()).expect("fake api ca");
        let client = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .tls_certs_only([cert])
            .build()
            .expect("fake api client");
        let lock = std::fs::File::create(dir.join("agent.lock")).expect("agent lock");
        Agent {
            _lock: lock,
            client,
            endpoints: vec![reqwest::Url::parse(endpoint).expect("fake api url")],
            selector: std::sync::Mutex::new(h3s_api::endpoint::EndpointSelector::new(1)),
            name: "worker".into(),
            ip: "192.0.2.2".parse().expect("node ip"),
            tunnel_tls: Arc::new(pki.client_config(None).expect("tunnel tls")),
            tunnel_urls: Vec::new(),
            ca_pem: pki.ca_pem().to_owned(),
            agent_dir: dir.to_owned(),
            kubelet_port: std::sync::atomic::AtomicU16::new(0),
            runtime: None,
            ready: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            service_proxy_nft: None,
            proxy_ready: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            join_mode: crate::JoinMode::H3s,
            node_labels: std::collections::BTreeMap::new(),
            token_audience: None,
        }
    }

    /// # Panics
    /// Panics when the fixture sockets, runtime or TLS client cannot start.
    async fn fixture(
        default_handler: &str,
        handlers: &[&str],
        routes: Vec<(&str, Value)>,
    ) -> Fixture {
        let dir = tempfile::tempdir().expect("fixture tempdir");
        let mut tasks = Vec::new();
        let socket = dir.path().join("cri.sock");
        let (cri, state) = start_fake_cri(&socket, handlers, &mut tasks).await;
        let (pki, endpoint) = start_fake_api(dir.path(), routes, &mut tasks).await;
        let agent = fake_agent(dir.path(), &endpoint, &pki);
        let runtime = Runtime::new(
            format!("unix://{}", socket.display()),
            dir.path().join("pods"),
            None,
            default_handler.to_owned(),
        )
        .expect("fixture runtime");
        Fixture {
            _dir: dir,
            runtime,
            agent,
            cri,
            state,
            tasks,
        }
    }

    fn test_pod(uid: &str, runtime_class: Option<&str>) -> Value {
        let mut spec = json!({
            "nodeName": "worker",
            "dnsPolicy": "Default",
            "automountServiceAccountToken": false,
            "enableServiceLinks": false,
            "securityContext": {
                "runAsNonRoot": true,
                "runAsUser": 65534,
                "seccompProfile": {"type": "RuntimeDefault"}
            },
            "containers": [{
                "name": "web",
                "image": "example.invalid/web:v1",
                "securityContext": {
                    "allowPrivilegeEscalation": false,
                    "capabilities": {"drop": ["ALL"]}
                }
            }]
        });
        if let Some(class) = runtime_class {
            if let Some(map) = spec.as_object_mut() {
                map.insert("runtimeClassName".into(), json!(class));
            }
        }
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": format!("pod-{uid}"), "namespace": "default", "uid": uid},
            "spec": spec
        })
    }

    fn existing_sandbox(uid: &str, handler: &str) -> v1::PodSandbox {
        v1::PodSandbox {
            id: "existing".into(),
            metadata: Some(v1::PodSandboxMetadata {
                name: format!("pod-{uid}"),
                uid: uid.into(),
                namespace: "default".into(),
                attempt: 0,
            }),
            state: v1::PodSandboxState::SandboxReady as i32,
            created_at: 1,
            labels: pod::labels("worker", uid),
            runtime_handler: handler.into(),
            ..Default::default()
        }
    }

    fn runtime_class_json(name: &str, handler: &str) -> Value {
        json!({
            "apiVersion": "node.k8s.io/v1",
            "kind": "RuntimeClass",
            "metadata": {"name": name},
            "handler": handler
        })
    }

    /// # Errors
    /// Propagates Pod validation, RuntimeClass lookup or CRI reconciliation errors.
    async fn sync(fixture: &Fixture, pod: &Value, sandboxes: Vec<v1::PodSandbox>) -> Result<Value> {
        let mut probes = probe::State::default();
        fixture
            .runtime
            .sync(&fixture.cri, &fixture.agent, pod, sandboxes, &mut probes)
            .await
    }

    /// # Panics
    /// Panics when the fake CRI state lock is poisoned.
    fn run_handlers(state: &Arc<Mutex<FakeState>>) -> Vec<String> {
        state.lock().expect("fake cri state").runs.clone()
    }

    /// # Panics
    /// Panics when the fake CRI state lock is poisoned.
    fn container_hashes(state: &Arc<Mutex<FakeState>>) -> Vec<String> {
        state
            .lock()
            .expect("fake cri state")
            .containers
            .iter()
            .filter_map(|(_, status)| status.labels.get(pod::HASH).cloned())
            .collect()
    }

    #[tokio::test]
    /// # Panics
    /// Panics when the default Pod does not use the configured handler or report Running.
    async fn sync_runs_default_pod_with_default_runtime_handler() {
        let fixture = fixture("youki", &["youki", "kata-clh"], vec![]).await;
        let pod = test_pod("default", None);
        let status = sync(&fixture, &pod, vec![]).await.unwrap();
        assert_eq!(status.get("phase").and_then(Value::as_str), Some("Running"));
        assert_eq!(run_handlers(&fixture.state), vec!["youki".to_owned()]);
        assert_eq!(container_hashes(&fixture.state).len(), 1);
    }

    #[tokio::test]
    /// # Panics
    /// Panics when a RuntimeClass Pod is not dispatched with its handler or loses the fingerprint field.
    async fn sync_runtimeclass_selects_handler_and_includes_it_in_hash() {
        let route = "/apis/node.k8s.io/v1/runtimeclasses/kata-clh";
        let fixture = fixture(
            "youki",
            &["youki", "kata-clh"],
            vec![(route, runtime_class_json("kata-clh", "kata-clh"))],
        )
        .await;
        sync(&fixture, &test_pod("default", None), vec![])
            .await
            .unwrap();
        let status = sync(&fixture, &test_pod("kata", Some("kata-clh")), vec![])
            .await
            .unwrap();
        assert_eq!(status.get("phase").and_then(Value::as_str), Some("Running"));
        assert_eq!(
            run_handlers(&fixture.state),
            vec!["youki".to_owned(), "kata-clh".to_owned()]
        );
        let hashes = container_hashes(&fixture.state);
        assert_eq!(hashes.len(), 2);
        assert_ne!(hashes.first(), hashes.get(1));
    }

    #[tokio::test]
    /// # Panics
    /// Panics when a matching ready sandbox is not adopted without a new RunPodSandbox call.
    async fn sync_reuses_ready_sandbox_with_matching_handler() {
        let route = "/apis/node.k8s.io/v1/runtimeclasses/kata-clh";
        let fixture = fixture(
            "youki",
            &["youki", "kata-clh"],
            vec![(route, runtime_class_json("kata-clh", "kata-clh"))],
        )
        .await;
        let pod = test_pod("kata", Some("kata-clh"));
        let existing = existing_sandbox("kata", "kata-clh");
        fixture
            .state
            .lock()
            .expect("fake cri state")
            .sandboxes
            .push(existing.clone());
        let status = sync(&fixture, &pod, vec![existing]).await.unwrap();
        assert_eq!(status.get("phase").and_then(Value::as_str), Some("Running"));
        assert!(run_handlers(&fixture.state).is_empty());
        let state = fixture.state.lock().expect("fake cri state");
        assert_eq!(state.sandboxes.len(), 1);
        assert_eq!(
            state.sandboxes.first().map(|sandbox| sandbox.id.as_str()),
            Some("existing")
        );
        assert_eq!(
            state
                .containers
                .first()
                .map(|(sandbox, _)| sandbox.as_str()),
            Some("existing")
        );
    }

    #[tokio::test]
    /// # Panics
    /// Panics when a handler-mismatched ready sandbox is adopted instead of replaced.
    async fn sync_replaces_ready_sandbox_with_mismatched_handler() {
        let route = "/apis/node.k8s.io/v1/runtimeclasses/kata-clh";
        let fixture = fixture(
            "youki",
            &["youki", "kata-clh"],
            vec![(route, runtime_class_json("kata-clh", "kata-clh"))],
        )
        .await;
        let pod = test_pod("kata", Some("kata-clh"));
        let status = sync(&fixture, &pod, vec![existing_sandbox("kata", "youki")])
            .await
            .unwrap();
        assert_eq!(status.get("phase").and_then(Value::as_str), Some("Running"));
        assert_eq!(run_handlers(&fixture.state), vec!["kata-clh".to_owned()]);
        let state = fixture.state.lock().expect("fake cri state");
        assert_eq!(state.sandboxes.len(), 1);
        assert_eq!(
            state
                .sandboxes
                .first()
                .map(|sandbox| sandbox.runtime_handler.as_str()),
            Some("kata-clh")
        );
        assert_ne!(
            state.sandboxes.first().map(|sandbox| sandbox.id.as_str()),
            Some("existing")
        );
    }

    #[tokio::test]
    /// # Panics
    /// Panics when an explicit RuntimeClass fails closed on missing, invalid or overhead data.
    async fn sync_rejects_invalid_runtimeclass_without_running_sandbox() {
        let route = "/apis/node.k8s.io/v1/runtimeclasses/bad";
        let fixture = fixture(
            "youki",
            &["youki", "kata-clh"],
            vec![
                (route, runtime_class_json("bad", "Bad_Handler")),
                (
                    "/apis/node.k8s.io/v1/runtimeclasses/overhead",
                    json!({"apiVersion":"node.k8s.io/v1","kind":"RuntimeClass","metadata":{"name":"overhead"},"handler":"kata-clh","overhead":{"cpu":"1"}}),
                ),
            ],
        )
        .await;
        for (class, expected) in [
            (
                "missing",
                "RuntimeClass \"missing\" unavailable (status 404)",
            ),
            ("bad", "has an invalid handler"),
            ("overhead", "overhead is not supported"),
            ("Bad_Name", "runtimeClassName"),
        ] {
            let error = sync(&fixture, &test_pod("bad", Some(class)), vec![])
                .await
                .expect_err("invalid RuntimeClass must fail");
            assert!(format!("{error}").contains(expected), "{error}");
        }
        assert!(run_handlers(&fixture.state).is_empty());
        assert!(fixture
            .state
            .lock()
            .expect("fake cri state")
            .sandboxes
            .is_empty());
    }

    #[tokio::test]
    /// # Panics
    /// Panics when an unreported or empty CRI handler list does not fail closed.
    async fn sync_rejects_unreported_handler_and_allows_empty_list_only_for_default() {
        let route = "/apis/node.k8s.io/v1/runtimeclasses/kata-clh";
        let fixture = fixture(
            "youki",
            &["youki"],
            vec![(route, runtime_class_json("kata-clh", "kata-clh"))],
        )
        .await;
        let error = sync(&fixture, &test_pod("kata", Some("kata-clh")), vec![])
            .await
            .expect_err("unreported handler must fail");
        assert!(
            format!("{error}").contains("\"kata-clh\" is not reported"),
            "{error}"
        );
        assert!(run_handlers(&fixture.state).is_empty());
        let empty = fixture_with_empty_handlers(route).await;
        let error = sync(&empty, &test_pod("kata", Some("kata-clh")), vec![])
            .await
            .expect_err("explicit class with empty CRI handlers must fail");
        assert!(
            format!("{error}").contains("\"kata-clh\" is not reported"),
            "{error}"
        );
        let status = sync(&empty, &test_pod("default", None), vec![])
            .await
            .unwrap();
        assert_eq!(status.get("phase").and_then(Value::as_str), Some("Running"));
        assert_eq!(run_handlers(&empty.state), vec!["youki".to_owned()]);
    }

    /// # Panics
    /// Panics when an empty CRI handler fixture cannot start.
    async fn fixture_with_empty_handlers(route: &str) -> Fixture {
        fixture(
            "youki",
            &[],
            vec![(route, runtime_class_json("kata-clh", "kata-clh"))],
        )
        .await
    }
}
