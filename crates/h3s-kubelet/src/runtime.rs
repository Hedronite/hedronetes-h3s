#![expect(
    clippy::expect_used,
    reason = "kubelet state is validated by the pod/volume lifecycle before this module unwraps it"
)]
//! Desired Pods are fetched through the node-authorized API; CRI is authoritative
//! for observed processes. A failed/incomplete LIST never triggers orphan GC.
use crate::{
    dns, fsm, inputs, invalid, now, pod, probe, runtime_class, volumes, Agent, Error, Result,
};
use futures_util::{stream, StreamExt};
use h3s_certs::private;
use h3s_cri::{v1::*, Cri};
use reqwest::Method;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
trait ValueAt {
    fn at(&self, key: &str) -> &Value;
}
impl ValueAt for Value {
    fn at(&self, key: &str) -> &Value {
        self.get(key).unwrap_or(&Value::Null)
    }
}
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
    cri: tokio::sync::Mutex<Option<Arc<Cri>>>,
    probes: probe::State,
    resolver: dns::HostResolver,
    revision: std::sync::Mutex<String>,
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
    /// # Errors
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
            cri: tokio::sync::Mutex::new(None),
            probes: probe::State::default(),
            resolver: dns::HostResolver::system(),
            revision: std::sync::Mutex::new(String::new()),
            seen: std::sync::Mutex::new(HashSet::new()),
        })
    }
    /// # Errors
    async fn cached_cri(&self) -> Result<Arc<Cri>> {
        let mut cache = self.cri.lock().await;
        if let Some(cri) = cache.as_ref() {
            return Ok(Arc::clone(cri));
        }
        let cri = Arc::new(Cri::connect(&self.endpoint).await?);
        *cache = Some(Arc::clone(&cri));
        Ok(cri)
    }
    async fn invalidate_cri(&self) {
        *self.cri.lock().await = None;
    }
    pub(crate) fn pod_revision(&self) -> String {
        self.revision
            .lock()
            .map(|revision| revision.clone())
            .unwrap_or_default()
    }
    fn set_revision(&self, revision: &str) {
        if let Ok(mut current) = self.revision.lock() {
            *current = revision.to_owned();
        }
    }
    /// Absolute log file for a container attempt under this runtime root.
    pub fn container_log_file(&self, pod_uid: &str, container_name: &str, attempt: u32) -> PathBuf {
        self.root
            .join(pod_uid)
            .join("logs")
            .join(container_log_relpath(container_name, attempt))
    }
    /// # Errors
    pub fn read_container_log(
        &self,
        pod_uid: &str,
        container_name: &str,
        attempt: u32,
    ) -> Result<Vec<u8>> {
        let path = self.container_log_file(pod_uid, container_name, attempt);
        std::fs::read(&path).map_err(Error::from)
    }
    /// # Errors
    pub async fn exec_sync(
        &self,
        container_id: &str,
        cmd: Vec<String>,
        timeout: i64,
    ) -> Result<ExecSyncResponse> {
        if container_id.is_empty() || cmd.is_empty() {
            return Err(invalid("exec requires a container id and command"));
        }
        let cri = self.cached_cri().await?;
        let result = cri
            .runtime()
            .exec_sync(ExecSyncRequest {
                container_id: container_id.into(),
                cmd,
                timeout,
            })
            .await;
        if result.is_err() {
            self.invalidate_cri().await;
        }
        Ok(result.map_err(h3s_cri::Error::from)?.into_inner())
    }
    pub async fn healthy(&self) -> bool {
        let outcome = tokio::time::timeout(Duration::from_secs(5), self.runtime_ready()).await;
        match outcome {
            Ok(Ok(ready)) => ready,
            _ => {
                self.invalidate_cri().await;
                false
            }
        }
    }
    /// # Errors
    async fn runtime_ready(&self) -> Result<bool> {
        let cri = self.cached_cri().await?;
        let status = cri
            .runtime()
            .status(StatusRequest { verbose: false })
            .await
            .map_err(h3s_cri::Error::from)?
            .into_inner()
            .status;
        Ok(status.is_some_and(|s| {
            ["RuntimeReady", "NetworkReady"]
                .iter()
                .all(|kind| s.conditions.iter().any(|c| c.r#type == *kind && c.status))
        }))
    }
    /// # Errors
    async fn sandboxes(
        &self,
        cri: &Cri,
        agent: &Agent,
        uid: Option<&str>,
    ) -> Result<Vec<PodSandbox>> {
        let mut labels = HashMap::from([(pod::NODE.into(), agent.name.clone())]);
        if let Some(uid) = uid {
            labels.insert(pod::UID.into(), uid.to_owned());
        }
        let filter = PodSandboxFilter {
            label_selector: labels,
            ..Default::default()
        };
        match cri
            .runtime()
            .list_pod_sandbox(ListPodSandboxRequest {
                filter: Some(filter),
            })
            .await
            .map_err(h3s_cri::Error::from)
        {
            Ok(result) => Ok(result.into_inner().items),
            Err(error) => {
                self.invalidate_cri().await;
                Err(error.into())
            }
        }
    }
    /// # Errors
    /// # Panics
    /// Panics when the runtime observation lock is poisoned.
    pub async fn sweep(&self, agent: &Agent) -> Result<()> {
        let (pods, revision) = list_assigned_pods(agent).await?;
        self.set_revision(&revision);
        let cri = self.cached_cri().await?;
        let sandboxes = self.sandboxes(&cri, agent, None).await?;
        let desired = pod_uids(&pods)?;
        let results: Vec<Result<HashSet<String>>> = stream::iter(pods)
            .map(|p| {
                let cri = &cri;
                let sandboxes = &sandboxes;
                async move { self.reconcile_pod_once(cri, agent, &p, sandboxes).await }
            })
            .buffer_unordered(6)
            .collect()
            .await;
        let observed_ids = collect_observed(results)?;
        self.cleanup_sandboxes(&cri, agent, &sandboxes, &desired)
            .await?;
        self.cleanup_directories(agent, &desired).await?;
        self.probes.retain(&observed_ids);
        self.seen
            .lock()
            .expect("runtime observation lock")
            .retain(|id| observed_ids.contains(id));
        Ok(())
    }
    /// # Errors
    async fn cleanup_sandboxes(
        &self,
        cri: &Cri,
        agent: &Agent,
        sandboxes: &[PodSandbox],
        desired: &HashSet<String>,
    ) -> Result<()> {
        // Only the complete, validated API snapshot can establish absence.
        for s in sandboxes {
            let Some(uid) = s.labels.get(pod::UID) else {
                continue;
            };
            if pod::owned(&s.labels, &agent.name) && !desired.contains(uid) {
                remove(cri, s, &agent.name).await?;
                agent.evict_pod_caches(uid);
            }
        }
        Ok(())
    }
    /// # Errors
    async fn cleanup_directories(&self, agent: &Agent, desired: &HashSet<String>) -> Result<()> {
        // Include directories left by a failed sync before sandbox creation.
        let root = self.root.clone();
        let desired = desired.clone();
        let removed = tokio::task::spawn_blocking(move || cleanup_orphan_dirs(&root, &desired))
            .await
            .map_err(std::io::Error::other)??;
        for uid in removed {
            agent.evict_pod_caches(&uid);
        }
        Ok(())
    }
    /// # Errors
    async fn reconcile_pod_once(
        &self,
        cri: &Cri,
        agent: &Agent,
        p: &Value,
        sandboxes: &[PodSandbox],
    ) -> Result<HashSet<String>> {
        let uid = pod::text(p.at("metadata"), "uid")?;
        let own = owned_sandboxes(sandboxes, agent, uid);
        if is_deleting(p) {
            self.remove_pod_resources(cri, agent, uid, own).await?;
            return Ok(HashSet::new());
        }
        self.sync_pod(cri, agent, p, uid, own).await
    }
    /// # Errors
    async fn remove_pod_dir(&self, uid: &str) -> Result<()> {
        let dir = self.root.join(uid);
        let exists = tokio::fs::try_exists(&dir).await.unwrap_or(false);
        if exists {
            tokio::task::spawn_blocking(move || cleanup_pod_dir(&dir))
                .await
                .map_err(std::io::Error::other)??;
        }
        Ok(())
    }
    /// # Errors
    async fn sync_pod(
        &self,
        cri: &Cri,
        agent: &Agent,
        p: &Value,
        uid: &str,
        own: Vec<PodSandbox>,
    ) -> Result<HashSet<String>> {
        match self.sync(cri, agent, p, own, &self.probes).await {
            Ok(status) => publish_sync_ok(agent, p, status).await,
            Err(error) => publish_sync_err(agent, p, uid, &error).await,
        }
    }
    /// # Errors
    async fn remove_pod_resources(
        &self,
        cri: &Cri,
        agent: &Agent,
        uid: &str,
        sandboxes: Vec<PodSandbox>,
    ) -> Result<()> {
        let (state, effects) = fsm::transition(
            fsm::PodRuntimeState::Pending,
            fsm::PodEvent::DeletionRequested,
        );
        if effects.contains(&fsm::PodEffect::RemoveSandboxes) {
            remove_all_sandboxes(cri, &agent.name, sandboxes).await?;
            let (_, follow_up) = fsm::transition(state, fsm::PodEvent::SandboxRemoved);
            if follow_up.contains(&fsm::PodEffect::CleanupPodDir) {
                self.remove_pod_dir(uid).await?;
            }
        }
        agent.evict_pod_caches(uid);
        Ok(())
    }
    /// # Errors
    pub(crate) async fn reconcile_watched(
        &self,
        agent: &Agent,
        uid: &str,
        pod: Option<&Value>,
    ) -> Result<()> {
        let cri = self.cached_cri().await?;
        let sandboxes = self.sandboxes(&cri, agent, Some(uid)).await?;
        let live = pod.filter(|p| p.at("metadata").at("deletionTimestamp").is_null());
        if let Some(p) = live {
            self.reconcile_pod_once(&cri, agent, p, &sandboxes).await?;
        } else {
            let own = owned_sandboxes(&sandboxes, agent, uid);
            self.remove_pod_resources(&cri, agent, uid, own).await?;
        }
        Ok(())
    }
    /// # Errors
    async fn sync(
        &self,
        cri: &Cri,
        agent: &Agent,
        p: &Value,
        mut sandboxes: Vec<PodSandbox>,
        probes: &probe::State,
    ) -> Result<Value> {
        let prep = self.prepare_pod_sync(cri, agent, p, &mut sandboxes).await?;
        let ctx = PodSyncCtx {
            cri,
            agent,
            pod: p,
            uid: prep.id.uid,
            root: &prep.root,
            handler: &prep.handler,
            sandbox: &prep.sandbox,
            probes,
        };
        let (sandbox_id, ip) = self.ensure_sandbox(&ctx, prep.existing).await?;
        refresh_projected_volumes(&ctx, &ip).await?;
        let (statuses, rollup) = self.reconcile_containers(&ctx, &sandbox_id, &ip).await?;
        Ok(finish_pod_status(agent, p, &ip, &statuses, &rollup))
    }
    /// # Errors
    async fn prepare_pod_sync<'a>(
        &self,
        cri: &Cri,
        agent: &Agent,
        p: &'a Value,
        sandboxes: &mut [PodSandbox],
    ) -> Result<PreparedPodSync<'a>> {
        let id = pod_identity(p, &agent.name)?;
        let handler =
            runtime_class::resolve_handler(agent, cri, p, &self.default_runtime_handler).await?;
        let dns_config = dns::for_pod_cached(p, self.cluster_dns.as_ref(), &self.resolver).await?;
        let (existing, attempt) = select_sandbox(cri, agent, sandboxes, &handler).await?;
        let (root, sandbox) = prepare_sandbox_spec(&self.root, agent, p, &id, dns_config, attempt)?;
        Ok(PreparedPodSync {
            id,
            handler,
            root,
            existing,
            sandbox,
        })
    }
    /// # Errors
    async fn ensure_sandbox(
        &self,
        ctx: &PodSyncCtx<'_>,
        existing: Option<String>,
    ) -> Result<(String, String)> {
        let event = match existing {
            Some(sandbox_id) => fsm::PodEvent::SandboxObserved { sandbox_id },
            None => fsm::PodEvent::EnsureSandbox,
        };
        let (state, effects) = fsm::transition(fsm::PodRuntimeState::Pending, event);
        let sandbox_id = exec_sandbox_effects(ctx, &effects).await?;
        let (state, _) = fsm::transition(
            state,
            fsm::PodEvent::SandboxCreated {
                sandbox_id: sandbox_id.clone(),
            },
        );
        let _ = fsm::transition(state, fsm::PodEvent::VolumesPrepared);
        let ip = sandbox_ip(ctx.cri, &sandbox_id).await?;
        Ok((sandbox_id, ip))
    }
    /// # Errors
    async fn reconcile_containers(
        &self,
        ctx: &PodSyncCtx<'_>,
        sandbox_id: &str,
        ip: &str,
    ) -> Result<(Vec<Value>, ContainerRollup)> {
        let prepared = prepare_containers(ctx)?;
        let all = list_pod_containers(ctx.cri, ctx.agent, ctx.uid, sandbox_id).await?;
        let policy = fsm::RestartPolicy::from_spec(ctx.pod.at("spec").at("restartPolicy").as_str());
        let mut rollup = ContainerRollup::new(policy);
        let mut statuses = Vec::with_capacity(prepared.len());
        let target = SandboxTarget { id: sandbox_id, ip };
        for (c, config) in prepared {
            let status = self
                .reconcile_one_container(ctx, &target, &all, (c, config), &mut rollup)
                .await?;
            statuses.push(status);
        }
        Ok((statuses, rollup))
    }
    /// # Errors
    async fn reconcile_one_container(
        &self,
        ctx: &PodSyncCtx<'_>,
        target: &SandboxTarget<'_>,
        all: &[Container],
        item: (&Value, ContainerConfig),
        rollup: &mut ContainerRollup,
    ) -> Result<Value> {
        let (c, mut config) = item;
        let name = pod::text(c, "name")?;
        let matches = matching_containers(all, &ctx.agent.name, ctx.uid, name);
        let current = fetch_latest_status(ctx.cri, &matches).await?;
        let old_restart = previous_restart_count(ctx.pod, name);
        let same = hash_matches(&matches, &config);
        let actions = decide_container_effects(current.as_ref(), same, rollup.policy);
        let step = ContainerStep {
            sandbox_id: target.id,
            spec: c,
            config: &mut config,
            old_restart,
            pod_ip: target.ip,
        };
        let observed = exec_container_effects(ctx, step, current, &actions).await?;
        self.record_seen(ctx.uid, &observed);
        reclaim_superseded(ctx.cri, ctx.pod, &matches, &observed.id).await?;
        let ready = is_container_ready(&observed, ctx, c, target.ip).await?;
        Ok(record_container_status(
            c,
            name,
            observed,
            old_restart,
            ready,
            rollup,
        ))
    }
    /// # Panics
    /// Panics when the runtime observation lock is poisoned.
    fn record_seen(&self, uid: &str, status: &ContainerStatus) {
        if self
            .seen
            .lock()
            .expect("runtime observation lock")
            .insert(status.id.clone())
        {
            eprintln!(
                "h3s Pod {uid}: observed container={} state={}",
                status.id, status.state
            );
        }
    }
}
/// # Errors
async fn publish_sync_ok(agent: &Agent, p: &Value, status: Value) -> Result<HashSet<String>> {
    let observed = observed_containers(&status);
    publish(agent, p, status).await?;
    Ok(observed)
}
/// # Errors
async fn publish_sync_err(
    agent: &Agent,
    p: &Value,
    uid: &str,
    error: &Error,
) -> Result<HashSet<String>> {
    let _ = fsm::transition(
        fsm::PodRuntimeState::SandboxReady,
        fsm::PodEvent::ErrorOccurred {
            reason: error.to_string(),
        },
    );
    eprintln!("h3s Pod {uid}: {error}; retrying");
    publish(agent, p, failed_pod_status(p)).await?;
    Ok(HashSet::new())
}
/// # Errors
async fn remove_all_sandboxes(cri: &Cri, node: &str, sandboxes: Vec<PodSandbox>) -> Result<()> {
    for s in sandboxes {
        remove(cri, &s, node).await?;
    }
    Ok(())
}
/// # Errors
async fn exec_sandbox_effects(ctx: &PodSyncCtx<'_>, effects: &[fsm::PodEffect]) -> Result<String> {
    let mut sandbox_id = None;
    for effect in effects {
        apply_sandbox_effect(ctx, effect, &mut sandbox_id).await?;
    }
    sandbox_id.ok_or_else(|| invalid("FSM emitted no sandbox identifier"))
}
/// # Errors
async fn apply_sandbox_effect(
    ctx: &PodSyncCtx<'_>,
    effect: &fsm::PodEffect,
    sandbox_id: &mut Option<String>,
) -> Result<()> {
    match effect {
        fsm::PodEffect::PrepareVolumes => prepare_volumes_effect(ctx, sandbox_id).await,
        fsm::PodEffect::CreateSandbox => create_sandbox_effect(ctx, sandbox_id).await,
        fsm::PodEffect::ReconcileContainers { sandbox_id: id } => {
            reconcile_sandbox_effect(ctx, id, sandbox_id).await
        }
        _ => Ok(()),
    }
}
/// # Errors
/// Returns an error when sandbox IP lookup or volume preparation fails.
async fn prepare_volumes_effect(ctx: &PodSyncCtx<'_>, sandbox_id: &Option<String>) -> Result<()> {
    let pod_ip = match sandbox_id.as_deref() {
        Some(id) => sandbox_ip(ctx.cri, id).await?,
        None => String::new(),
    };
    let host_ip = ctx.agent.ip.to_string();
    volumes::prepare(ctx.agent, ctx.pod, ctx.root, &pod_ip, &host_ip).await
}
/// # Errors
async fn create_sandbox_effect(
    ctx: &PodSyncCtx<'_>,
    sandbox_id: &mut Option<String>,
) -> Result<()> {
    *sandbox_id = Some(run_sandbox(ctx.cri, ctx.sandbox, ctx.handler).await?);
    Ok(())
}
/// # Errors
/// Returns an error when post-sandbox projected volume refresh fails.
async fn refresh_projected_volumes(ctx: &PodSyncCtx<'_>, pod_ip: &str) -> Result<()> {
    let host_ip = ctx.agent.ip.to_string();
    volumes::refresh(ctx.agent, ctx.pod, ctx.root, pod_ip, &host_ip).await
}
/// # Errors
async fn reconcile_sandbox_effect(
    ctx: &PodSyncCtx<'_>,
    id: &str,
    sandbox_id: &mut Option<String>,
) -> Result<()> {
    *sandbox_id = Some(id.to_owned());
    prepare_volumes_effect(ctx, sandbox_id).await
}
fn hash_matches(matches: &[&Container], config: &ContainerConfig) -> bool {
    matches
        .first()
        .is_some_and(|r| r.labels.get(pod::HASH) == config.labels.get(pod::HASH))
}
struct SandboxTarget<'a> {
    id: &'a str,
    ip: &'a str,
}
struct ContainerStep<'a> {
    sandbox_id: &'a str,
    spec: &'a Value,
    config: &'a mut ContainerConfig,
    old_restart: u32,
    pod_ip: &'a str,
}
/// # Errors
async fn exec_container_effects(
    ctx: &PodSyncCtx<'_>,
    step: ContainerStep<'_>,
    current: Option<ContainerStatus>,
    actions: &[fsm::ContainerEffect],
) -> Result<ContainerStatus> {
    let next = if actions.contains(&fsm::ContainerEffect::CreateContainer) {
        recreate_container(ctx, step, current).await?
    } else if actions.contains(&fsm::ContainerEffect::StartContainer) {
        start_created_container(ctx.cri, current).await?
    } else {
        current
    };
    next.ok_or_else(|| invalid("runtime omitted container status"))
}
/// # Errors
async fn recreate_container(
    ctx: &PodSyncCtx<'_>,
    mut step: ContainerStep<'_>,
    current: Option<ContainerStatus>,
) -> Result<Option<ContainerStatus>> {
    prepare_recreate(ctx, &mut step, current.as_ref()).await?;
    let id = create_and_start_container(ctx.cri, step.sandbox_id, step.config, ctx.sandbox).await?;
    container_status(ctx.cri, &id).await
}
/// # Errors
async fn prepare_recreate(
    ctx: &PodSyncCtx<'_>,
    step: &mut ContainerStep<'_>,
    current: Option<&ContainerStatus>,
) -> Result<()> {
    prepare_container_env(ctx, step, current).await?;
    pull(ctx.cri, step.spec, ctx.sandbox).await?;
    stop_previous(ctx.cri, current, ctx.pod).await
}
/// # Errors
async fn prepare_container_env(
    ctx: &PodSyncCtx<'_>,
    step: &mut ContainerStep<'_>,
    current: Option<&ContainerStatus>,
) -> Result<()> {
    let name = pod::text(step.spec, "name")?;
    let attempt = next_attempt(current, step.old_restart);
    populate_container_env(ctx, step, name, attempt).await
}
/// # Errors
async fn stop_previous(cri: &Cri, current: Option<&ContainerStatus>, pod: &Value) -> Result<()> {
    if let Some(s) = current {
        stop(cri, &s.id, pod).await?;
    }
    Ok(())
}
/// # Errors
async fn start_created_container(
    cri: &Cri,
    current: Option<ContainerStatus>,
) -> Result<Option<ContainerStatus>> {
    let Some(s) = current else {
        return Ok(None);
    };
    let id = start_container_by_id(cri, &s.id).await?;
    container_status(cri, &id).await
}
struct PreparedPodSync<'a> {
    id: PodIdentity<'a>,
    handler: String,
    root: PathBuf,
    existing: Option<String>,
    sandbox: PodSandboxConfig,
}
struct PodIdentity<'a> {
    uid: &'a str,
    name: &'a str,
    ns: &'a str,
}
struct PodSyncCtx<'a> {
    cri: &'a Cri,
    agent: &'a Agent,
    pod: &'a Value,
    uid: &'a str,
    root: &'a Path,
    handler: &'a str,
    sandbox: &'a PodSandboxConfig,
    probes: &'a probe::State,
}
struct ContainerRollup {
    total: u32,
    running: u32,
    ready: u32,
    terminated: u32,
    succeeded: u32,
    policy: fsm::RestartPolicy,
}
impl ContainerRollup {
    fn new(policy: fsm::RestartPolicy) -> Self {
        Self {
            total: 0,
            running: 0,
            ready: 0,
            terminated: 0,
            succeeded: 0,
            policy,
        }
    }
    fn record(&mut self, running: bool, terminated: bool, exit_code: i32, ready: bool) {
        self.total = self.total.saturating_add(1);
        self.running = self.running.saturating_add(u32::from(running));
        self.ready = self.ready.saturating_add(u32::from(ready));
        self.terminated = self.terminated.saturating_add(u32::from(terminated));
        self.succeeded = self
            .succeeded
            .saturating_add(u32::from(terminated && exit_code == 0));
    }
    fn summary(&self) -> fsm::ContainerSummary {
        fsm::ContainerSummary {
            total: self.total,
            running: self.running,
            ready: self.ready,
            terminated: self.terminated,
            succeeded: self.succeeded,
            policy: self.policy,
        }
    }
}
/// # Errors
fn pod_identity<'a>(p: &'a Value, node: &str) -> Result<PodIdentity<'a>> {
    pod::validate(p, node)?;
    let meta = p.at("metadata");
    Ok(PodIdentity {
        uid: pod::text(meta, "uid")?,
        name: pod::text(meta, "name")?,
        ns: pod::text(meta, "namespace")?,
    })
}
/// # Errors
fn prepare_sandbox_spec(
    base_root: &Path,
    agent: &Agent,
    p: &Value,
    id: &PodIdentity<'_>,
    dns_config: DnsConfig,
    attempt: u32,
) -> Result<(PathBuf, PodSandboxConfig)> {
    let (root, logs) = prepare_pod_dirs(base_root, id.uid)?;
    let sandbox = build_sandbox_config(agent, p, id, &logs, dns_config, attempt)?;
    Ok((root, sandbox))
}
/// # Errors
fn prepare_pod_dirs(root: &Path, uid: &str) -> Result<(PathBuf, PathBuf)> {
    let pod_root = root.join(uid);
    private::directory(&pod_root)?;
    let logs = pod_root.join("logs");
    private::directory(&logs)?;
    Ok((pod_root, logs))
}
/// # Errors
fn prepare_containers<'a>(ctx: &PodSyncCtx<'a>) -> Result<Vec<(&'a Value, ContainerConfig)>> {
    let list = ctx
        .pod
        .at("spec")
        .at("containers")
        .as_array()
        .ok_or_else(|| invalid("validated containers missing"))?;
    let mut prepared = Vec::with_capacity(list.len());
    for c in list {
        prepared.push((c, build_container_config(ctx, c)?));
    }
    Ok(prepared)
}
/// # Errors
fn container_identity_hash(ctx: &PodSyncCtx<'_>, c: &Value) -> Result<String> {
    let spec = ctx.pod.at("spec");
    let mut identity = json!({
        "container": c,
        "podSecurityContext": spec.at("securityContext"),
        "runtimeProfile": h3s_api::pod_profile::PodRuntimeProfile::NAME,
        "runtimeHandler": ctx.handler,
    });
    if spec.at("volumes").as_array().is_some_and(|v| !v.is_empty()) {
        if let Some(map) = identity.as_object_mut() {
            map.insert("volumes".into(), spec.at("volumes").clone());
        }
    }
    let bytes = serde_json::to_vec(&identity)
        .map_err(|error| Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, error)))?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}
/// # Errors
fn container_linux_config(pod: &Value, c: &Value) -> Result<LinuxContainerConfig> {
    Ok(LinuxContainerConfig {
        resources: Some(pod::resources(c)?),
        security_context: Some(pod::security(pod, c)?),
    })
}
/// # Errors
fn build_container_config(ctx: &PodSyncCtx<'_>, c: &Value) -> Result<ContainerConfig> {
    let mut labels = pod::labels(&ctx.agent.name, ctx.uid);
    labels.insert(pod::HASH.into(), container_identity_hash(ctx, c)?);
    let (metadata, image) = container_meta(c)?;
    let (command, args) = container_argv(c)?;
    Ok(ContainerConfig {
        metadata: Some(metadata),
        image: Some(image),
        command,
        args,
        working_dir: c.at("workingDir").as_str().unwrap_or("").into(),
        mounts: volumes::mounts(ctx.pod, c, ctx.root)?,
        labels,
        linux: Some(container_linux_config(ctx.pod, c)?),
        ..Default::default()
    })
}
/// # Errors
fn container_meta(c: &Value) -> Result<(ContainerMetadata, ImageSpec)> {
    Ok((
        ContainerMetadata {
            name: pod::text(c, "name")?.into(),
            attempt: 0,
        },
        ImageSpec {
            image: pod::text(c, "image")?.into(),
            ..Default::default()
        },
    ))
}
/// # Errors
fn container_argv(c: &Value) -> Result<(Vec<String>, Vec<String>)> {
    Ok((pod::strings(c.at("command"))?, pod::strings(c.at("args"))?))
}
/// # Errors
async fn select_sandbox(
    cri: &Cri,
    agent: &Agent,
    sandboxes: &mut [PodSandbox],
    handler: &str,
) -> Result<(Option<String>, u32)> {
    sandboxes.sort_by_key(|s| std::cmp::Reverse(s.created_at));
    let attempt = sandboxes
        .iter()
        .filter_map(|s| s.metadata.as_ref().map(|m| m.attempt))
        .max()
        .map_or(0, |n| n.saturating_add(1));
    let existing = sandboxes
        .iter()
        .find(|s| runtime_class::sandbox_reusable(s, handler))
        .map(|s| s.id.clone());
    for s in sandboxes.iter() {
        if Some(&s.id) != existing.as_ref() {
            remove(cri, s, &agent.name).await?;
        }
    }
    Ok((existing, attempt))
}
const MAX_LINUX_HOSTNAME_LEN: usize = 64;

fn subdomain_fqdn(base: &str, sub: &str, ns: &str, dns_config: &DnsConfig) -> Option<String> {
    let prefix = format!("{sub}.{ns}.svc.");
    let search = dns_config
        .searches
        .iter()
        .find(|s| s.starts_with(&prefix))?;
    let fqdn = format!("{base}.{search}");
    (fqdn.len() <= MAX_LINUX_HOSTNAME_LEN).then_some(fqdn)
}

fn sandbox_hostname(p: &Value, id: &PodIdentity<'_>, dns_config: &DnsConfig) -> String {
    let base = p
        .at("spec")
        .at("hostname")
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or(id.name);
    if p.at("spec").at("setHostnameAsFQDN") != true {
        return base.into();
    }
    dns::valid_subdomain(p)
        .and_then(|sub| subdomain_fqdn(base, sub, id.ns, dns_config))
        .unwrap_or_else(|| base.into())
}

/// # Errors
fn build_sandbox_config(
    agent: &Agent,
    p: &Value,
    id: &PodIdentity<'_>,
    logs: &Path,
    dns_config: DnsConfig,
    attempt: u32,
) -> Result<PodSandboxConfig> {
    let log_directory = logs
        .to_str()
        .ok_or_else(|| invalid("non UTF-8 Pod log path"))?
        .into();
    let hostname = sandbox_hostname(p, id, &dns_config);
    Ok(PodSandboxConfig {
        metadata: Some(PodSandboxMetadata {
            name: id.name.into(),
            namespace: id.ns.into(),
            uid: id.uid.into(),
            attempt,
        }),
        hostname,
        log_directory,
        dns_config: Some(dns_config),
        labels: pod::labels(&agent.name, id.uid),
        linux: Some(LinuxPodSandboxConfig {
            cgroup_parent: "h3s-pods.slice".into(),
            security_context: Some(sandbox_security_context()),
            ..Default::default()
        }),
        ..Default::default()
    })
}
fn sandbox_security_context() -> LinuxSandboxSecurityContext {
    // NamespaceMode::Pod (network/ipc) and ProfileType::RuntimeDefault are the proto3 zero defaults.
    LinuxSandboxSecurityContext {
        namespace_options: Some(NamespaceOption {
            pid: NamespaceMode::Container as i32,
            ..Default::default()
        }),
        seccomp: Some(SecurityProfile::default()),
        ..Default::default()
    }
}
/// # Errors
async fn run_sandbox(cri: &Cri, sandbox: &PodSandboxConfig, handler: &str) -> Result<String> {
    Ok(rpc!(cri.runtime().run_pod_sandbox(RunPodSandboxRequest {
        config: Some(sandbox.clone()),
        runtime_handler: handler.to_owned(),
    }))
    .pod_sandbox_id)
}
/// # Errors
async fn sandbox_ip(cri: &Cri, sandbox_id: &str) -> Result<String> {
    let ps = rpc!(cri.runtime().pod_sandbox_status(PodSandboxStatusRequest {
        pod_sandbox_id: sandbox_id.to_owned(),
        verbose: false,
    }))
    .status
    .ok_or_else(|| invalid("runtime omitted sandbox status"))?;
    Ok(ps.network.map(|n| n.ip).unwrap_or_default())
}
/// # Errors
async fn list_pod_containers(
    cri: &Cri,
    agent: &Agent,
    uid: &str,
    sandbox_id: &str,
) -> Result<Vec<Container>> {
    Ok(rpc!(cri.runtime().list_containers(ListContainersRequest {
        filter: Some(ContainerFilter {
            pod_sandbox_id: sandbox_id.to_owned(),
            label_selector: pod::labels(&agent.name, uid),
            ..Default::default()
        }),
    }))
    .containers)
}
fn matching_containers<'a>(
    all: &'a [Container],
    node: &str,
    uid: &str,
    name: &str,
) -> Vec<&'a Container> {
    let mut matches: Vec<_> = all
        .iter()
        .filter(|r| {
            pod::owned(&r.labels, node)
                && r.labels.get(pod::UID).is_some_and(|s| s == uid)
                && r.metadata.as_ref().is_some_and(|m| m.name == name)
        })
        .collect();
    matches.sort_by_key(|r| std::cmp::Reverse(r.metadata.as_ref().map(|m| m.attempt).unwrap_or(0)));
    matches
}
/// # Errors
async fn fetch_latest_status(cri: &Cri, matches: &[&Container]) -> Result<Option<ContainerStatus>> {
    let Some(first) = matches.first() else {
        return Ok(None);
    };
    container_status(cri, &first.id).await
}
/// # Errors
async fn container_status(cri: &Cri, id: &str) -> Result<Option<ContainerStatus>> {
    Ok(rpc!(cri.runtime().container_status(ContainerStatusRequest {
        container_id: id.to_owned(),
        verbose: false,
    }))
    .status)
}
fn previous_restart_count(p: &Value, name: &str) -> u32 {
    p.at("status")
        .at("containerStatuses")
        .as_array()
        .into_iter()
        .flatten()
        .find(|s| s.at("name") == name)
        .and_then(|s| s.at("restartCount").as_u64())
        .map_or(0, |count| u32::try_from(count).unwrap_or(u32::MAX))
}
fn next_attempt(current: Option<&ContainerStatus>, old_restart: u32) -> u32 {
    current
        .and_then(|s| s.metadata.as_ref())
        .map_or(old_restart, |m| m.attempt.saturating_add(1))
}
fn decide_container_effects(
    current: Option<&ContainerStatus>,
    same: bool,
    policy: fsm::RestartPolicy,
) -> Vec<fsm::ContainerEffect> {
    let Some(s) = current else {
        return fsm::transition_container(
            fsm::ContainerState::Missing,
            fsm::ContainerEvent::CreateContainer,
        )
        .1;
    };
    if !same {
        let _ = fsm::transition_container(
            fsm::ContainerState::Running,
            fsm::ContainerEvent::SpecChanged,
        );
        return vec![fsm::ContainerEffect::CreateContainer];
    }
    decide_matching_container(s, policy)
}
fn decide_matching_container(
    s: &ContainerStatus,
    policy: fsm::RestartPolicy,
) -> Vec<fsm::ContainerEffect> {
    if s.state == ContainerState::ContainerCreated as i32 {
        return fsm::transition_container(
            fsm::ContainerState::Created,
            fsm::ContainerEvent::StartContainer,
        )
        .1;
    }
    if s.state == ContainerState::ContainerExited as i32 {
        let due = retry_due(s);
        let event = fsm::ContainerEvent::Exited {
            code: s.exit_code,
            same_spec: true,
            policy,
            retry_due: due,
        };
        let (_, fx) = fsm::transition_container(fsm::ContainerState::Running, event);
        return fx
            .contains(&fsm::ContainerEffect::PullImage)
            .then_some(fsm::ContainerEffect::CreateContainer)
            .into_iter()
            .collect();
    }
    (s.state == ContainerState::ContainerUnknown as i32)
        .then_some(fsm::ContainerEffect::CreateContainer)
        .into_iter()
        .collect()
}
/// # Errors
async fn populate_container_env(
    ctx: &PodSyncCtx<'_>,
    step: &mut ContainerStep<'_>,
    name: &str,
    attempt: u32,
) -> Result<()> {
    if let Some(meta) = step.config.metadata.as_mut() {
        meta.attempt = attempt;
    }
    step.config.log_path = container_log_relpath(name, attempt);
    let host_ip = ctx.agent.ip.to_string();
    let env = inputs::env(ctx.agent, ctx.pod, step.spec, step.pod_ip, &host_ip).await?;
    let vars: BTreeMap<_, _> = env
        .iter()
        .map(|e| (e.key.clone(), e.value.clone()))
        .collect();
    step.config.command = step
        .config
        .command
        .iter()
        .map(|s| inputs::expand(s, &vars))
        .collect();
    step.config.args = step
        .config
        .args
        .iter()
        .map(|s| inputs::expand(s, &vars))
        .collect();
    step.config.envs = env;
    Ok(())
}
/// # Errors
async fn create_and_start_container(
    cri: &Cri,
    sandbox_id: &str,
    config: &ContainerConfig,
    sandbox: &PodSandboxConfig,
) -> Result<String> {
    let id = rpc!(cri.runtime().create_container(CreateContainerRequest {
        pod_sandbox_id: sandbox_id.to_owned(),
        config: Some(config.clone()),
        sandbox_config: Some(sandbox.clone()),
    }))
    .container_id;
    start_container_by_id(cri, &id).await
}
/// # Errors
async fn start_container_by_id(cri: &Cri, id: &str) -> Result<String> {
    rpc!(cri.runtime().start_container(StartContainerRequest {
        container_id: id.to_owned(),
    }));
    Ok(id.to_owned())
}
/// # Errors
async fn reclaim_superseded(
    cri: &Cri,
    p: &Value,
    matches: &[&Container],
    active_id: &str,
) -> Result<()> {
    for old in matches {
        if old.id != active_id {
            stop(cri, &old.id, p).await?;
            rpc!(cri.runtime().remove_container(RemoveContainerRequest {
                container_id: old.id.clone(),
            }));
        }
    }
    Ok(())
}
/// # Errors
async fn is_container_ready(
    s: &ContainerStatus,
    ctx: &PodSyncCtx<'_>,
    c: &Value,
    ip: &str,
) -> Result<bool> {
    if s.state != ContainerState::ContainerRunning as i32 {
        return Ok(false);
    }
    ctx.probes.ready(ctx.cri, &s.id, c, ip, s.started_at).await
}
fn record_container_status(
    c: &Value,
    name: &str,
    s: ContainerStatus,
    old_restart: u32,
    ready: bool,
    rollup: &mut ContainerRollup,
) -> Value {
    let running = s.state == ContainerState::ContainerRunning as i32;
    let terminated = s.state == ContainerState::ContainerExited as i32;
    rollup.record(running, terminated, s.exit_code, ready);
    let state = container_state_json(&s, running, terminated);
    json!({
        "name": name,
        "image": c.at("image"),
        "imageID": s.image_ref,
        "containerID": format!("containerd://{}", s.id),
        "ready": ready,
        "started": running,
        "restartCount": s.metadata.map_or(old_restart, |m| m.attempt),
        "state": state,
    })
}
fn container_state_json(s: &ContainerStatus, running: bool, terminated: bool) -> Value {
    if running {
        return json!({"running": {"startedAt": stamp(s.started_at)}});
    }
    if terminated {
        let reason = if s.exit_code == 0 {
            "Completed"
        } else {
            "Error"
        };
        return json!({
            "terminated": {
                "exitCode": s.exit_code,
                "reason": reason,
                "startedAt": stamp(s.started_at),
                "finishedAt": stamp(s.finished_at),
                "containerID": format!("containerd://{}", s.id),
            }
        });
    }
    json!({"waiting": {"reason": "ContainerCreating"}})
}
fn finish_pod_status(
    agent: &Agent,
    p: &Value,
    ip: &str,
    statuses: &[Value],
    rollup: &ContainerRollup,
) -> Value {
    let (next_state, effects) = fsm::transition(
        fsm::PodRuntimeState::ContainersPreparing,
        fsm::PodEvent::ContainersObserved {
            summary: rollup.summary(),
        },
    );
    let initialized = effects.iter().any(|fx| {
        matches!(
            fx,
            fsm::PodEffect::PublishStatus {
                initialized: true,
                ..
            }
        )
    });
    let (phase, ready) = (next_state.phase(), next_state.is_ready());
    let start_time = p
        .at("status")
        .at("startTime")
        .as_str()
        .map_or_else(now, str::to_owned);
    let mut status = json!({
        "phase": phase,
        "hostIP": agent.ip.to_string(),
        "containerStatuses": statuses,
        "startTime": start_time,
    });
    if !ip.is_empty() {
        if let Some(map) = status.as_object_mut() {
            map.insert("podIP".into(), json!(ip));
            map.insert("podIPs".into(), json!([{"ip": ip}]));
        }
    }
    conditions(&mut status, p, ready, initialized);
    status
}

/// # Errors
fn pod_uid(pod: &Value) -> Result<&str> {
    Ok(pod::text(pod.at("metadata"), "uid")?)
}
/// # Errors
fn pod_uids(pods: &[Value]) -> Result<HashSet<String>> {
    let mut uids = HashSet::new();
    for pod in pods {
        let uid = pod_uid(pod)?;
        if !pod::safe_component(uid) || !uids.insert(uid.to_owned()) {
            return Err(invalid("invalid or duplicate Pod UID"));
        }
    }
    Ok(uids)
}
/// # Errors
fn ensure_pod_node(pod: &Value, node: &str) -> Result<()> {
    if pod::text(pod.at("spec"), "nodeName")? == node {
        Ok(())
    } else {
        Err(invalid("assigned list contains foreign Pod"))
    }
}
/// # Errors
fn ensure_safe_meta(pod: &Value, key: &str) -> Result<()> {
    if pod::safe_component(pod::text(pod.at("metadata"), key)?) {
        Ok(())
    } else {
        Err(invalid("invalid Pod path identity"))
    }
}
/// # Errors
fn validate_assigned_pod(pod: &Value, node: &str) -> Result<()> {
    ensure_pod_node(pod, node)?;
    ensure_safe_meta(pod, "name")?;
    ensure_safe_meta(pod, "namespace")?;
    let uid = pod_uid(pod)?;
    if pod::safe_component(uid) {
        Ok(())
    } else {
        Err(invalid("invalid or duplicate Pod UID"))
    }
}
fn owned_sandboxes(sandboxes: &[PodSandbox], agent: &Agent, uid: &str) -> Vec<PodSandbox> {
    sandboxes
        .iter()
        .filter(|s| {
            pod::owned(&s.labels, &agent.name) && s.labels.get(pod::UID).is_some_and(|id| id == uid)
        })
        .cloned()
        .collect()
}
fn observed_containers(status: &Value) -> HashSet<String> {
    let mut observed = HashSet::new();
    for c in status
        .at("containerStatuses")
        .as_array()
        .into_iter()
        .flatten()
    {
        if let Some(id) = c
            .at("containerID")
            .as_str()
            .and_then(|value| value.strip_prefix("containerd://"))
        {
            observed.insert(id.to_owned());
        }
    }
    observed
}
fn failed_pod_status(pod: &Value) -> Value {
    let mut status = if pod.at("status").is_object() {
        pod.at("status").clone()
    } else {
        json!({})
    };
    if let Value::Object(map) = &mut status {
        if map.get("phase").is_none_or(Value::is_null) {
            map.insert("phase".into(), json!("Pending"));
        }
        map.insert("reason".into(), json!("PodSyncError"));
        map.insert(
            "message".into(),
            json!("Pod configuration or runtime operation failed; retrying"),
        );
    }
    conditions(&mut status, pod, false, false);
    status
}
/// # Errors
fn collect_observed(results: Vec<Result<HashSet<String>>>) -> Result<HashSet<String>> {
    let mut observed = HashSet::new();
    for result in results {
        observed.extend(result?);
    }
    Ok(observed)
}
/// # Errors
fn cleanup_pod_dir(dir: &Path) -> Result<()> {
    private::directory(dir)?;
    volumes::cleanup(dir)?;
    std::fs::remove_dir_all(dir)?;
    Ok(())
}
/// # Errors
fn ensure_list_status(code: u16) -> Result<()> {
    if code == 200 {
        Ok(())
    } else {
        Err(Error::Status(code))
    }
}
/// # Errors
fn ensure_complete_list(list: &Value) -> Result<()> {
    if list
        .at("metadata")
        .at("continue")
        .as_str()
        .is_some_and(|s| !s.is_empty())
    {
        Err(invalid("incomplete assigned Pod list"))
    } else {
        Ok(())
    }
}
/// # Errors
fn validate_pod_list(pods: &[Value], node: &str) -> Result<()> {
    for pod in pods {
        validate_assigned_pod(pod, node)?;
    }
    pod_uids(pods)?;
    Ok(())
}
/// # Errors
fn parse_pod_list(list: &Value, node: &str) -> Result<Vec<Value>> {
    let pods = list
        .at("items")
        .as_array()
        .filter(|p| p.len() <= 256)
        .ok_or_else(|| invalid("invalid or oversized assigned Pod list"))?
        .clone();
    validate_pod_list(&pods, node)?;
    Ok(pods)
}
/// # Errors
async fn list_assigned_pods(agent: &Agent) -> Result<(Vec<Value>, String)> {
    let path = format!("api/v1/pods?fieldSelector=spec.nodeName%3D{}", agent.name);
    let (code, list) = agent.request(Method::GET, &path, None).await?;
    ensure_list_status(code)?;
    ensure_complete_list(&list)?;
    let pods = parse_pod_list(&list, &agent.name)?;
    let revision = list
        .at("metadata")
        .at("resourceVersion")
        .as_str()
        .unwrap_or("")
        .to_owned();
    Ok((pods, revision))
}
fn safe_dir_uid(name: &std::ffi::OsStr) -> Option<&str> {
    name.to_str().filter(|uid| pod::safe_component(uid))
}
/// # Errors
fn dir_uid(name: &std::ffi::OsStr) -> Result<&str> {
    safe_dir_uid(name).ok_or_else(|| invalid("invalid local Pod directory identity"))
}
/// # Errors
fn remove_orphan_entry(
    entry: &std::fs::DirEntry,
    desired: &HashSet<String>,
) -> Result<Option<String>> {
    let name = entry.file_name();
    let uid = dir_uid(&name)?;
    if desired.contains(uid) {
        return Ok(None);
    }
    cleanup_pod_dir(&entry.path())?;
    Ok(Some(uid.to_owned()))
}
/// # Errors
fn cleanup_orphan_dirs(root: &Path, desired: &HashSet<String>) -> Result<Vec<String>> {
    let mut removed = Vec::new();
    for entry in std::fs::read_dir(root)? {
        if let Some(uid) = remove_orphan_entry(&entry?, desired)? {
            removed.push(uid);
        }
    }
    Ok(removed)
}
fn is_deleting(pod: &Value) -> bool {
    !pod.at("metadata").at("deletionTimestamp").is_null()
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
    let attempt = s.metadata.as_ref().map_or(0, |m| m.attempt);
    fsm::retry_due(
        attempt,
        s.finished_at,
        time::OffsetDateTime::now_utc().unix_timestamp_nanos(),
    )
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
/// # Errors
fn ensure_owned_containers(
    containers: &[Container],
    node: &str,
    uid: Option<&String>,
) -> Result<()> {
    for c in containers {
        if !pod::owned(&c.labels, node) || c.labels.get(pod::UID) != uid {
            return Err(invalid("sandbox contains foreign container"));
        }
    }
    Ok(())
}
/// # Errors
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
    ensure_owned_containers(&containers, node, s.labels.get(pod::UID))?;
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
        pod::text(p.at("metadata"), "name")?
    );
    let (code, _) = agent.request(Method::PUT, &path, Some(updated)).await?;
    if !matches!(code, 200 | 404 | 409) {
        return Err(Error::Status(code));
    }
    Ok(())
}
/// Convert CRI log lines (`timestamp stream P|F message`) or raw bytes into
/// kubectl log output. Partial (`P`) lines are concatenated until a full (`F`).
pub(crate) fn format_container_log(
    bytes: &[u8],
    timestamps: bool,
    tail_lines: Option<usize>,
    since_seconds: Option<u64>,
    limit_bytes: Option<usize>,
) -> Vec<u8> {
    format_log_output(bytes, timestamps, tail_lines, since_seconds, limit_bytes)
}
fn format_log_output(
    bytes: &[u8],
    timestamps: bool,
    tail_lines: Option<usize>,
    since_seconds: Option<u64>,
    limit_bytes: Option<usize>,
) -> Vec<u8> {
    let cutoff = since_seconds.and_then(log_cutoff);
    let mut lines = Vec::new();
    let mut partial = String::new();
    for raw in bytes.split_inclusive(|b| *b == b'\n') {
        let line = std::str::from_utf8(raw)
            .unwrap_or("")
            .trim_end_matches(['\n', '\r']);
        if cutoff.is_some_and(|cutoff| log_before_cutoff(line, cutoff)) {
            continue;
        }
        apply_log_line(line, timestamps, &mut partial, &mut lines);
    }
    let mut out = finish_log_output(lines, partial, tail_lines);
    if let Some(limit) = limit_bytes {
        out.truncate(limit);
    }
    out
}
fn log_cutoff(seconds: u64) -> Option<time::OffsetDateTime> {
    let seconds = i64::try_from(seconds).ok()?;
    time::OffsetDateTime::now_utc().checked_sub(time::Duration::seconds(seconds))
}
fn log_before_cutoff(line: &str, cutoff: time::OffsetDateTime) -> bool {
    let Some((ts, _, _)) = parse_cri(line) else {
        return false;
    };
    time::OffsetDateTime::parse(ts, &time::format_description::well_known::Rfc3339)
        .is_ok_and(|stamp| stamp < cutoff)
}
fn apply_log_line(line: &str, timestamps: bool, partial: &mut String, lines: &mut Vec<String>) {
    let Some((ts, tag, content)) = parse_cri(line) else {
        flush_partial(partial, lines);
        if !line.is_empty() {
            lines.push(line.to_owned());
        }
        return;
    };
    if tag == "P" {
        partial.push_str(content);
        return;
    }
    let mut body = std::mem::take(partial);
    body.push_str(content);
    lines.push(if timestamps {
        format!("{ts} {body}")
    } else {
        body
    });
}
fn flush_partial(partial: &mut String, lines: &mut Vec<String>) {
    if !partial.is_empty() {
        lines.push(std::mem::take(partial));
    }
}
fn finish_log_output(
    mut lines: Vec<String>,
    mut partial: String,
    tail_lines: Option<usize>,
) -> Vec<u8> {
    flush_partial(&mut partial, &mut lines);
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
    let (ts, rest) = line.split_once(' ').filter(|(ts, _)| ts.contains('T'))?;
    let (stream, rest) = rest.split_once(' ')?;
    matches!(stream, "stdout" | "stderr").then_some(())?;
    let (tag, content) = rest.split_once(' ').unwrap_or((rest, ""));
    matches!(tag, "P" | "F").then_some((ts, tag, content))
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
            format_container_log(raw.as_bytes(), false, None, None, None),
            b"hello\nworld\n"
        );
        assert_eq!(
            format_container_log(raw.as_bytes(), true, Some(1), None, None),
            b"2026-01-01T00:00:01.100000000Z world\n"
        );
        assert_eq!(
            format_container_log(b"ready\n", false, None, None, None),
            b"ready\n"
        );
        assert_eq!(format_container_log(b"", false, None, None, None), b"");
    }
    /// # Panics
    /// Panics when sinceSeconds or limitBytes filtering drifts.
    #[test]
    fn format_container_log_filters_since_seconds_and_limit_bytes() {
        let raw = concat!(
            "2026-01-01T00:00:00.000000000Z stdout F hello\n",
            "2026-01-01T00:00:01.000000000Z stdout P wo\n",
            "2026-01-01T00:00:01.100000000Z stdout F rld\n",
        );
        let now = time::OffsetDateTime::now_utc();
        let old_ts = (now - time::Duration::seconds(60))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default();
        let new_ts = (now + time::Duration::seconds(60))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default();
        let windowed = format!("{old_ts} stdout F old\n{new_ts} stdout F new\n");
        assert_eq!(
            format_container_log(windowed.as_bytes(), false, None, Some(30), None),
            b"new\n"
        );
        assert_eq!(
            format_container_log(raw.as_bytes(), false, None, None, Some(4)),
            b"hell"
        );
        assert_eq!(
            format_container_log(b"raw\n", false, None, Some(30), None),
            b"raw\n"
        );
        assert_eq!(
            format_container_log(raw.as_bytes(), false, None, None, Some(0)),
            b""
        );
        assert_eq!(
            format_container_log(b"bad-T stdout F x\n", false, None, Some(1), None),
            b"x\n"
        );
        assert_eq!(
            format_container_log(b"raw\n", false, None, Some(u64::MAX), None),
            b"raw\n"
        );
    }
    /// # Panics
    /// Panics when extreme sinceSeconds cutoff overflows date arithmetic.
    #[test]
    fn format_container_log_extreme_since_seconds_preserves_lines() {
        assert_eq!(
            format_container_log(
                b"2026-01-01T00:00:00Z stdout F keep\n",
                false,
                None,
                Some(i64::MAX as u64),
                None
            ),
            b"keep\n"
        );
    }
    /// # Panics
    /// Panics when log cutoff boundary classification drifts.
    #[test]
    fn log_before_cutoff_excludes_only_earlier_timestamps() {
        let cutoff = time::OffsetDateTime::parse(
            "2026-01-01T00:00:00Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
        let exact = "2026-01-01T00:00:00Z stdout F same\n";
        let earlier = "2025-12-31T23:59:59Z stdout F older\n";
        assert!(!log_before_cutoff(exact, cutoff), "equal stamp preserved");
        assert!(log_before_cutoff(earlier, cutoff), "earlier stamp excluded");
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
            let want = if state == ContainerState::ContainerCreated {
                vec![fsm::ContainerEffect::StartContainer]
            } else {
                vec![]
            };
            assert_eq!(
                decide_container_effects(Some(&s), true, fsm::RestartPolicy::Always),
                want
            );
            assert_eq!(
                decide_container_effects(Some(&s), false, fsm::RestartPolicy::Always),
                vec![fsm::ContainerEffect::CreateContainer]
            );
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
            let old_s = ContainerStatus {
                finished_at: 0,
                ..s
            };
            let got = decide_container_effects(
                Some(&old_s),
                true,
                fsm::RestartPolicy::from_spec(Some(policy)),
            );
            assert_eq!(got.contains(&fsm::ContainerEffect::CreateContainer), want);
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
        sandbox_configs: Vec<v1::PodSandboxConfig>,
        container_configs: Vec<v1::ContainerConfig>,
        status_conditions: Option<Vec<v1::RuntimeCondition>>,
        pod_ip: String,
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
            let conditions = state.status_conditions.clone().unwrap_or_else(|| {
                vec![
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
                ]
            });
            Ok(tonic::Response::new(v1::StatusResponse {
                status: Some(v1::RuntimeStatus { conditions }),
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
            state.sandbox_configs.push(config.clone());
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
            let ip = if state.pod_ip.is_empty() {
                "10.42.0.10".to_owned()
            } else {
                state.pod_ip.clone()
            };
            Ok(tonic::Response::new(v1::PodSandboxStatusResponse {
                status: Some(v1::PodSandboxStatus {
                    id: sandbox.id.clone(),
                    metadata: sandbox.metadata.clone(),
                    state: sandbox.state,
                    created_at: sandbox.created_at,
                    network: Some(v1::PodSandboxNetworkStatus {
                        ip,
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
            state.container_configs.push(config.clone());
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
        let certs =
            reqwest::Certificate::from_pem_bundle(pki.ca_pem().as_bytes()).expect("fake api ca");
        let client = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .tls_certs_only(certs)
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
            client_cert_resolver: None,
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
            capacity_cache: crate::capacity::Cache::default(),
            input_cache: std::sync::Mutex::new(std::collections::HashMap::new()),
            token_cache: std::sync::Mutex::new(std::collections::HashMap::new()),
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
        let probes = probe::State::default();
        fixture
            .runtime
            .sync(&fixture.cri, &fixture.agent, pod, sandboxes, &probes)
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
    #[test]
    /// # Panics
    fn runtime_helpers_cover_identity_status_and_orphan_dirs() {
        let status = json!({"containerStatuses":[{"containerID":"containerd://abc"},{"containerID":"other"}]});
        let observed = observed_containers(&status);
        assert_eq!(observed.len(), 1);
        assert!(observed.contains("abc"));
        let failed = failed_pod_status(&json!({"status":{"phase":null}}));
        assert_eq!(failed.pointer("/phase"), Some(&json!("Pending")));
        assert_eq!(failed.pointer("/reason"), Some(&json!("PodSyncError")));
        let running = failed_pod_status(&json!({"status":{"phase":"Running"}}));
        assert_eq!(running.pointer("/phase"), Some(&json!("Running")));
        let pod = test_pod("uid", None);
        assert!(validate_assigned_pod(&pod, "worker").is_ok());
        assert!(validate_assigned_pod(&test_pod("uid", None), "other").is_err());
        let mut bad_name = test_pod("uid", None);
        if let Some(slot) = bad_name.pointer_mut("/metadata/name") {
            *slot = json!("bad/name");
        }
        assert!(validate_assigned_pod(&bad_name, "worker").is_err());
        let mut bad_uid = test_pod("uid", None);
        if let Some(slot) = bad_uid.pointer_mut("/metadata/uid") {
            *slot = json!("../bad");
        }
        assert!(validate_assigned_pod(&bad_uid, "worker").is_err());
        assert!(pod_uids(std::slice::from_ref(&pod)).is_ok());
        assert!(pod_uids(&[pod.clone(), pod]).is_err());
        let sandbox = existing_sandbox("uid", "youki");
        let agent = fake_agent_no_api();
        assert_eq!(owned_sandboxes(&[sandbox], &agent, "uid").len(), 1);
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("pods");
        h3s_certs::private::directory(&root.join("keep")).unwrap();
        h3s_certs::private::directory(&root.join("drop")).unwrap();
        let desired: HashSet<String> = ["keep".into()].into_iter().collect();
        let removed = cleanup_orphan_dirs(&root, &desired).expect("cleanup orphans");
        assert_eq!(removed, vec!["drop".to_owned()]);
        assert!(root.join("keep").exists() && !root.join("drop").exists());
        std::fs::create_dir_all(root.join("BAD NAME")).unwrap();
        assert!(cleanup_orphan_dirs(&root, &desired).is_err());
    }

    /// # Panics
    fn fake_agent_no_api() -> Agent {
        let dir = tempfile::tempdir().unwrap();
        let pki =
            h3s_certs::ClusterPki::open_or_create(&dir.path().join("tls"), &["localhost".into()])
                .unwrap();
        let agent = fake_agent(dir.path(), "https://127.0.0.1:1/", &pki);
        std::mem::forget(dir);
        agent
    }

    /// # Panics
    fn assigned_list() -> Value {
        let mut deleting = test_pod("gone", None);
        if let Some(metadata) = deleting.get_mut("metadata").and_then(Value::as_object_mut) {
            metadata.insert("deletionTimestamp".into(), json!("2026-01-01T00:00:00Z"));
        }
        json!({"metadata":{"resourceVersion":"7"},"items":[test_pod("uid", None), deleting]})
    }

    async fn sweep_fixture() -> Fixture {
        fixture(
            "youki",
            &["youki"],
            vec![
                (
                    "/api/v1/pods?fieldSelector=spec.nodeName%3Dworker",
                    assigned_list(),
                ),
                ("/api/v1/namespaces/default/pods/pod-uid/status", json!({})),
            ],
        )
        .await
    }

    #[tokio::test]
    /// # Panics
    async fn cri_cache_invalidates_after_rpc_error() {
        let fixture = sweep_fixture().await;
        let first = fixture.runtime.cached_cri().await.unwrap();
        let second = fixture.runtime.cached_cri().await.unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        assert!(fixture.runtime.healthy().await);
        assert!(fixture
            .runtime
            .exec_sync("id", vec!["true".to_owned()], 1)
            .await
            .is_err());
        let third = fixture.runtime.cached_cri().await.unwrap();
        assert!(!Arc::ptr_eq(&first, &third));
    }

    #[tokio::test]
    /// # Panics
    async fn healthy_requires_both_runtime_conditions() {
        let fixture = sweep_fixture().await;
        fixture
            .state
            .lock()
            .expect("fake cri state")
            .status_conditions = Some(vec![
            v1::RuntimeCondition {
                r#type: "RuntimeReady".into(),
                status: true,
                ..Default::default()
            },
            v1::RuntimeCondition {
                r#type: "Other".into(),
                status: true,
                ..Default::default()
            },
        ]);
        assert!(!fixture.runtime.healthy().await);
    }

    #[tokio::test]
    /// # Panics
    async fn full_sweep_returns_and_stores_list_revision() {
        let fixture = sweep_fixture().await;
        assert_eq!(
            fixture.agent.full_sweep(&fixture.runtime).await.as_deref(),
            Some("7")
        );
        assert_eq!(fixture.runtime.pod_revision(), "7");
    }

    #[tokio::test]
    /// # Panics
    async fn sweep_keeps_desired_and_foreign_and_removes_orphans() {
        let fixture = sweep_fixture().await;
        let mut orphan = existing_sandbox("orphan", "youki");
        orphan.id = "orphan-sandbox".into();
        let mut gone = existing_sandbox("gone", "youki");
        gone.id = "gone-sandbox".into();
        let mut foreign = existing_sandbox("foreign", "youki");
        foreign.id = "foreign-sandbox".into();
        foreign.labels = pod::labels("other", "foreign");
        {
            let mut state = fixture.state.lock().expect("fake cri state");
            state.sandboxes.push(orphan);
            state.sandboxes.push(gone);
            state.sandboxes.push(foreign);
        }
        let orphan = fixture.runtime.root.join("orphan-dir");
        h3s_certs::private::directory(&orphan).unwrap();
        fixture.runtime.sweep(&fixture.agent).await.unwrap();
        assert!(!orphan.exists());
        let state = fixture.state.lock().expect("fake cri state");
        assert!(state
            .sandboxes
            .iter()
            .any(|s| s.labels.get(pod::UID).is_some_and(|uid| uid == "uid")));
        assert!(state.sandboxes.iter().any(|s| s.id == "foreign-sandbox"));
        assert!(state
            .sandboxes
            .iter()
            .all(|s| s.id != "orphan-sandbox" && s.id != "gone-sandbox"));
    }

    #[tokio::test]
    /// # Panics
    async fn sweep_evicts_caches_for_deleted_and_orphan_pods() {
        let fixture = sweep_fixture().await;
        let value = std::collections::BTreeMap::from([("k".into(), b"v".to_vec())]);
        for uid in ["gone", "orphan", "uid", "orphan-dir"] {
            fixture
                .agent
                .store_input(uid, format!("in-{uid}"), value.clone());
            fixture
                .agent
                .store_token(uid, format!("tok-{uid}"), format!("token-{uid}"));
        }
        let mut orphan = existing_sandbox("orphan", "youki");
        orphan.id = "orphan-sandbox-evict".into();
        fixture
            .state
            .lock()
            .expect("fake cri state")
            .sandboxes
            .push(orphan);
        h3s_certs::private::directory(&fixture.runtime.root.join("orphan-dir")).unwrap();
        fixture.runtime.sweep(&fixture.agent).await.unwrap();
        for uid in ["gone", "orphan", "orphan-dir"] {
            assert!(fixture
                .agent
                .cached_input(&format!("in-{uid}"), crate::INPUT_CACHE_TTL)
                .is_none());
            assert!(fixture
                .agent
                .cached_token(&format!("tok-{uid}"), crate::TOKEN_CACHE_TTL)
                .is_none());
        }
        assert!(fixture
            .agent
            .cached_input("in-uid", crate::INPUT_CACHE_TTL)
            .is_some());
        assert!(fixture
            .agent
            .cached_token("tok-uid", crate::TOKEN_CACHE_TTL)
            .is_some());
    }

    #[tokio::test]
    /// # Panics
    async fn reconcile_watched_updates_and_removes_pod_resources() {
        let fixture = sweep_fixture().await;
        let pod = test_pod("uid", None);
        fixture
            .runtime
            .reconcile_watched(&fixture.agent, "uid", Some(&pod))
            .await
            .unwrap();
        let dir = fixture.runtime.root.join("empty-dir");
        h3s_certs::private::directory(&dir).unwrap();
        let value = std::collections::BTreeMap::from([("k".into(), b"v".to_vec())]);
        fixture
            .agent
            .store_input("empty-dir", "input".into(), value);
        fixture
            .agent
            .store_token("empty-dir", "token".into(), "issued".into());
        fixture
            .runtime
            .remove_pod_resources(&fixture.cri, &fixture.agent, "empty-dir", Vec::new())
            .await
            .unwrap();
        assert!(!dir.exists());
        assert!(fixture
            .agent
            .cached_input("input", crate::INPUT_CACHE_TTL)
            .is_none());
        assert!(fixture
            .agent
            .cached_token("token", crate::TOKEN_CACHE_TTL)
            .is_none());
        assert!(fixture
            .runtime
            .reconcile_watched(&fixture.agent, "uid", None)
            .await
            .is_err());
    }

    #[tokio::test]
    /// # Panics
    async fn list_validation_errors_fail_closed() {
        let route = "/api/v1/pods?fieldSelector=spec.nodeName%3Dworker";
        let missing = fixture("youki", &["youki"], vec![]).await;
        assert!(list_assigned_pods(&missing.agent).await.is_err());
        let continuing = fixture(
            "youki",
            &["youki"],
            vec![(
                route,
                json!({"metadata":{"continue":"next","resourceVersion":"1"},"items":[]}),
            )],
        )
        .await;
        assert!(list_assigned_pods(&continuing.agent).await.is_err());
        let mut bad = test_pod("uid", None);
        if let Some(slot) = bad.pointer_mut("/spec/nodeName") {
            *slot = json!("elsewhere");
        }
        let foreign = fixture(
            "youki",
            &["youki"],
            vec![(
                route,
                json!({"metadata":{"resourceVersion":"1"},"items":[bad]}),
            )],
        )
        .await;
        assert!(list_assigned_pods(&foreign.agent).await.is_err());
        let too_many =
            json!({"metadata":{"resourceVersion":"1"},"items":vec![test_pod("uid", None); 257]});
        let oversized = fixture("youki", &["youki"], vec![(route, too_many)]).await;
        assert!(list_assigned_pods(&oversized.agent).await.is_err());
    }

    #[tokio::test]
    /// # Panics
    async fn missing_cri_health_exec_and_sweep_fail() {
        let missing = fixture("youki", &["youki"], vec![]).await;
        let missing_cri = Runtime::new(
            "unix:///tmp/h3s-missing-g3.sock".into(),
            missing.runtime.root.clone(),
            None,
            "youki".into(),
        )
        .unwrap();
        assert!(!missing_cri.healthy().await);
        assert!(missing_cri
            .exec_sync("id", vec!["true".to_owned()], 1)
            .await
            .is_err());
        assert!(missing_cri.sweep(&missing.agent).await.is_err());
    }

    fn env_pod() -> Value {
        json!({"metadata":{"name":"pod-a","namespace":"default","uid":"uid-1"},"spec":{}})
    }

    fn env_container() -> Value {
        json!({
            "envFrom":[{"prefix":"CM_","configMapRef":{"name":"app"}},{"secretRef":{"name":"sec"}}],
            "env":[
                {"name":"LIT","value":"plain"},
                {"name":"FROM_KEY","valueFrom":{"configMapKeyRef":{"name":"app","key":"A"}}},
                {"name":"FROM_SECRET","valueFrom":{"secretKeyRef":{"name":"sec","key":"S"}}},
                {"name":"POD_NAME","valueFrom":{"fieldRef":{"fieldPath":"metadata.name"}}},
                {"name":"POD_NS","valueFrom":{"fieldRef":{"fieldPath":"metadata.namespace"}}},
                {"name":"POD_UID","valueFrom":{"fieldRef":{"fieldPath":"metadata.uid"}}},
                {"name":"NODE","valueFrom":{"fieldRef":{"fieldPath":"spec.nodeName"}}},
                {"name":"OPT","valueFrom":{"configMapKeyRef":{"name":"app","key":"missing","optional":true}}}
            ]
        })
    }

    /// # Panics
    async fn env_map(
        agent: &Agent,
        pod: &Value,
        container: &Value,
    ) -> std::collections::BTreeMap<String, String> {
        crate::inputs::env(agent, pod, container, "10.42.0.10", "192.0.2.2")
            .await
            .expect("env")
            .into_iter()
            .map(|kv| (kv.key, kv.value))
            .collect()
    }

    fn status_ip_env_pod() -> Value {
        let mut pod = test_pod("u-ip", None);
        if let Some(container) = pod
            .pointer_mut("/spec/containers/0")
            .and_then(Value::as_object_mut)
        {
            container.insert(
                "env".into(),
                json!([
                    {"name":"POD_IP","valueFrom":{"fieldRef":{"fieldPath":"status.podIP"}}},
                    {"name":"POD_IPS","valueFrom":{"fieldRef":{"fieldPath":"status.podIPs"}}},
                    {"name":"HOST_IP","valueFrom":{"fieldRef":{"fieldPath":"status.hostIP"}}},
                    {"name":"HOST_IPS","valueFrom":{"fieldRef":{"fieldPath":"status.hostIPs"}}}
                ]),
            );
        }
        pod
    }

    /// # Panics
    /// Panics when runtime env wiring does not use the sandbox and agent IPs.
    #[tokio::test]
    async fn container_env_uses_sandbox_and_agent_ips() {
        let f = sweep_fixture().await;
        let cri = f.runtime.cached_cri().await.expect("cri");
        let base = test_pod("u-ip", None);
        let (root, sbx) = make_sbx(&f, &base, "u-ip");
        let pod = status_ip_env_pod();
        let ctx = make_ctx(&cri, &f, &pod, "u-ip", &root, &sbx);
        let spec = pod.pointer("/spec/containers/0").expect("container");
        let mut config = build_container_config(&ctx, spec).expect("config");
        let mut step = ContainerStep {
            sandbox_id: "sandbox",
            spec,
            config: &mut config,
            old_restart: 0,
            pod_ip: "10.42.0.10",
        };
        prepare_container_env(&ctx, &mut step, None)
            .await
            .expect("env");
        let envs: std::collections::BTreeMap<_, _> = step
            .config
            .envs
            .iter()
            .map(|kv| (kv.key.as_str(), kv.value.as_str()))
            .collect();
        for key in ["POD_IP", "POD_IPS"] {
            assert_eq!(envs.get(key), Some(&"10.42.0.10"), "{key}");
        }
        for key in ["HOST_IP", "HOST_IPS"] {
            assert_eq!(envs.get(key), Some(&"192.0.2.2"), "{key}");
        }
    }

    #[tokio::test]
    /// # Panics
    async fn input_env_caches_and_resolves_references() {
        let routes = vec![
            (
                "/api/v1/namespaces/default/configmaps/app",
                json!({"data":{"A":"alpha","B":"beta"}}),
            ),
            (
                "/api/v1/namespaces/default/secrets/sec",
                json!({"data":{"S":"c2VjcmV0"}}),
            ),
        ];
        let fixture = fixture("youki", &["youki"], routes).await;
        let (pod, container) = (env_pod(), env_container());
        for _ in 0..2 {
            let map = env_map(&fixture.agent, &pod, &container).await;
            assert_eq!(map.get("CM_A").map(String::as_str), Some("alpha"));
            assert_eq!(map.get("S").map(String::as_str), Some("secret"));
            assert_eq!(map.get("LIT").map(String::as_str), Some("plain"));
            assert_eq!(map.get("FROM_KEY").map(String::as_str), Some("alpha"));
            assert_eq!(map.get("FROM_SECRET").map(String::as_str), Some("secret"));
            assert_eq!(map.get("POD_NAME").map(String::as_str), Some("pod-a"));
            assert_eq!(map.get("POD_NS").map(String::as_str), Some("default"));
            assert_eq!(map.get("POD_UID").map(String::as_str), Some("uid-1"));
            assert_eq!(map.get("NODE").map(String::as_str), Some("worker"));
            assert!(!map.contains_key("OPT"));
        }
        let optional = json!({"envFrom":[{"configMapRef":{"name":"none","optional":true}}]});
        assert!(crate::inputs::env(&fixture.agent, &pod, &optional, "", "")
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    /// # Panics
    async fn input_claim_caches_claim_path() {
        let routes = vec![
            (
                "/api/v1/namespaces/default/persistentvolumeclaims/claim",
                json!({"spec":{"volumeName":"pv-1"}}),
            ),
            (
                "/api/v1/persistentvolumes/pv-1",
                json!({"spec":{"local":{"path":"/data/pv"}}}),
            ),
        ];
        let fixture = fixture("youki", &["youki"], routes).await;
        for _ in 0..2 {
            let path = crate::inputs::claim(
                &fixture.agent,
                "default",
                "claim",
                crate::inputs::InputScope::new("scope", "uid"),
            )
            .await
            .unwrap();
            assert_eq!(path, "/data/pv");
        }
        assert!(crate::inputs::claim(
            &fixture.agent,
            "bad/ns",
            "claim",
            crate::inputs::InputScope::new("scope", "uid"),
        )
        .await
        .is_err());
    }

    #[tokio::test]
    /// # Panics
    async fn input_env_rejects_invalid_references() {
        let routes = vec![(
            "/api/v1/namespaces/default/configmaps/app",
            json!({"data":{"A":"alpha"}}),
        )];
        let fixture = fixture("youki", &["youki"], routes).await;
        let pod = env_pod();
        let cases = [
            json!({"env":[{"name":"BAD","valueFrom":{"fieldRef":{"fieldPath":"nope"}}}]}),
            json!({"envFrom":[{"configMapRef":{"name":"app"},"secretRef":{"name":"sec"}}]}),
            json!({"env":[{"name":"A","valueFrom":{"configMapKeyRef":{"name":"app","key":"A"},"secretKeyRef":{"name":"sec","key":"S"}}}]}),
            json!({"env":[{"name":"MISS","valueFrom":{"configMapKeyRef":{"name":"app","key":"missing"}}}]}),
            json!({"env":[{"name":"A","value":"x","valueFrom":{"fieldRef":{"fieldPath":"metadata.name"}}}]}),
            json!({"env":[{"name":"bad=name","value":"x"}]}),
        ];
        for container in cases {
            assert!(crate::inputs::env(&fixture.agent, &pod, &container, "", "")
                .await
                .is_err());
        }
    }

    #[test]
    /// # Panics
    fn list_status_and_observed_collection_validate_inputs() {
        assert!(ensure_list_status(200).is_ok());
        assert!(ensure_list_status(500).is_err());
        let a = HashSet::from(["a".to_owned()]);
        let b = HashSet::from(["b".to_owned()]);
        let result = collect_observed(vec![Ok(a), Ok(b)]).unwrap();
        assert!(result.contains("a") && result.contains("b"));
        assert!(collect_observed(vec![Err(invalid("failed"))]).is_err());
    }

    #[tokio::test]
    /// # Panics
    async fn sync_forwards_container_and_sandbox_configuration() {
        let fixture = fixture("youki", &["youki"], vec![]).await;
        let mut pod = test_pod("cfg", None);
        if let Some(spec) = pod.get_mut("spec").and_then(Value::as_object_mut) {
            spec.insert("hostname".into(), json!("custom-host"));
            if let Some(container) = spec
                .get_mut("containers")
                .and_then(Value::as_array_mut)
                .and_then(|containers| containers.first_mut())
                .and_then(Value::as_object_mut)
            {
                container.insert("command".into(), json!(["sh"]));
                container.insert("args".into(), json!(["-c", "true"]));
                container.insert("workingDir".into(), json!("/app"));
            }
        }
        sync(&fixture, &pod, vec![]).await.unwrap();
        let state = fixture.state.lock().expect("fake cri state");
        let sandbox = state.sandbox_configs.first().expect("sandbox config");
        assert_eq!(sandbox.hostname, "custom-host");
        let metadata = sandbox.metadata.as_ref().expect("sandbox metadata");
        assert_eq!(metadata.name, "pod-cfg");
        assert_eq!(metadata.namespace, "default");
        assert_eq!(metadata.uid, "cfg");
        let config = state.container_configs.first().expect("container config");
        assert_eq!(
            config.image.as_ref().map(|i| i.image.as_str()),
            Some("example.invalid/web:v1")
        );
        assert_eq!(config.command, ["sh"]);
        assert_eq!(config.args, ["-c", "true"]);
        assert_eq!(config.working_dir, "/app");
    }

    #[tokio::test]
    /// # Panics
    async fn sync_uses_restart_count_for_the_matching_container() {
        let fixture = fixture("youki", &["youki"], vec![]).await;
        let mut pod = test_pod("restart", None);
        if let Some(map) = pod.as_object_mut() {
            map.insert(
                "status".into(),
                json!({"containerStatuses":[{"name":"other","restartCount":9},{"name":"web","restartCount":2}]}),
            );
        }
        sync(&fixture, &pod, vec![]).await.unwrap();
        let state = fixture.state.lock().expect("fake cri state");
        let metadata = state
            .containers
            .first()
            .and_then(|(_, status)| status.metadata.as_ref())
            .expect("container metadata");
        assert_eq!(metadata.attempt, 2);
    }

    #[tokio::test]
    /// # Panics
    async fn sync_ignores_containers_with_foreign_uid() {
        let fixture = fixture("youki", &["youki"], vec![]).await;
        let sandbox = existing_sandbox("restart", "youki");
        fixture
            .state
            .lock()
            .expect("fake cri state")
            .sandboxes
            .push(sandbox.clone());
        let pod = test_pod("restart", None);
        sync(&fixture, &pod, vec![sandbox.clone()]).await.unwrap();
        let original_id;
        {
            let mut state = fixture.state.lock().expect("fake cri state");
            let (sb, original) = state
                .containers
                .first()
                .cloned()
                .expect("created container");
            original_id = original.id.clone();
            let mut foreign = original.clone();
            foreign.id = "foreign".into();
            foreign.labels = pod::labels("worker", "other");
            if let Some(hash) = original.labels.get(pod::HASH) {
                foreign.labels.insert(pod::HASH.into(), hash.clone());
            }
            state.containers.clear();
            state.containers.push((sb.clone(), foreign));
            state.containers.push((sb, original));
        }
        let second = sync(&fixture, &pod, vec![sandbox]).await.unwrap();
        let expected = format!("containerd://{original_id}");
        assert_eq!(
            second
                .pointer("/containerStatuses/0/containerID")
                .and_then(Value::as_str),
            Some(expected.as_str())
        );
    }

    #[tokio::test]
    /// # Panics
    async fn pull_stop_and_publish_fail_closed() {
        let fixture = fixture("youki", &["youki"], vec![]).await;
        let mut pod = test_pod("pull", None);
        if let Some(container) = pod
            .get_mut("spec")
            .and_then(|spec| spec.get_mut("containers"))
            .and_then(Value::as_array_mut)
            .and_then(|containers| containers.first_mut())
            .and_then(Value::as_object_mut)
        {
            container.insert("imagePullPolicy".into(), json!("Always"));
        }
        assert!(sync(&fixture, &pod, vec![]).await.is_err());
        assert!(stop(&fixture.cri, "container-1", &json!({})).await.is_err());
        let status = json!({"phase":"Running"});
        let pod = json!({"metadata":{"namespace":"default","name":"pod"}});
        assert!(publish(&fake_agent_no_api(), &pod, status).await.is_err());
    }

    /// # Panics
    /// Panics if container status JSON or start/decide edge paths regress.
    #[test]
    fn container_state_json_and_decide_edges() {
        let s = ContainerStatus {
            id: "c1".into(),
            exit_code: 0,
            ..Default::default()
        };
        assert!(
            container_state_json(&s, true, false)
                .get("running")
                .is_some(),
            "running"
        );
        assert_eq!(
            container_state_json(&s, false, true)
                .at("terminated")
                .at("reason"),
            "Completed"
        );
        let err = ContainerStatus {
            exit_code: 2,
            ..s.clone()
        };
        assert_eq!(
            container_state_json(&err, false, true)
                .at("terminated")
                .at("reason"),
            "Error"
        );
        assert!(
            container_state_json(&s, false, false)
                .get("waiting")
                .is_some(),
            "waiting"
        );
        assert_eq!(
            decide_container_effects(None, true, fsm::RestartPolicy::Always),
            vec![fsm::ContainerEffect::CreateContainer]
        );
        let unk = ContainerStatus {
            state: ContainerState::ContainerUnknown as i32,
            ..s
        };
        assert_eq!(
            decide_container_effects(Some(&unk), true, fsm::RestartPolicy::Never),
            vec![fsm::ContainerEffect::CreateContainer]
        );
    }

    /// # Panics
    /// Panics if Pod sandbox config omits required security fields.
    #[test]
    fn sandbox_builder_verifies_security_fields() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (pod_root, logs) = prepare_pod_dirs(dir.path(), "u1").expect("dirs");
        assert_eq!(pod_root, dir.path().join("u1"));
        assert_eq!(logs, pod_root.join("logs"));
        let p = test_pod("u1", None);
        let id = pod_identity(&p, "worker").expect("id");
        let agent = fake_agent_no_api();
        let sbx =
            build_sandbox_config(&agent, &p, &id, &logs, DnsConfig::default(), 2).expect("sbx");
        assert!(sbx.dns_config.is_some(), "dns_config");
        let linux = sbx.linux.expect("linux");
        assert_eq!(linux.cgroup_parent, "h3s-pods.slice");
        let sc = linux.security_context.expect("sc");
        let ns = sc.namespace_options.expect("ns");
        assert_eq!(
            (ns.network, ns.pid, ns.ipc),
            (
                NamespaceMode::Pod as i32,
                NamespaceMode::Container as i32,
                NamespaceMode::Pod as i32
            )
        );
        assert_eq!(
            sc.seccomp.expect("seccomp").profile_type,
            security_profile::ProfileType::RuntimeDefault as i32
        );
    }

    fn pod_with_dns(base_pod: &Value, host: &str, sub: &str, fqdn: bool) -> Value {
        let mut p = base_pod.clone();
        if let Some(m) = p.get_mut("spec").and_then(Value::as_object_mut) {
            m.insert("hostname".into(), json!(host));
            m.insert("subdomain".into(), json!(sub));
            m.insert("setHostnameAsFQDN".into(), json!(fqdn));
        }
        p
    }

    /// # Panics
    /// Panics if `sandbox_hostname` mishandles `subdomain` or `setHostnameAsFQDN`.
    #[test]
    fn sandbox_hostname_handles_subdomain_and_fqdn_flag() {
        let base_pod = test_pod("u-fqdn", None);
        let id = pod_identity(&base_pod, "worker").expect("id");
        let dns = DnsConfig {
            searches: vec!["web-svc.default.svc.cluster.local".into()],
            ..Default::default()
        };
        assert_eq!(sandbox_hostname(&base_pod, &id, &dns), id.name);
        let no_flag = pod_with_dns(&base_pod, "web-0", "web-svc", false);
        assert_eq!(sandbox_hostname(&no_flag, &id, &dns), "web-0");
        let with_flag = pod_with_dns(&base_pod, "web-0", "web-svc", true);
        assert_eq!(
            sandbox_hostname(&with_flag, &id, &dns),
            "web-0.web-svc.default.svc.cluster.local"
        );
    }

    /// # Panics
    /// Panics if `sandbox_hostname` breaks the 64-byte cap, blank subdomain, or empty hostname.
    #[test]
    fn sandbox_hostname_enforces_64_byte_cap_and_fallbacks() {
        let base_pod = test_pod("u-fqdn", None);
        let id = pod_identity(&base_pod, "worker").expect("id");
        let dns = DnsConfig {
            searches: vec!["web-svc.default.svc.cluster.local".into()],
            ..Default::default()
        };
        let suffix_len = ".web-svc.default.svc.cluster.local".len();
        let fit = "a".repeat(64 - suffix_len);
        assert_eq!(
            sandbox_hostname(&pod_with_dns(&base_pod, &fit, "web-svc", true), &id, &dns).len(),
            64
        );
        let over = "a".repeat(65 - suffix_len);
        assert_eq!(
            sandbox_hostname(&pod_with_dns(&base_pod, &over, "web-svc", true), &id, &dns),
            over
        );
        assert_eq!(
            sandbox_hostname(&pod_with_dns(&base_pod, &over, "   ", true), &id, &dns),
            over
        );
        let other = DnsConfig {
            searches: vec!["default.svc.cluster.local".into()],
            ..Default::default()
        };
        assert_eq!(
            sandbox_hostname(
                &pod_with_dns(&base_pod, &over, "web-svc", true),
                &id,
                &other
            ),
            over
        );
        assert_eq!(
            sandbox_hostname(&pod_with_dns(&base_pod, "", "web-svc", false), &id, &other),
            id.name
        );
    }

    fn pod_with_cm_volume(uid: &str) -> Value {
        let mut pv = test_pod(uid, None);
        if let Some(spec) = pv.get_mut("spec").and_then(Value::as_object_mut) {
            spec.insert(
                "volumes".into(),
                json!([{"name": "v", "configMap": {"name": "cm"}}]),
            );
            if let Some(c0) = spec
                .get_mut("containers")
                .and_then(Value::as_array_mut)
                .and_then(|a| a.get_mut(0))
                .and_then(Value::as_object_mut)
            {
                c0.insert(
                    "volumeMounts".into(),
                    json!([{"name": "v", "mountPath": "/data"}]),
                );
            }
        }
        pv
    }

    /// # Panics
    /// Panics if the Pod sandbox fixture fails to build.
    fn make_sbx(f: &Fixture, p: &Value, uid: &str) -> (PathBuf, PodSandboxConfig) {
        let (root, logs) = prepare_pod_dirs(&f._dir.path().join("pods"), uid).expect("dirs");
        let id = pod_identity(p, "worker").expect("id");
        let sbx =
            build_sandbox_config(&f.agent, p, &id, &logs, DnsConfig::default(), 0).expect("sbx");
        (root, sbx)
    }

    fn make_ctx<'a>(
        cri: &'a Cri,
        f: &'a Fixture,
        p: &'a Value,
        uid: &'a str,
        root: &'a Path,
        sbx: &'a PodSandboxConfig,
    ) -> PodSyncCtx<'a> {
        PodSyncCtx {
            cri,
            agent: &f.agent,
            pod: p,
            uid,
            root,
            handler: "youki",
            sandbox: sbx,
            probes: &f.runtime.probes,
        }
    }

    /// # Panics
    /// Panics if container builder omits mounts, resources, or volume-sensitive hash.
    #[tokio::test]
    async fn container_builder_verifies_hash_mounts_and_linux() {
        let f = sweep_fixture().await;
        let cri = f.runtime.cached_cri().await.expect("cri");
        let p = test_pod("u1", None);
        let (root, sbx) = make_sbx(&f, &p, "u1");
        let ctx = make_ctx(&cri, &f, &p, "u1", &root, &sbx);
        let c0 = p.at("spec").at("containers").get(0).expect("c");
        let h1 = container_identity_hash(&ctx, c0).expect("h1");
        let mut pe = p.clone();
        if let Some(s) = pe.get_mut("spec").and_then(Value::as_object_mut) {
            s.insert("volumes".into(), json!([]));
        }
        assert_eq!(
            h1,
            container_identity_hash(&make_ctx(&cri, &f, &pe, "u1", &root, &sbx), c0).expect("he")
        );
        let pv = pod_with_cm_volume("u1");
        let ctx_v = make_ctx(&cri, &f, &pv, "u1", &root, &sbx);
        let cv = pv.at("spec").at("containers").get(0).expect("cv");
        assert_ne!(h1, container_identity_hash(&ctx_v, cv).expect("h2"));
        let cfg = build_container_config(&ctx_v, cv).expect("cfg");
        assert!(cfg
            .linux
            .as_ref()
            .and_then(|l| l.resources.as_ref())
            .is_some());
        assert_eq!(cfg.mounts.len(), 1);
    }

    /// # Panics
    /// Panics if rollup counters, status JSON, or finish_pod_status regress.
    #[test]
    fn rollup_and_finish_pod_status_semantics() {
        let mut r = ContainerRollup::new(fsm::RestartPolicy::Always);
        r.record(true, false, 0, true);
        r.record(false, true, 0, false);
        r.record(false, true, 1, false);
        let s = r.summary();
        assert_eq!(
            (s.total, s.running, s.ready, s.terminated, s.succeeded),
            (3, 1, 1, 2, 1)
        );
        let (agent, p) = (fake_agent_no_api(), test_pod("u1", None));
        let ip_st = finish_pod_status(&agent, &p, "10.0.0.9", &[], &r);
        assert_eq!(
            (ip_st.at("podIP").as_str(), ip_st.at("phase").as_str()),
            (Some("10.0.0.9"), Some("Running"))
        );
        assert!(finish_pod_status(&agent, &p, "", &[], &r)
            .get("podIP")
            .is_none());
        let mut r_ok = ContainerRollup::new(fsm::RestartPolicy::Never);
        r_ok.record(false, true, 0, false);
        assert_eq!(
            finish_pod_status(&agent, &p, "", &[], &r_ok)
                .at("phase")
                .as_str(),
            Some("Succeeded")
        );
        let cs = ContainerStatus {
            id: "id1".into(),
            state: ContainerState::ContainerRunning as i32,
            ..Default::default()
        };
        let c0 = p.at("spec").at("containers").get(0).expect("c");
        let rec = record_container_status(c0, "app", cs, 0, true, &mut r_ok);
        assert_eq!(
            (rec.at("ready").as_bool(), rec.at("started").as_bool()),
            (Some(true), Some(true))
        );
        let ex_s = ContainerStatus {
            id: "id2".into(),
            state: ContainerState::ContainerExited as i32,
            ..Default::default()
        };
        let rec_ex = record_container_status(c0, "app", ex_s, 0, false, &mut r_ok);
        assert!(rec.at("state").get("running").is_some(), "running json");
        assert_eq!(rec_ex.at("started").as_bool(), Some(false));
        assert!(
            rec_ex.at("state").get("terminated").is_some(),
            "terminated json"
        );
    }

    /// # Panics
    /// Panics if ownership checks, backoff wait, hash mismatch, or partial log flush regress.
    #[test]
    fn ownership_backoff_hash_and_partial_log_checks() {
        let now_ns = i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos())
            .unwrap_or(i64::MAX);
        let ex = ContainerStatus {
            state: ContainerState::ContainerExited as i32,
            finished_at: now_ns,
            ..Default::default()
        };
        assert!(decide_matching_container(&ex, fsm::RestartPolicy::Always).is_empty());
        let foreign = Container {
            id: "f".into(),
            labels: HashMap::from([(pod::NODE.into(), "other".into())]),
            ..Default::default()
        };
        assert!(ensure_owned_containers(&[foreign], "worker", Some(&"u1".into())).is_err());
        let bad = Container {
            id: "u".into(),
            labels: pod::labels("worker", "other"),
            ..Default::default()
        };
        assert!(ensure_owned_containers(&[bad], "worker", Some(&"u1".into())).is_err());
        let good = Container {
            id: "g".into(),
            labels: pod::labels("worker", "u1"),
            ..Default::default()
        };
        let diff = ContainerConfig {
            labels: HashMap::from([(pod::HASH.into(), "d".into())]),
            ..Default::default()
        };
        assert!(!hash_matches(&[&good], &diff));
        assert!(ensure_owned_containers(&[good], "worker", Some(&"u1".into())).is_ok());
        let raw = b"2026-01-01T00:00:00Z stdout P hi\nraw\n";
        assert_eq!(
            format_container_log(raw, false, None, None, None),
            b"hi\nraw\n"
        );
    }

    fn downward_pod(uid: &str) -> Value {
        let mut pod = test_pod(uid, None);
        if let Some(meta) = pod.get_mut("metadata").and_then(Value::as_object_mut) {
            meta.insert("labels".into(), json!({"z": "last", "a": "first"}));
            meta.insert("annotations".into(), json!({"b": "two", "a": "one"}));
        }
        if let Some(spec) = pod.get_mut("spec").and_then(Value::as_object_mut) {
            spec.insert(
                "volumes".into(),
                json!([{"name": "down", "downwardAPI": {"defaultMode": 416, "items": [
                    {"path": "labels", "fieldRef": {"fieldPath": "metadata.labels"}},
                    {"path": "ip", "fieldRef": {"fieldPath": "status.podIP"}, "mode": 384}
                ]}}]),
            );
            if let Some(container) = spec
                .get_mut("containers")
                .and_then(Value::as_array_mut)
                .and_then(|list| list.first_mut())
                .and_then(Value::as_object_mut)
            {
                container.insert(
                    "volumeMounts".into(),
                    json!([{"name": "down", "mountPath": "/down"}]),
                );
            }
        }
        pod
    }

    /// # Panics
    /// Panics when the real sandbox IP is not written before container creation.
    #[tokio::test]
    async fn downward_volume_uses_real_sandbox_ip_before_container_creation() {
        let f = sweep_fixture().await;
        f.state.lock().expect("fake cri state").pod_ip = "10.42.0.77".into();
        let cri = f.runtime.cached_cri().await.expect("cri");
        let base = test_pod("u-down", None);
        let (root, sbx) = make_sbx(&f, &base, "u-down");
        let pod = downward_pod("u-down");
        let ctx = make_ctx(&cri, &f, &pod, "u-down", &root, &sbx);
        let sbx_id = run_sandbox(&cri, &sbx, "youki").await.expect("sandbox");
        let ip = sandbox_ip(&cri, &sbx_id).await.expect("ip");
        assert_eq!(ip, "10.42.0.77");
        refresh_projected_volumes(&ctx, &ip)
            .await
            .expect("refresh volumes");
        let volume = root.join("volumes").join("down");
        assert_eq!(
            std::fs::read_to_string(volume.join("ip")).expect("ip file"),
            "10.42.0.77"
        );
        assert_eq!(
            std::fs::read_to_string(volume.join("labels")).expect("labels file"),
            "a=\"first\"\nz=\"last\"\n"
        );
        assert!(
            f.state
                .lock()
                .expect("fake cri state")
                .containers
                .is_empty(),
            "no container before disk write"
        );
        let (statuses, _) = f
            .runtime
            .reconcile_containers(&ctx, &sbx_id, &ip)
            .await
            .expect("containers");
        assert_eq!(statuses.len(), 1);
        assert_eq!(
            std::fs::read_to_string(volume.join("ip")).expect("ip file"),
            "10.42.0.77"
        );
    }

    /// # Panics
    /// Panics if live fake-CRI sandbox IP, start, or PrepareVolumes regress.
    #[tokio::test]
    async fn cri_helpers_cover_ip_start_and_prepare() {
        let f = sweep_fixture().await;
        let cri = f.runtime.cached_cri().await.expect("cri");
        let p = test_pod("u-cri", None);
        assert_eq!(
            sync(&f, &p, vec![])
                .await
                .expect("sync")
                .at("podIP")
                .as_str(),
            Some("10.42.0.10")
        );
        let (sbx_id, c_id) = {
            let mut gs = f.state.lock().expect("state");
            let sbx_id = gs.sandboxes.first().expect("sbx").id.clone();
            let c_id = gs.containers.first().expect("c").1.id.clone();
            gs.containers.first_mut().expect("cm").1.state =
                ContainerState::ContainerCreated as i32;
            (sbx_id, c_id)
        };
        assert_eq!(sandbox_ip(&cri, &sbx_id).await.expect("ip"), "10.42.0.10");
        let st = start_created_container(
            &cri,
            Some(ContainerStatus {
                id: c_id,
                ..Default::default()
            }),
        )
        .await
        .expect("start");
        assert_eq!(
            st.as_ref().map(|s| s.state),
            Some(ContainerState::ContainerRunning as i32)
        );
        let (root, sbx) = make_sbx(&f, &p, "u-cri");
        let mut bad_p = p;
        if let Some(spec) = bad_p.get_mut("spec").and_then(Value::as_object_mut) {
            spec.insert(
                "volumes".into(),
                json!([{"name": "e", "emptyDir": {"medium": "Bogus"}}]),
            );
        }
        let ctx = make_ctx(&cri, &f, &bad_p, "u-cri", &root, &sbx);
        assert!(
            apply_sandbox_effect(&ctx, &fsm::PodEffect::PrepareVolumes, &mut None)
                .await
                .is_err()
        );
    }

    /// # Panics
    /// Panics if container readiness, reclaim_superseded, or record_seen regress.
    #[tokio::test]
    async fn cri_helpers_cover_ready_reclaim_and_seen() {
        let f = sweep_fixture().await;
        let cri = f.runtime.cached_cri().await.expect("cri");
        let p = test_pod("u-rc", None);
        let (root, sbx) = make_sbx(&f, &p, "u-rc");
        let ctx = make_ctx(&cri, &f, &p, "u-rc", &root, &sbx);
        let run_s = ContainerStatus {
            id: "c-rc".into(),
            state: ContainerState::ContainerRunning as i32,
            ..Default::default()
        };
        let c_spec = p.at("spec").at("containers").get(0).expect("cs");
        assert!(is_container_ready(&run_s, &ctx, c_spec, "10.42.0.10")
            .await
            .expect("rdy"));
        let ex_s = ContainerStatus {
            state: ContainerState::ContainerExited as i32,
            ..run_s.clone()
        };
        assert!(!is_container_ready(&ex_s, &ctx, c_spec, "10.42.0.10")
            .await
            .expect("not rdy"));
        let old = Container {
            id: "c-rc".into(),
            labels: pod::labels("worker", "u-rc"),
            ..Default::default()
        };
        assert!(reclaim_superseded(&cri, &p, &[&old], "c-rc").await.is_ok());
        assert!(reclaim_superseded(&cri, &p, &[&old], "other")
            .await
            .is_err());
        f.runtime.record_seen("u-rc", &run_s);
        assert!(f.runtime.seen.lock().expect("seen").contains("c-rc"));
    }

    /// # Panics
    ///
    /// Panics if `publish_sync_ok`, `publish_sync_err`, or `stop_previous` regress.
    #[tokio::test]
    async fn publish_sync_and_stop_previous_cover_errors() {
        let f = sweep_fixture().await;
        let cri = f.runtime.cached_cri().await.expect("cri");
        let p = test_pod("u-rc", None);
        let no_api = fake_agent_no_api();
        assert!(publish_sync_err(&no_api, &p, "u-rc", &invalid("boom"))
            .await
            .is_err());
        let st = json!({"containerStatuses": [{"containerID": "containerd://c-ok"}]});
        let mut same_p = p.clone();
        if let Some(m) = same_p.as_object_mut() {
            m.insert("status".into(), st.clone());
        }
        let ok_ids = publish_sync_ok(&no_api, &same_p, st).await.expect("ok");
        assert_eq!(ok_ids, HashSet::from(["c-ok".to_owned()]));
        let missing = ContainerStatus {
            id: "missing-stop".into(),
            ..Default::default()
        };
        assert!(stop_previous(&cri, Some(&missing), &p).await.is_err());
    }
}
