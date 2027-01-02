//! Lease-backed leader election and single-active control-loop gating.
//!
//! One `coordination.k8s.io/v1` Lease, `kube-system/h3s-controller-leader`,
//! elects one server to run controllers, scheduler, gateway and maintenance.
//! The API server, observability and local agent remain active on every server.

use h3s_storage::Storage;
use k8s_openapi::{
    api::coordination::v1::{Lease, LeaseSpec},
    apimachinery::pkg::apis::meta::v1::{MicroTime, ObjectMeta},
    chrono::{DateTime, Duration as ChronoDuration, Utc},
};
use kube::{
    api::{Api, PostParams},
    Client,
};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;

const LEADER_ELECTOR_ID: &str = "system:h3s:leader-elector";
const LEASE_NAMESPACE: &str = "kube-system";
const LEASE_NAME: &str = "h3s-controller-leader";
const DEFAULT_LEASE_DURATION: Duration = Duration::from_secs(15);
const DEFAULT_RETRY_INTERVAL: Duration = Duration::from_secs(2);

type SetupError = Box<dyn std::error::Error + Send + Sync>;

/// Election timing knobs. Defaults match Kubernetes-style lease renewal at
/// `lease_duration / 3` and follower retry every two seconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Timing {
    pub(crate) lease_duration: Duration,
    pub(crate) retry_interval: Duration,
}
impl Default for Timing {
    fn default() -> Self {
        Self {
            lease_duration: DEFAULT_LEASE_DURATION,
            retry_interval: DEFAULT_RETRY_INTERVAL,
        }
    }
}
impl Timing {
    fn renew_interval(self) -> Duration {
        self.lease_duration / 3
    }
    fn lease_seconds(self) -> i32 {
        i32::try_from(self.lease_duration.as_secs())
            .unwrap_or(i32::MAX)
            .max(1)
    }
}

/// Everything the server needs to start its leader-gated control plane.
pub(crate) struct LeaderConfig {
    pub(crate) pki: Arc<h3s_certs::ClusterPki>,
    pub(crate) endpoint: String,
    pub(crate) node_name: Option<String>,
    pub(crate) servicelb: bool,
    pub(crate) coredns: bool,
    pub(crate) coredns_image: String,
    pub(crate) traefik: Option<(IpAddr, u16)>,
    pub(crate) store: Arc<dyn Storage>,
    pub(crate) timing: Timing,
}

struct Work {
    elector: Client,
    namespace: Client,
    node_cidrs: Client,
    endpoints: Client,
    deployments: Client,
    daemonsets: Client,
    jobs: Client,
    cronjobs: Client,
    statefulsets: Client,
    replicasets: Client,
    disruption: Client,
    workload_gc: Client,
    scheduler: Client,
    servicelb: Option<Client>,
    coredns: Option<Client>,
    coredns_image: String,
    traefik: Option<(Client, (IpAddr, u16))>,
    ca_pem: String,
    node_name: Option<String>,
    store: Arc<dyn Storage>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ElectionState {
    Follower,
    Candidate,
    Leader,
}

#[derive(Debug)]
struct Election {
    state: ElectionState,
    holder: String,
    timing: Timing,
    last_renew: Option<DateTime<Utc>>,
}

impl Election {
    fn new(holder: String, timing: Timing) -> Self {
        Self {
            state: ElectionState::Follower,
            holder,
            timing,
            last_renew: None,
        }
    }
    fn holder(&self) -> &str {
        &self.holder
    }
    fn timing(&self) -> Timing {
        self.timing
    }
    fn become_candidate(&mut self) {
        self.state = ElectionState::Candidate;
    }
    fn acquired(&mut self, now: DateTime<Utc>) {
        self.state = ElectionState::Leader;
        self.last_renew = Some(now);
    }
    fn renewed(&mut self, now: DateTime<Utc>) {
        self.last_renew = Some(now);
    }
    fn step_down(&mut self) {
        self.state = ElectionState::Follower;
        self.last_renew = None;
    }
    fn overdue(&self, now: DateTime<Utc>) -> bool {
        self.last_renew.is_some_and(|last| {
            now.signed_duration_since(last)
                .to_std()
                .is_ok_and(|elapsed| elapsed >= self.timing.lease_duration)
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RenewOutcome {
    Renewed,
    Lost,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HoldOutcome {
    Lost,
    Shutdown,
}

fn new_holder_with(host: &str, pid: u32, nonce: uuid::Uuid) -> String {
    format!("{host}-{pid}-{nonce}")
}

fn new_holder() -> String {
    let host = hostname::get()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "unknown".to_owned());
    new_holder_with(&host, std::process::id(), uuid::Uuid::new_v4())
}

fn holder_of(lease: &Lease) -> Option<&str> {
    lease
        .spec
        .as_ref()
        .and_then(|spec| spec.holder_identity.as_deref())
}

fn acquirable(lease: &Lease, now: DateTime<Utc>) -> bool {
    let Some(spec) = lease.spec.as_ref() else {
        return true;
    };
    if spec.holder_identity.as_deref().is_none_or(str::is_empty) {
        return true;
    }
    let Some(renew) = spec.renew_time.as_ref() else {
        return true;
    };
    let seconds = spec.lease_duration_seconds.unwrap_or(0);
    if seconds <= 0 {
        return true;
    }
    now.signed_duration_since(renew.0) >= ChronoDuration::seconds(i64::from(seconds))
}

fn acquire_lease(
    previous: Option<&Lease>,
    holder: &str,
    timing: Timing,
    now: DateTime<Utc>,
) -> Lease {
    let mut lease = match previous {
        Some(current) => current.clone(),
        None => Lease {
            metadata: ObjectMeta {
                name: Some(LEASE_NAME.into()),
                namespace: Some(LEASE_NAMESPACE.into()),
                ..Default::default()
            },
            spec: None,
        },
    };
    let spec = lease.spec.get_or_insert_with(LeaseSpec::default);
    let transitions = match previous {
        Some(_) => spec.lease_transitions.unwrap_or(0).saturating_add(1),
        None => 0,
    };
    spec.holder_identity = Some(holder.to_owned());
    spec.lease_duration_seconds = Some(timing.lease_seconds());
    spec.acquire_time = Some(MicroTime(now));
    spec.renew_time = Some(MicroTime(now));
    spec.lease_transitions = Some(transitions);
    lease
}

fn renew_lease(lease: &Lease, holder: &str, timing: Timing, now: DateTime<Utc>) -> Option<Lease> {
    if holder_of(lease) != Some(holder) {
        return None;
    }
    let mut next = lease.clone();
    let spec = next.spec.get_or_insert_with(LeaseSpec::default);
    spec.renew_time = Some(MicroTime(now));
    spec.lease_duration_seconds = Some(timing.lease_seconds());
    Some(next)
}

fn release_lease(lease: &Lease, holder: &str) -> Option<Lease> {
    if holder_of(lease) != Some(holder) {
        return None;
    }
    let mut next = lease.clone();
    if let Some(spec) = next.spec.as_mut() {
        spec.holder_identity = None;
    }
    Some(next)
}

fn stale_lease(error: &kube::Error) -> bool {
    matches!(error, kube::Error::Api(response) if matches!(response.code, 404 | 409))
}

/// Apply one acquire API result to the election state.
///
/// # Errors
/// Returns non-conflict API errors or transport errors.
fn completed_acquire(
    result: Result<Lease, kube::Error>,
    election: &mut Election,
    now: DateTime<Utc>,
) -> Result<bool, kube::Error> {
    match result {
        Ok(_) => {
            election.acquired(now);
            Ok(true)
        }
        Err(error) if stale_lease(&error) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Apply one renew API result to the election state.
///
/// # Errors
/// Returns non-conflict API errors or transport errors.
fn completed_renew(
    result: Result<Lease, kube::Error>,
    election: &mut Election,
    now: DateTime<Utc>,
) -> Result<RenewOutcome, kube::Error> {
    match result {
        Ok(_) => {
            election.renewed(now);
            Ok(RenewOutcome::Renewed)
        }
        Err(error) if stale_lease(&error) => Ok(RenewOutcome::Lost),
        Err(error) => Err(error),
    }
}

/// Map a lease release API result, treating stale conflicts as already released.
///
/// # Errors
/// Returns non-conflict API errors or transport errors.
fn completed_release(result: Result<Lease, kube::Error>) -> Result<(), kube::Error> {
    match result {
        Ok(_) => Ok(()),
        Err(error) if stale_lease(&error) => Ok(()),
        Err(error) => Err(error),
    }
}

/// Attempt one CAS acquire or create of the leader Lease.
///
/// # Errors
/// Returns non-conflict API errors or transport errors.
async fn try_acquire(
    client: &Client,
    election: &mut Election,
    now: DateTime<Utc>,
) -> Result<bool, kube::Error> {
    let api = Api::<Lease>::namespaced(client.clone(), LEASE_NAMESPACE);
    let current = api.get_opt(LEASE_NAME).await?;
    if current
        .as_ref()
        .is_some_and(|lease| !acquirable(lease, now))
    {
        return Ok(false);
    }
    let next = acquire_lease(current.as_ref(), election.holder(), election.timing(), now);
    let result = match current {
        Some(_) => api.replace(LEASE_NAME, &PostParams::default(), &next).await,
        None => api.create(&PostParams::default(), &next).await,
    };
    completed_acquire(result, election, now)
}

/// Attempt one CAS renewal of the leader Lease.
///
/// # Errors
/// Returns non-conflict API errors or transport errors.
async fn try_renew(
    client: &Client,
    election: &mut Election,
    now: DateTime<Utc>,
) -> Result<RenewOutcome, kube::Error> {
    let api = Api::<Lease>::namespaced(client.clone(), LEASE_NAMESPACE);
    let current = api.get_opt(LEASE_NAME).await?;
    let Some(next) = current
        .as_ref()
        .and_then(|lease| renew_lease(lease, election.holder(), election.timing(), now))
    else {
        return Ok(RenewOutcome::Lost);
    };
    let result = api.replace(LEASE_NAME, &PostParams::default(), &next).await;
    completed_renew(result, election, now)
}

/// Release the leader Lease when this process is its current holder.
///
/// # Errors
/// Returns non-conflict API errors or transport errors.
async fn release_once(client: &Client, holder: &str) -> Result<(), kube::Error> {
    let api = Api::<Lease>::namespaced(client.clone(), LEASE_NAMESPACE);
    let current = api.get_opt(LEASE_NAME).await?;
    let Some(next) = current
        .as_ref()
        .and_then(|lease| release_lease(lease, holder))
    else {
        return Ok(());
    };
    let result = api.replace(LEASE_NAME, &PostParams::default(), &next).await;
    completed_release(result)
}

async fn release_on_shutdown(client: &Client, holder: &str) {
    if let Err(error) = release_once(client, holder).await {
        tracing::warn!(%error, "leader election release failed");
    }
}

async fn wait_for_leadership(
    client: &Client,
    election: &mut Election,
    shutdown: &CancellationToken,
) -> bool {
    loop {
        election.become_candidate();
        let now = Utc::now();
        match try_acquire(client, election, now).await {
            Ok(true) => return true,
            Ok(false) => {}
            Err(error) => tracing::warn!(%error, "leader election acquire failed"),
        }
        tokio::select! {
            _ = shutdown.cancelled() => return false,
            _ = tokio::time::sleep(election.timing().retry_interval) => {}
        }
    }
}

async fn hold_leadership(
    client: &Client,
    election: &mut Election,
    shutdown: &CancellationToken,
) -> HoldOutcome {
    loop {
        let wait = election.timing().renew_interval();
        tokio::select! {
            _ = shutdown.cancelled() => return HoldOutcome::Shutdown,
            _ = tokio::time::sleep(wait) => {}
        }
        let now = Utc::now();
        match try_renew(client, election, now).await {
            Ok(RenewOutcome::Renewed) => {}
            Ok(RenewOutcome::Lost) => return HoldOutcome::Lost,
            Err(error) => {
                tracing::warn!(%error, "leader election renew failed");
                if election.overdue(Utc::now()) {
                    return HoldOutcome::Lost;
                }
            }
        }
    }
}

async fn run_election<F>(
    client: Client,
    timing: Timing,
    holder: String,
    shutdown: CancellationToken,
    mut spawn_leader: F,
) where
    F: FnMut(CancellationToken) -> JoinSet<()>,
{
    let mut election = Election::new(holder, timing);
    while wait_for_leadership(&client, &mut election, &shutdown).await {
        let cancel = CancellationToken::new();
        let mut children = spawn_leader(cancel.clone());
        let outcome = hold_leadership(&client, &mut election, &shutdown).await;
        cancel.cancel();
        children.abort_all();
        while children.join_next().await.is_some() {}
        match outcome {
            HoldOutcome::Shutdown => {
                election.step_down();
                let holder = election.holder().to_owned();
                release_on_shutdown(&client, &holder).await;
                return;
            }
            HoldOutcome::Lost => {
                election.step_down();
                tracing::warn!("h3s leader lease lost; stepping down");
            }
        }
    }
}

struct CoreClients {
    elector: Client,
    namespace: Client,
    node_cidrs: Client,
    endpoints: Client,
}

struct WorkClients {
    deployments: Client,
    daemonsets: Client,
    jobs: Client,
    cronjobs: Client,
    statefulsets: Client,
    replicasets: Client,
    disruption: Client,
    workload_gc: Client,
    scheduler: Client,
}

struct OptionalClients {
    servicelb: Option<Client>,
    coredns: Option<Client>,
    traefik: Option<(Client, (IpAddr, u16))>,
}

/// Build the always-on leader clients.
///
/// # Errors
/// Returns client construction or kubeconfig errors.
async fn core_clients(config: &LeaderConfig) -> Result<CoreClients, SetupError> {
    Ok(CoreClients {
        elector: crate::kubeconfig::client_for(&config.pki, &config.endpoint, LEADER_ELECTOR_ID)
            .await?,
        namespace: crate::kubeconfig::client_for(
            &config.pki,
            &config.endpoint,
            h3s_controllers::NAMESPACE_CONTROLLER_ID,
        )
        .await?,
        node_cidrs: crate::kubeconfig::client_for(
            &config.pki,
            &config.endpoint,
            h3s_controllers::NODE_CIDR_CONTROLLER_ID,
        )
        .await?,
        endpoints: crate::kubeconfig::client_for(
            &config.pki,
            &config.endpoint,
            h3s_controllers::ENDPOINT_CONTROLLER_ID,
        )
        .await?,
    })
}

/// Build Deployment, DaemonSet, Job, and CronJob leader clients.
///
/// # Errors
/// Returns client construction or kubeconfig errors.
async fn app_clients(
    config: &LeaderConfig,
) -> Result<(Client, Client, Client, Client), SetupError> {
    let deployments = crate::kubeconfig::client_for(
        &config.pki,
        &config.endpoint,
        h3s_controllers::DEPLOYMENT_CONTROLLER_ID,
    )
    .await?;
    let daemonsets = crate::kubeconfig::client_for(
        &config.pki,
        &config.endpoint,
        h3s_controllers::DAEMONSET_CONTROLLER_ID,
    )
    .await?;
    let jobs = crate::kubeconfig::client_for(
        &config.pki,
        &config.endpoint,
        h3s_controllers::JOB_CONTROLLER_ID,
    )
    .await?;
    let cronjobs = crate::kubeconfig::client_for(
        &config.pki,
        &config.endpoint,
        h3s_controllers::CRONJOB_CONTROLLER_ID,
    )
    .await?;
    Ok((deployments, daemonsets, jobs, cronjobs))
}

/// Build the StatefulSet and ReplicaSet leader clients.
///
/// # Errors
/// Returns client construction or kubeconfig errors.
async fn set_clients(config: &LeaderConfig) -> Result<(Client, Client), SetupError> {
    let statefulsets = crate::kubeconfig::client_for(
        &config.pki,
        &config.endpoint,
        h3s_controllers::STATEFULSET_CONTROLLER_ID,
    )
    .await?;
    let replicasets = crate::kubeconfig::client_for(
        &config.pki,
        &config.endpoint,
        h3s_controllers::REPLICASET_CONTROLLER_ID,
    )
    .await?;
    Ok((statefulsets, replicasets))
}

/// Build the workload and scheduler leader clients.
///
/// # Errors
/// Returns client construction or kubeconfig errors.
async fn work_clients(config: &LeaderConfig) -> Result<WorkClients, SetupError> {
    let (deployments, daemonsets, jobs, cronjobs) = app_clients(config).await?;
    let (statefulsets, replicasets) = set_clients(config).await?;
    let disruption = crate::kubeconfig::client_for(
        &config.pki,
        &config.endpoint,
        h3s_controllers::DISRUPTION_CONTROLLER_ID,
    )
    .await?;
    let workload_gc = crate::kubeconfig::client_for(
        &config.pki,
        &config.endpoint,
        h3s_controllers::WORKLOAD_GC_ID,
    )
    .await?;
    let scheduler =
        crate::kubeconfig::client_for(&config.pki, &config.endpoint, h3s_scheduler::SCHEDULER_ID)
            .await?;
    Ok(WorkClients {
        deployments,
        daemonsets,
        jobs,
        cronjobs,
        statefulsets,
        replicasets,
        disruption,
        workload_gc,
        scheduler,
    })
}

/// Build the enabled add-on leader clients.
///
/// # Errors
/// Returns client construction or kubeconfig errors.
/// # Errors
/// Returns client construction or kubeconfig errors.
async fn optional_client(
    config: &LeaderConfig,
    enabled: bool,
    identity: &str,
) -> Result<Option<Client>, SetupError> {
    if !enabled {
        return Ok(None);
    }
    Ok(Some(
        crate::kubeconfig::client_for(&config.pki, &config.endpoint, identity).await?,
    ))
}

/// # Errors
/// Returns client construction or kubeconfig errors.
async fn traefik_client(
    config: &LeaderConfig,
) -> Result<Option<(Client, (IpAddr, u16))>, SetupError> {
    let Some(bind) = config.traefik else {
        return Ok(None);
    };
    let client = crate::kubeconfig::client_for(
        &config.pki,
        &config.endpoint,
        h3s_controllers::TRAEFIK_CONTROLLER_ID,
    )
    .await?;
    Ok(Some((client, bind)))
}

/// # Errors
/// Returns client construction or kubeconfig errors.
async fn optional_clients(config: &LeaderConfig) -> Result<OptionalClients, SetupError> {
    let servicelb = optional_client(
        config,
        config.servicelb,
        h3s_controllers::SERVICELB_CONTROLLER_ID,
    )
    .await?;
    let coredns =
        optional_client(config, config.coredns, h3s_controllers::COREDNS_ADDON_ID).await?;
    let traefik = traefik_client(config).await?;
    Ok(OptionalClients {
        servicelb,
        coredns,
        traefik,
    })
}

/// Build the controller clients and shared state owned by the leader task.
///
/// # Errors
/// Returns client construction or kubeconfig errors.
async fn prepare(config: &LeaderConfig) -> Result<Work, SetupError> {
    let core = core_clients(config).await?;
    let work = work_clients(config).await?;
    let optional = optional_clients(config).await?;
    Ok(Work {
        elector: core.elector,
        namespace: core.namespace,
        node_cidrs: core.node_cidrs,
        endpoints: core.endpoints,
        deployments: work.deployments,
        daemonsets: work.daemonsets,
        jobs: work.jobs,
        cronjobs: work.cronjobs,
        statefulsets: work.statefulsets,
        replicasets: work.replicasets,
        disruption: work.disruption,
        workload_gc: work.workload_gc,
        scheduler: work.scheduler,
        servicelb: optional.servicelb,
        coredns: optional.coredns,
        coredns_image: config.coredns_image.clone(),
        traefik: optional.traefik,
        ca_pem: config.pki.ca_pem().to_owned(),
        node_name: config.node_name.clone(),
        store: Arc::clone(&config.store),
    })
}

/// Run the scheduler and preserve its SIGUSR1 supervisor restart.
///
/// # Errors
/// Returns scheduler API errors.
async fn run_scheduler(client: Client) -> Result<(), h3s_scheduler::Error> {
    #[cfg(unix)]
    {
        let Ok(mut usr1) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined1())
        else {
            return h3s_scheduler::run(client).await;
        };
        tokio::select! {
            result = h3s_scheduler::run(client) => result,
            _ = usr1.recv() => {
                tracing::warn!("h3s scheduler received SIGUSR1; stopping for supervisor restart");
                Ok(())
            }
        }
    }
    #[cfg(not(unix))]
    {
        h3s_scheduler::run(client).await
    }
}

/// Bind the leader-only Traefik gateway listener and serve it.
///
/// # Errors
/// Returns a bind, address or controller error string.
async fn run_traefik_gateway(client: Client, bind: (IpAddr, u16)) -> Result<(), String> {
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|error| format!("gateway bind {}: {error}", std::net::SocketAddr::from(bind)))?;
    let local = listener
        .local_addr()
        .map_err(|error| format!("gateway address: {error}"))?;
    tracing::info!(gateway = %format!("http://{local}"), "h3s traefik listening");
    h3s_controllers::run_traefik(client, listener)
        .await
        .map_err(|error| error.to_string())
}

async fn supervise<F, Fut, E>(name: &'static str, cancel: CancellationToken, mut start: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<(), E>>,
    E: std::fmt::Display,
{
    let mut delay = 1;
    loop {
        let started = tokio::time::Instant::now();
        let result = tokio::select! {
            _ = cancel.cancelled() => return,
            result = start() => result,
        };
        if started.elapsed() > std::time::Duration::from_secs(60) {
            delay = 1;
        }
        crate::SUPERVISOR_RESTARTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        match result {
            Ok(()) => tracing::warn!("h3s {name} stopped; restarting in {delay}s"),
            Err(error) => tracing::warn!("h3s {name}: {error}; restarting in {delay}s"),
        }
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(std::time::Duration::from_secs(delay)) => {}
        }
        delay = (delay * 2).min(30);
    }
}

/// Spawn the workload controller children for one leadership term.
fn spawn_app_children(children: &mut JoinSet<()>, work: &Work, cancel: &CancellationToken) {
    let client = work.deployments.clone();
    let token = cancel.clone();
    children.spawn(supervise("deployment controller", token, move || {
        h3s_controllers::run_deployment_controller(client.clone())
    }));
    let client = work.daemonsets.clone();
    let token = cancel.clone();
    children.spawn(supervise("daemonset controller", token, move || {
        h3s_controllers::run_daemonset_controller(client.clone())
    }));
    let client = work.jobs.clone();
    let token = cancel.clone();
    children.spawn(supervise("job controller", token, move || {
        h3s_controllers::run_job_controller(client.clone())
    }));
    let client = work.cronjobs.clone();
    let token = cancel.clone();
    children.spawn(supervise("cronjob controller", token, move || {
        h3s_controllers::run_cronjob_controller(client.clone())
    }));
    let client = work.statefulsets.clone();
    let token = cancel.clone();
    children.spawn(supervise("statefulset controller", token, move || {
        h3s_controllers::run_statefulset_controller(client.clone())
    }));
    let client = work.replicasets.clone();
    let token = cancel.clone();
    children.spawn(supervise("replicaset controller", token, move || {
        h3s_controllers::run_replicaset_controller(client.clone())
    }));
    spawn_disruption_child(children, work, cancel);
}

fn spawn_disruption_child(children: &mut JoinSet<()>, work: &Work, cancel: &CancellationToken) {
    let client = work.disruption.clone();
    let token = cancel.clone();
    children.spawn(supervise("disruption controller", token, move || {
        h3s_controllers::run_disruption_controller(client.clone())
    }));
}

/// Spawn the core controller children for one leadership term.
fn spawn_core_children(children: &mut JoinSet<()>, work: &Work, cancel: &CancellationToken) {
    let client = work.namespace.clone();
    let ca_pem = work.ca_pem.clone();
    let token = cancel.clone();
    children.spawn(supervise("namespace controller", token, move || {
        h3s_controllers::run_namespace_controller(client.clone(), ca_pem.clone())
    }));
    let client = work.node_cidrs.clone();
    let token = cancel.clone();
    children.spawn(supervise("node CIDR controller", token, move || {
        h3s_controllers::run_node_cidr_controller(client.clone())
    }));
    let client = work.endpoints.clone();
    let token = cancel.clone();
    children.spawn(supervise("endpoint controller", token, move || {
        h3s_controllers::run_endpoint_controller(client.clone())
    }));
    spawn_app_children(children, work, cancel);
    let client = work.workload_gc.clone();
    let token = cancel.clone();
    children.spawn(supervise("workload gc", token, move || {
        h3s_controllers::run_workload_gc(client.clone())
    }));
}

/// Spawn the enabled add-on children for one leadership term.
fn spawn_addon_children(children: &mut JoinSet<()>, work: &Work, cancel: &CancellationToken) {
    if let Some(client) = work.servicelb.clone() {
        let node_name = work.node_name.clone();
        let token = cancel.clone();
        children.spawn(supervise("servicelb", token, move || {
            h3s_controllers::run_servicelb(client.clone(), node_name.clone())
        }));
    }
    if let Some(client) = work.coredns.clone() {
        let token = cancel.clone();
        let image = work.coredns_image.clone();
        children.spawn(supervise("coredns", token, move || {
            let client = client.clone();
            let image = image.clone();
            async move { h3s_controllers::run_coredns_addon(client, &image).await }
        }));
    }
    if let Some((client, bind)) = work.traefik.clone() {
        let token = cancel.clone();
        children.spawn(supervise("traefik", token, move || {
            run_traefik_gateway(client.clone(), bind)
        }));
    }
}

/// Spawn the scheduler and maintenance children for one leadership term.
fn spawn_runtime_children(
    children: &mut JoinSet<()>,
    work: &Arc<Work>,
    cancel: &CancellationToken,
) {
    let client = work.scheduler.clone();
    let token = cancel.clone();
    children.spawn(supervise("scheduler", token, move || {
        run_scheduler(client.clone())
    }));
    let store = Arc::clone(&work.store);
    let token = cancel.clone();
    children.spawn(async move {
        tokio::select! {
            _ = token.cancelled() => {}
            _ = crate::maintain_forever(store, crate::GC_WINDOW, crate::GC_INTERVAL) => {}
        }
    });
}

/// Spawn every leader-only child for one leadership term.
fn spawn_children(work: &Arc<Work>, cancel: &CancellationToken) -> JoinSet<()> {
    let mut children = JoinSet::new();
    spawn_core_children(&mut children, work, cancel);
    spawn_addon_children(&mut children, work, cancel);
    spawn_runtime_children(&mut children, work, cancel);
    children
}

async fn run_leader(config: LeaderConfig, shutdown: CancellationToken) {
    let timing = config.timing;
    let work = match prepare(&config).await {
        Ok(work) => Arc::new(work),
        Err(error) => {
            tracing::error!(%error, "h3s leader election setup failed");
            return;
        }
    };
    let client = work.elector.clone();
    let holder = new_holder();
    run_election(client, timing, holder, shutdown, move |cancel| {
        spawn_children(&work, &cancel)
    })
    .await;
}

/// Start the leader election loop and its single-active children.
pub(crate) async fn run(config: LeaderConfig, shutdown: CancellationToken) {
    run_leader(config, shutdown).await;
}

/// Translate SIGINT or SIGTERM into the shared shutdown token.
pub(crate) async fn watch_shutdown(shutdown: CancellationToken) {
    #[cfg(unix)]
    {
        let mut terminate =
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(signal) => signal,
                Err(error) => {
                    tracing::warn!(%error, "leader election cannot listen for SIGTERM");
                    shutdown.cancelled().await;
                    return;
                }
            };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await.ok();
    }
    shutdown.cancel();
}

/// Keep the API server alive until shutdown, then wait for leader release.
pub(crate) async fn server_shutdown(shutdown: CancellationToken, leader: JoinHandle<()>) {
    shutdown.cancelled().await;
    if let Err(error) = leader.await {
        tracing::warn!(%error, "leader task join failed during shutdown");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use k8s_openapi::{
        api::coordination::v1::LeaseSpec, apimachinery::pkg::apis::meta::v1::MicroTime,
    };
    use kube::core::ErrorResponse;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use tokio::time::timeout;

    fn utc(seconds: i64) -> DateTime<Utc> {
        DateTime::<Utc>::UNIX_EPOCH + ChronoDuration::seconds(seconds)
    }

    fn lease_with(
        holder: Option<&str>,
        renew: Option<i64>,
        duration: Option<i32>,
        transitions: i32,
    ) -> Lease {
        Lease {
            metadata: ObjectMeta {
                name: Some(LEASE_NAME.into()),
                namespace: Some(LEASE_NAMESPACE.into()),
                resource_version: Some("7".into()),
                ..Default::default()
            },
            spec: Some(LeaseSpec {
                holder_identity: holder.map(str::to_owned),
                renew_time: renew.map(|seconds| MicroTime(utc(seconds))),
                lease_duration_seconds: duration,
                lease_transitions: Some(transitions),
                ..Default::default()
            }),
        }
    }

    fn api_error(code: u16) -> kube::Error {
        kube::Error::Api(ErrorResponse {
            status: "Failure".into(),
            message: "test failure".into(),
            reason: "Conflict".into(),
            code,
        })
    }

    fn timing(millis: u64, retry_millis: u64) -> Timing {
        Timing {
            lease_duration: Duration::from_millis(millis),
            retry_interval: Duration::from_millis(retry_millis),
        }
    }

    fn fast_timing() -> Timing {
        Timing {
            lease_duration: Duration::from_secs(1),
            retry_interval: Duration::from_millis(50),
        }
    }

    /// # Panics
    /// Panics when holder identity generation violates uniqueness or PID shape.
    #[test]
    fn holder_identity_is_unique_and_carries_process_nonce() {
        let first = new_holder_with("node", 42, uuid::Uuid::new_v4());
        let second = new_holder_with("node", 42, uuid::Uuid::new_v4());
        assert_ne!(
            first, second,
            "holder identity must differ per process start"
        );
        assert!(first.starts_with("node-42-"), "{first}");
        let live = new_holder();
        assert!(
            live.contains(&format!("-{}-", std::process::id())),
            "{live}"
        );
    }

    /// # Panics
    /// Panics when state transitions or overdue boundaries differ from policy.
    #[test]
    fn state_machine_follows_follower_candidate_leader_and_step_down() {
        let mut election = Election::new("holder".into(), Timing::default());
        assert_eq!(election.state, ElectionState::Follower, "starts follower");
        election.become_candidate();
        assert_eq!(election.state, ElectionState::Candidate, "candidate next");
        election.acquired(utc(10));
        assert_eq!(election.state, ElectionState::Leader, "acquired is leader");
        election.renewed(utc(12));
        assert!(!election.overdue(utc(13)), "renew resets the deadline");
        election.step_down();
        assert_eq!(election.state, ElectionState::Follower, "step down");
        assert!(
            !election.overdue(utc(100)),
            "follower has no renewal deadline"
        );
    }

    /// # Panics
    /// Panics when overdue boundaries differ from the configured lease duration.
    #[test]
    fn overdue_requires_leader_term_past_lease_duration() {
        let mut election = Election::new("holder".into(), timing(1_000, 100));
        election.acquired(utc(0));
        assert!(!election.overdue(utc(0)), "at acquisition not overdue");
        let before = utc(0) + ChronoDuration::milliseconds(999);
        assert!(!election.overdue(before), "before lease duration");
        let at_expiry = utc(0) + ChronoDuration::milliseconds(1_000);
        assert!(election.overdue(at_expiry), "lease duration elapsed");
        election.renewed(at_expiry);
        assert!(!election.overdue(at_expiry), "renewed lease is fresh");
    }

    /// # Panics
    /// Panics when lease expiry or empty-holder takeover boundaries change.
    #[test]
    fn lease_expiry_drives_takeover_boundary() {
        let now = utc(100);
        let live = lease_with(Some("other"), Some(85), Some(15), 0);
        assert!(
            !acquirable(&live, now - ChronoDuration::milliseconds(1)),
            "not yet expired"
        );
        assert!(acquirable(&live, now), "expires at renewTime + duration");
        for lease in [
            lease_with(Some("other"), None, Some(15), 0),
            lease_with(Some("other"), Some(99), Some(0), 0),
            lease_with(Some("other"), Some(99), Some(-1), 0),
            lease_with(Some(""), Some(99), Some(15), 0),
            lease_with(None, Some(99), Some(15), 0),
            Lease::default(),
        ] {
            assert!(
                acquirable(&lease, utc(100)),
                "missing or empty holder is free"
            );
        }
    }

    /// # Panics
    /// Panics when a fresh acquire Lease misses identity, metadata or times.
    #[test]
    fn acquire_creates_fresh_lease_fields() {
        let now = utc(50);
        let fresh = acquire_lease(None, "holder-a", Timing::default(), now);
        assert_eq!(
            fresh.metadata.name.as_deref(),
            Some(LEASE_NAME),
            "lease name"
        );
        assert_eq!(
            fresh.metadata.namespace.as_deref(),
            Some(LEASE_NAMESPACE),
            "lease namespace"
        );
        let spec = fresh.spec.as_ref();
        assert_eq!(
            spec.map(|s| s.holder_identity.as_deref()),
            Some(Some("holder-a")),
            "holder"
        );
        assert_eq!(
            spec.and_then(|s| s.lease_transitions),
            Some(0),
            "fresh transitions"
        );
        assert_eq!(
            spec.and_then(|s| s.lease_duration_seconds),
            Some(15),
            "duration"
        );
        assert_eq!(
            spec.and_then(|s| s.acquire_time.as_ref().map(|t| t.0)),
            Some(now),
            "acquire time"
        );
        assert_eq!(
            spec.and_then(|s| s.renew_time.as_ref().map(|t| t.0)),
            Some(now),
            "renew time"
        );
    }

    /// # Panics
    /// Panics when takeover does not increment transitions or preserve CAS version.
    #[test]
    fn acquire_takeover_increments_transitions_and_times() {
        let now = utc(50);
        let old = lease_with(Some("holder-old"), Some(0), Some(15), 3);
        let takeover = acquire_lease(Some(&old), "holder-b", Timing::default(), now);
        let spec = takeover.spec.as_ref();
        assert_eq!(
            spec.map(|s| s.holder_identity.as_deref()),
            Some(Some("holder-b")),
            "new holder"
        );
        assert_eq!(
            spec.and_then(|s| s.lease_transitions),
            Some(4),
            "transitions increment"
        );
        assert_eq!(
            spec.and_then(|s| s.acquire_time.as_ref().map(|t| t.0)),
            Some(now),
            "acquire time"
        );
        assert_eq!(
            spec.and_then(|s| s.renew_time.as_ref().map(|t| t.0)),
            Some(now),
            "renew time"
        );
        assert_eq!(
            takeover.metadata.resource_version.as_deref(),
            Some("7"),
            "keeps CAS version"
        );
    }

    /// # Panics
    /// Panics when renewal or release admits a foreign holder or loses owned fields.
    #[test]
    fn renew_and_release_require_current_holder() {
        let old = lease_with(Some("holder"), Some(10), Some(15), 2);
        let renewed = renew_lease(&old, "holder", Timing::default(), utc(20));
        assert!(renewed.is_some(), "holder can renew");
        if let Some(renewed) = renewed {
            let spec = renewed.spec.as_ref();
            assert_eq!(
                spec.and_then(|s| s.renew_time.as_ref().map(|t| t.0)),
                Some(utc(20)),
                "renew time"
            );
            assert_eq!(
                spec.and_then(|s| s.lease_transitions),
                Some(2),
                "renew keeps transitions"
            );
            assert_eq!(
                spec.map(|s| s.acquire_time.is_some()),
                Some(false),
                "acquire omitted on old lease"
            );
        }
        assert!(
            renew_lease(&old, "other", Timing::default(), utc(20)).is_none(),
            "foreign renew denied"
        );
        let released = release_lease(&old, "holder");
        assert!(released.is_some(), "holder can release");
        if let Some(released) = released {
            assert_eq!(holder_of(&released), None, "release clears holder");
        }
        assert!(
            release_lease(&old, "other").is_none(),
            "foreign release denied"
        );
    }

    /// # Panics
    /// Panics when stale-lease API error classification changes.
    #[test]
    fn stale_lease_errors_cover_missing_conflict_and_other_failures() {
        assert!(stale_lease(&api_error(404)), "404 is stale");
        assert!(stale_lease(&api_error(409)), "409 is stale");
        assert!(!stale_lease(&api_error(500)), "500 is not stale");
        assert!(!stale_lease(&api_error(400)), "400 is not stale");
        assert!(
            !stale_lease(&kube::Error::LinesCodecMaxLineLengthExceeded),
            "non-api is not stale"
        );
    }

    /// # Panics
    /// Panics when acquire completion mishandles success, contention or errors.
    #[test]
    fn completed_acquire_maps_success_contention_and_errors() {
        let mut election = Election::new("holder".into(), Timing::default());
        election.become_candidate();
        let now = utc(30);
        let won = completed_acquire(Ok(Lease::default()), &mut election, now);
        assert!(
            won.as_ref().is_ok_and(|won| *won),
            "acquire success: {won:?}"
        );
        assert_eq!(
            election.state,
            ElectionState::Leader,
            "acquired becomes leader"
        );
        election.step_down();
        election.become_candidate();
        let contended = completed_acquire(Err(api_error(409)), &mut election, now);
        assert!(
            contended.as_ref().is_ok_and(|won| !*won),
            "acquire contention: {contended:?}"
        );
        assert_eq!(
            election.state,
            ElectionState::Candidate,
            "contention stays candidate"
        );
        let server_error = completed_acquire(Err(api_error(500)), &mut election, now);
        assert!(
            server_error.is_err(),
            "other acquire error: {server_error:?}"
        );
        let transport = completed_acquire(
            Err(kube::Error::LinesCodecMaxLineLengthExceeded),
            &mut election,
            now,
        );
        assert!(transport.is_err(), "non-api acquire error: {transport:?}");
    }

    /// # Panics
    /// Panics when renew completion mishandles success, loss or errors.
    #[test]
    fn completed_renew_maps_success_conflict_and_errors() {
        let mut election = Election::new("holder".into(), Timing::default());
        election.acquired(utc(30));
        let renewed = completed_renew(Ok(Lease::default()), &mut election, utc(40));
        assert!(
            renewed
                .as_ref()
                .is_ok_and(|outcome| *outcome == RenewOutcome::Renewed),
            "renew success: {renewed:?}"
        );
        let lost = completed_renew(Err(api_error(409)), &mut election, utc(40));
        assert!(
            lost.as_ref()
                .is_ok_and(|outcome| *outcome == RenewOutcome::Lost),
            "renew conflict: {lost:?}"
        );
        let missing = completed_renew(Err(api_error(404)), &mut election, utc(40));
        assert!(
            missing
                .as_ref()
                .is_ok_and(|outcome| *outcome == RenewOutcome::Lost),
            "renew missing lease: {missing:?}"
        );
        let server_error = completed_renew(Err(api_error(500)), &mut election, utc(40));
        assert!(server_error.is_err(), "renew other error: {server_error:?}");
        let transport = completed_renew(
            Err(kube::Error::LinesCodecMaxLineLengthExceeded),
            &mut election,
            utc(40),
        );
        assert!(transport.is_err(), "renew non-api error: {transport:?}");
    }

    /// # Panics
    /// Panics when release completion mishandles conflicts or errors.
    #[test]
    fn completed_release_maps_success_conflict_and_errors() {
        assert!(
            completed_release(Ok(Lease::default())).is_ok(),
            "release success"
        );
        assert!(
            completed_release(Err(api_error(404))).is_ok(),
            "release missing lease"
        );
        assert!(
            completed_release(Err(api_error(409))).is_ok(),
            "release conflict"
        );
        let server_error = completed_release(Err(api_error(500)));
        assert!(
            server_error.is_err(),
            "release other error: {server_error:?}"
        );
        let transport = completed_release(Err(kube::Error::LinesCodecMaxLineLengthExceeded));
        assert!(transport.is_err(), "release non-api error: {transport:?}");
    }

    async fn closed_port_client(pki: &h3s_certs::ClusterPki) -> Option<Client> {
        let config = pki.kubeconfig("https://127.0.0.1:1", pki.admin()).ok()?;
        h3s_controllers::client_from_kubeconfig(&config).await.ok()
    }

    /// # Panics
    /// Panics when renewed leadership outlives a failing renew past the lease duration.
    #[tokio::test]
    async fn renew_failure_past_lease_duration_steps_down() {
        let dir = tempfile::tempdir();
        assert!(dir.is_ok(), "tempdir: {:?}", dir.as_ref().err());
        let Ok(dir) = dir else {
            return;
        };
        let pki =
            h3s_certs::ClusterPki::open_or_create(&dir.path().join("tls"), &["localhost".into()]);
        assert!(pki.is_ok(), "pki: {:?}", pki.as_ref().err());
        let Ok(pki) = pki else {
            return;
        };
        let Some(client) = closed_port_client(&pki).await else {
            return;
        };
        let mut election = Election::new("holder".into(), timing(120, 20));
        election.acquired(Utc::now());
        let shutdown = CancellationToken::new();
        let started = tokio::time::Instant::now();
        let outcome = timeout(
            Duration::from_secs(2),
            hold_leadership(&client, &mut election, &shutdown),
        )
        .await;
        assert!(
            matches!(outcome, Ok(HoldOutcome::Lost)),
            "renew failure must lose: {outcome:?}"
        );
        assert!(
            started.elapsed() >= Duration::from_millis(100),
            "stayed leader until lease duration"
        );
        release_on_shutdown(&client, "holder").await;
    }

    /// # Panics
    /// Panics when cancelled supervision restarts its child or fails to stop.
    #[tokio::test]
    async fn supervise_stops_on_cancel_without_restarting_or_counting() {
        let cancel = CancellationToken::new();
        let starts = Arc::new(AtomicU64::new(0));
        let observed = Arc::clone(&starts);
        let started = Arc::new(AtomicBool::new(false));
        let ready = Arc::clone(&started);
        let handle = tokio::spawn(supervise("test child", cancel.clone(), move || {
            let observed = Arc::clone(&observed);
            let ready = Arc::clone(&ready);
            async move {
                observed.fetch_add(1, Ordering::Relaxed);
                ready.store(true, Ordering::Relaxed);
                std::future::pending::<Result<(), &str>>().await
            }
        }));
        let deadline = timeout(Duration::from_secs(2), async {
            while !started.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(deadline.is_ok(), "supervised child did not start");
        cancel.cancel();
        let joined = timeout(Duration::from_secs(2), handle).await;
        assert!(
            matches!(joined, Ok(Ok(()))),
            "supervised child must stop on cancel: {joined:?}"
        );
        assert_eq!(starts.load(Ordering::Relaxed), 1, "child started once");
    }

    /// # Panics
    /// Panics when failed children are not restarted with a counted restart.
    #[tokio::test]
    async fn supervise_restarts_errors_with_backoff() {
        let restarts_before = crate::SUPERVISOR_RESTARTS.load(Ordering::Relaxed);
        let cancel = CancellationToken::new();
        let starts = Arc::new(AtomicU64::new(0));
        let observed = Arc::clone(&starts);
        let first = Arc::new(AtomicBool::new(false));
        let ready = Arc::clone(&first);
        let handle = tokio::spawn(supervise("test failing child", cancel.clone(), move || {
            let observed = Arc::clone(&observed);
            let ready = Arc::clone(&ready);
            async move {
                let attempt = observed.fetch_add(1, Ordering::Relaxed);
                if attempt == 0 {
                    ready.store(true, Ordering::Relaxed);
                    return Err("stopped");
                }
                std::future::pending::<Result<(), &str>>().await
            }
        }));
        let timeout_result = timeout(Duration::from_secs(3), async {
            while !first.load(Ordering::Relaxed) || starts.load(Ordering::Relaxed) < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(timeout_result.is_ok(), "supervised child did not restart");
        cancel.cancel();
        let joined = timeout(Duration::from_secs(2), handle).await;
        assert!(
            matches!(joined, Ok(Ok(()))),
            "supervised child must stop after cancel: {joined:?}"
        );
        assert!(
            crate::SUPERVISOR_RESTARTS.load(Ordering::Relaxed) > restarts_before,
            "supervisor counted the restart"
        );
    }

    fn start_gaps(starts: &[tokio::time::Instant]) -> Vec<u64> {
        starts
            .iter()
            .zip(starts.iter().skip(1))
            .map(|(earlier, later)| later.duration_since(*earlier).as_secs())
            .collect()
    }

    /// # Panics
    /// Panics when supervision backoff does not double and cap at 30s.
    #[tokio::test(start_paused = true)]
    async fn supervise_backoff_doubles_to_thirty_second_cap() {
        let cancel = CancellationToken::new();
        let starts = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let observed = Arc::clone(&starts);
        let handle = tokio::spawn(supervise("test cap child", cancel.clone(), move || {
            let observed = Arc::clone(&observed);
            async move {
                observed.lock().await.push(tokio::time::Instant::now());
                Err::<(), &str>("fails")
            }
        }));
        tokio::time::sleep(Duration::from_secs(120)).await;
        cancel.cancel();
        let joined = timeout(Duration::from_secs(1), handle).await;
        assert!(
            matches!(joined, Ok(Ok(()))),
            "capped child did not stop: {joined:?}"
        );
        let observed = starts.lock().await.clone();
        assert_eq!(
            start_gaps(&observed),
            vec![1, 2, 4, 8, 16, 30, 30],
            "backoff gaps"
        );
    }

    /// # Panics
    /// Panics when a long run resets backoff at the wrong minute boundary.
    #[tokio::test(start_paused = true)]
    async fn supervise_resets_backoff_only_past_sixty_seconds() {
        let cancel = CancellationToken::new();
        let starts = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let observed = Arc::clone(&starts);
        let handle = tokio::spawn(supervise("test long child", cancel.clone(), move || {
            let observed = Arc::clone(&observed);
            async move {
                let attempt = {
                    let mut starts = observed.lock().await;
                    starts.push(tokio::time::Instant::now());
                    starts.len() - 1
                };
                match attempt {
                    0 | 1 => Err("quick"),
                    2 => {
                        tokio::time::sleep(Duration::from_secs(61)).await;
                        Err("over")
                    }
                    3 => {
                        tokio::time::sleep(Duration::from_secs(60)).await;
                        Err("exact")
                    }
                    _ => std::future::pending::<Result<(), &str>>().await,
                }
            }
        }));
        tokio::time::sleep(Duration::from_secs(140)).await;
        cancel.cancel();
        let joined = timeout(Duration::from_secs(1), handle).await;
        assert!(
            matches!(joined, Ok(Ok(()))),
            "long-run child did not stop: {joined:?}"
        );
        let observed = starts.lock().await.clone();
        assert_eq!(start_gaps(&observed), vec![1, 2, 62, 62], "reset gaps");
    }

    /// # Panics
    /// Panics when default renew timing or lease-second flooring changes.
    #[test]
    fn timing_derives_renew_and_seconds_floor() {
        let default = Timing::default();
        assert_eq!(
            default.renew_interval(),
            Duration::from_secs(5),
            "default renew interval"
        );
        assert_eq!(default.lease_seconds(), 15, "default duration seconds");
        assert_eq!(
            timing(1_500, 10).lease_seconds(),
            1,
            "sub-second lease floors to one second"
        );
    }

    /// # Panics
    /// Panics if server shutdown resolves before the leader task finishes.
    #[tokio::test]
    async fn server_shutdown_waits_for_leader_task() {
        let shutdown = CancellationToken::new();
        let done = Arc::new(AtomicBool::new(false));
        let observed = Arc::clone(&done);
        let leader = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            observed.store(true, Ordering::Relaxed);
        });
        let waiter = tokio::spawn(server_shutdown(shutdown.clone(), leader));
        shutdown.cancel();
        let outcome = timeout(Duration::from_secs(2), waiter).await;
        assert!(matches!(outcome, Ok(Ok(()))), "shutdown waits: {outcome:?}");
        assert!(
            done.load(Ordering::Relaxed),
            "leader finished before shutdown"
        );
    }

    /// # Panics
    /// Panics when leader setup does not return cleanly after an error.
    #[tokio::test]
    async fn run_leader_reports_setup_failure_without_panicking() {
        let dir = tempfile::tempdir();
        assert!(dir.is_ok(), "tempdir: {:?}", dir.as_ref().err());
        let Ok(dir) = dir else {
            return;
        };
        let pki =
            h3s_certs::ClusterPki::open_or_create(&dir.path().join("tls"), &["localhost".into()]);
        assert!(pki.is_ok(), "pki: {:?}", pki.as_ref().err());
        let Ok(pki) = pki else {
            return;
        };
        let Ok(store) = h3s_storage::SqliteStore::open_backend("memory", "").await else {
            return;
        };
        let config = LeaderConfig {
            pki: Arc::new(pki),
            endpoint: "not-a-url".into(),
            node_name: None,
            servicelb: false,
            coredns: false,
            coredns_image: h3s_controllers::COREDNS_IMAGE.into(),
            traefik: None,
            store: Arc::new(store),
            timing: timing(120, 20),
        };
        let shutdown = CancellationToken::new();
        let result = timeout(Duration::from_secs(2), run(config, shutdown)).await;
        assert!(result.is_ok(), "setup failure must finish: {result:?}");
    }

    struct ActiveGuard(Arc<AtomicBool>);
    impl Drop for ActiveGuard {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Relaxed);
        }
    }

    struct Marker {
        starts: Arc<AtomicU64>,
        ticks: Arc<AtomicU64>,
        active: Arc<AtomicBool>,
    }
    impl Marker {
        fn new() -> Self {
            Self {
                starts: Arc::new(AtomicU64::new(0)),
                ticks: Arc::new(AtomicU64::new(0)),
                active: Arc::new(AtomicBool::new(false)),
            }
        }
        fn spawner(&self) -> impl FnMut(CancellationToken) -> JoinSet<()> {
            let starts = Arc::clone(&self.starts);
            let ticks = Arc::clone(&self.ticks);
            let active = Arc::clone(&self.active);
            move |cancel| {
                starts.fetch_add(1, Ordering::Relaxed);
                let mut children = JoinSet::new();
                let ticks = Arc::clone(&ticks);
                let active = Arc::clone(&active);
                children.spawn(async move {
                    active.store(true, Ordering::Relaxed);
                    let _guard = ActiveGuard(Arc::clone(&active));
                    loop {
                        tokio::select! {
                            _ = cancel.cancelled() => break,
                            _ = tokio::time::sleep(Duration::from_millis(10)) => {
                                ticks.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                });
                children
            }
        }
        async fn wait_active(&self) -> bool {
            let active = Arc::clone(&self.active);
            let ticks = Arc::clone(&self.ticks);
            timeout(Duration::from_secs(3), async move {
                while !active.load(Ordering::Relaxed) || ticks.load(Ordering::Relaxed) == 0 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .is_ok()
        }
        async fn wait_inactive(&self) -> bool {
            let active = Arc::clone(&self.active);
            timeout(Duration::from_secs(3), async move {
                while active.load(Ordering::Relaxed) {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .is_ok()
        }
    }

    struct RunningElection {
        holder: String,
        marker: Marker,
        shutdown: CancellationToken,
        task: JoinHandle<()>,
    }
    impl RunningElection {
        fn start(client: Client, timing: Timing, holder: String) -> Self {
            let marker = Marker::new();
            let shutdown = CancellationToken::new();
            let task = tokio::spawn(run_election(
                client,
                timing,
                holder.clone(),
                shutdown.clone(),
                marker.spawner(),
            ));
            Self {
                holder,
                marker,
                shutdown,
                task,
            }
        }
    }

    async fn start_api(
        pki: &Arc<h3s_certs::ClusterPki>,
        store: Arc<dyn Storage>,
        shutdown: CancellationToken,
    ) -> Option<String> {
        let api = h3s_apiserver::Api::new(store).await.ok()?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.ok()?;
        let addr = listener.local_addr().ok()?;
        let tls = pki.server_config().ok()?;
        tokio::spawn(h3s_apiserver::serve(
            listener,
            tls,
            api.router(),
            async move {
                shutdown.cancelled().await;
            },
        ));
        Some(format!("https://{addr}"))
    }

    async fn admin_client(pki: &h3s_certs::ClusterPki, endpoint: &str) -> Option<Client> {
        let config = pki.kubeconfig(endpoint, pki.admin()).ok()?;
        h3s_controllers::client_from_kubeconfig(&config).await.ok()
    }

    struct ClusterFixture {
        _dir: tempfile::TempDir,
        admin_a: Client,
        admin_b: Client,
        elector_a: Client,
        elector_b: Client,
        api_shutdown_a: CancellationToken,
        api_shutdown_b: CancellationToken,
    }
    impl Drop for ClusterFixture {
        fn drop(&mut self) {
            self.api_shutdown_a.cancel();
            self.api_shutdown_b.cancel();
        }
    }

    async fn start_two_server_cluster() -> Option<ClusterFixture> {
        let dir = tempfile::tempdir().ok()?;
        let store: Arc<dyn Storage> = Arc::new(
            h3s_storage::SqliteStore::open_backend("memory", "")
                .await
                .ok()?,
        );
        let pki = Arc::new(
            h3s_certs::ClusterPki::open_or_create(
                &dir.path().join("tls"),
                &["localhost".into(), "127.0.0.1".into()],
            )
            .ok()?,
        );
        let api_shutdown_a = CancellationToken::new();
        let api_shutdown_b = CancellationToken::new();
        let endpoint_a = start_api(&pki, Arc::clone(&store), api_shutdown_a.clone()).await?;
        let endpoint_b = start_api(&pki, store, api_shutdown_b.clone()).await?;
        let admin_a = admin_client(&pki, &endpoint_a).await?;
        let admin_b = admin_client(&pki, &endpoint_b).await?;
        let elector_a = crate::kubeconfig::client_for(&pki, &endpoint_a, LEADER_ELECTOR_ID)
            .await
            .ok()?;
        let elector_b = crate::kubeconfig::client_for(&pki, &endpoint_b, LEADER_ELECTOR_ID)
            .await
            .ok()?;
        Some(ClusterFixture {
            _dir: dir,
            admin_a,
            admin_b,
            elector_a,
            elector_b,
            api_shutdown_a,
            api_shutdown_b,
        })
    }

    struct SingleFixture {
        _dir: tempfile::TempDir,
        admin: Client,
        elector: Client,
        api_shutdown: CancellationToken,
    }
    impl Drop for SingleFixture {
        fn drop(&mut self) {
            self.api_shutdown.cancel();
        }
    }

    async fn start_single_server() -> Option<SingleFixture> {
        let dir = tempfile::tempdir().ok()?;
        let store: Arc<dyn Storage> = Arc::new(
            h3s_storage::SqliteStore::open_backend("memory", "")
                .await
                .ok()?,
        );
        let pki = Arc::new(
            h3s_certs::ClusterPki::open_or_create(
                &dir.path().join("tls"),
                &["localhost".into(), "127.0.0.1".into()],
            )
            .ok()?,
        );
        let api_shutdown = CancellationToken::new();
        let endpoint = start_api(&pki, store, api_shutdown.clone()).await?;
        let admin = admin_client(&pki, &endpoint).await?;
        let elector = crate::kubeconfig::client_for(&pki, &endpoint, LEADER_ELECTOR_ID)
            .await
            .ok()?;
        Some(SingleFixture {
            _dir: dir,
            admin,
            elector,
            api_shutdown,
        })
    }

    async fn wait_for_lease(client: &Client, predicate: impl Fn(&Lease) -> bool) -> Option<Lease> {
        let api = Api::<Lease>::namespaced(client.clone(), LEASE_NAMESPACE);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        loop {
            if let Ok(Some(lease)) = api.get_opt(LEASE_NAME).await {
                if predicate(&lease) {
                    return Some(lease);
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// # Panics
    /// Panics when initial leadership fields or children are wrong.
    async fn assert_initial_leader(fixture: &ClusterFixture, run: &RunningElection) {
        let lease = wait_for_lease(&fixture.admin_a, |lease| {
            holder_of(lease) == Some(run.holder.as_str())
        })
        .await;
        assert!(lease.is_some(), "server A did not acquire leadership");
        let Some(lease) = lease else {
            return;
        };
        assert_eq!(
            lease.spec.as_ref().and_then(|spec| spec.lease_transitions),
            Some(0),
            "fresh lease starts at zero transitions"
        );
        assert!(
            run.marker.wait_active().await,
            "leader A children did not run"
        );
    }

    /// # Panics
    /// Panics when a standby runs leader children or replaces an active leader.
    async fn assert_standby_inactive(
        fixture: &ClusterFixture,
        leader: &RunningElection,
        standby: &RunningElection,
    ) {
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            standby.marker.starts.load(Ordering::Relaxed),
            0,
            "follower started leader children"
        );
        assert_eq!(
            standby.marker.ticks.load(Ordering::Relaxed),
            0,
            "follower ticked"
        );
        let lease = wait_for_lease(&fixture.admin_b, |lease| {
            holder_of(lease) == Some(leader.holder.as_str())
        })
        .await;
        assert!(lease.is_some(), "follower displaced the active leader");
    }

    /// # Panics
    /// Panics when killing the leader does not stop its task, children or API.
    async fn kill_leader(fixture: &ClusterFixture, leader: RunningElection) -> (Marker, u64) {
        leader.task.abort();
        let joined = timeout(Duration::from_secs(2), leader.task).await;
        assert!(
            matches!(joined, Ok(Err(_))),
            "killed leader task did not stop: {joined:?}"
        );
        assert!(
            leader.marker.wait_inactive().await,
            "killed leader children still active"
        );
        assert_eq!(
            leader.marker.starts.load(Ordering::Relaxed),
            1,
            "old leader children restarted"
        );
        let alive = Api::<Lease>::namespaced(fixture.admin_a.clone(), LEASE_NAMESPACE)
            .get_opt(LEASE_NAME)
            .await;
        assert!(alive.is_ok(), "API server A did not stay active: {alive:?}");
        let ticks = leader.marker.ticks.load(Ordering::Relaxed);
        (leader.marker, ticks)
    }

    /// # Panics
    /// Panics when the standby fails to take over after expiry or old ticks continue.
    async fn assert_takeover(
        fixture: &ClusterFixture,
        standby: &RunningElection,
        old_marker: &Marker,
        old_ticks: u64,
    ) {
        let takeover = wait_for_lease(&fixture.admin_b, |lease| {
            holder_of(lease) == Some(standby.holder.as_str())
                && lease.spec.as_ref().and_then(|spec| spec.lease_transitions) == Some(1)
        })
        .await;
        assert!(takeover.is_some(), "standby did not take over after expiry");
        assert!(
            standby.marker.wait_active().await,
            "leader B children did not run"
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(
            old_marker.ticks.load(Ordering::Relaxed),
            old_ticks,
            "old leader children kept ticking"
        );
    }

    /// # Panics
    /// Panics when a restarted old leader runs children or displaces the holder.
    async fn assert_restarted_follower(
        fixture: &ClusterFixture,
        active: &RunningElection,
        restarted: &RunningElection,
    ) {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let held = wait_for_lease(&fixture.admin_b, |_| true).await;
        assert_eq!(
            held.as_ref().and_then(holder_of),
            Some(active.holder.as_str()),
            "restarted old leader stole the active lease"
        );
        assert_eq!(
            restarted.marker.starts.load(Ordering::Relaxed),
            0,
            "restarted follower ran children"
        );
        assert_eq!(
            restarted.marker.ticks.load(Ordering::Relaxed),
            0,
            "restarted follower ticked"
        );
        assert_ne!(restarted.holder, active.holder, "restart is a new holder");
    }

    /// # Panics
    /// Panics when graceful release fails to clear the Lease or stop children.
    async fn graceful_release(fixture: &ClusterFixture, leader: RunningElection) {
        leader.shutdown.cancel();
        let joined = timeout(Duration::from_secs(3), leader.task).await;
        assert!(
            matches!(joined, Ok(Ok(()))),
            "leader did not release cleanly: {joined:?}"
        );
        let released = wait_for_lease(&fixture.admin_a, |lease| {
            holder_of(lease).is_none_or(str::is_empty)
        })
        .await;
        assert!(
            released.is_some(),
            "graceful release did not clear holderIdentity"
        );
        if let Some(released) = released {
            assert_eq!(
                released
                    .spec
                    .as_ref()
                    .and_then(|spec| spec.lease_transitions),
                Some(1),
                "release kept the transition count"
            );
        }
        assert!(
            leader.marker.wait_inactive().await,
            "released leader children still active"
        );
    }

    /// # Panics
    /// Panics when the released Lease is not acquired promptly with a new transition.
    async fn assert_released_takeover(fixture: &ClusterFixture, next: &RunningElection) {
        let immediate = timeout(
            Duration::from_millis(700),
            wait_for_lease(&fixture.admin_a, |lease| {
                holder_of(lease) == Some(next.holder.as_str())
                    && lease.spec.as_ref().and_then(|spec| spec.lease_transitions) == Some(2)
            }),
        )
        .await;
        assert!(
            matches!(immediate, Ok(Some(_))),
            "restarted follower did not acquire released lease: {immediate:?}"
        );
        assert!(
            next.marker.wait_active().await,
            "new leader children did not run"
        );
    }

    /// # Panics
    /// Panics when the two-server election, failover or restart contract fails.
    #[tokio::test]
    async fn two_api_servers_share_store_and_elect_one_leader_with_failover() {
        let fixture = start_two_server_cluster().await;
        assert!(fixture.is_some(), "two-server fixture did not start");
        let Some(fixture) = fixture else {
            return;
        };
        let timing = fast_timing();
        let run_a = RunningElection::start(fixture.elector_a.clone(), timing, new_holder());
        assert_initial_leader(&fixture, &run_a).await;
        let run_b = RunningElection::start(fixture.elector_b.clone(), timing, new_holder());
        assert_ne!(run_a.holder, run_b.holder, "holders must differ");
        assert_standby_inactive(&fixture, &run_a, &run_b).await;
        let (old_marker, old_ticks) = kill_leader(&fixture, run_a).await;
        assert_takeover(&fixture, &run_b, &old_marker, old_ticks).await;
        let restarted = RunningElection::start(fixture.elector_a.clone(), timing, new_holder());
        assert_restarted_follower(&fixture, &run_b, &restarted).await;
        graceful_release(&fixture, run_b).await;
        assert_released_takeover(&fixture, &restarted).await;
        restarted.shutdown.cancel();
        let joined = timeout(Duration::from_secs(3), restarted.task).await;
        assert!(
            matches!(joined, Ok(Ok(()))),
            "restarted leader did not release: {joined:?}"
        );
        fixture.api_shutdown_a.cancel();
        fixture.api_shutdown_b.cancel();
    }

    /// # Panics
    /// Panics when renew does not lose on a missing or foreign-holder Lease.
    #[tokio::test]
    async fn renew_loses_when_lease_is_missing_or_foreign() {
        let fixture = start_single_server().await;
        assert!(fixture.is_some(), "single-server fixture did not start");
        let Some(fixture) = fixture else {
            return;
        };
        let timing = Timing {
            lease_duration: Duration::from_secs(1),
            retry_interval: Duration::from_millis(20),
        };
        let mut election = Election::new("holder".into(), timing);
        election.acquired(Utc::now());
        let missing = try_renew(&fixture.elector, &mut election, Utc::now()).await;
        assert!(
            missing
                .as_ref()
                .is_ok_and(|outcome| *outcome == RenewOutcome::Lost),
            "missing lease loses: {missing:?}"
        );
        let mut foreign = lease_with(Some("foreign"), Some(0), Some(15), 0);
        foreign.metadata.resource_version = None;
        let leases = Api::<Lease>::namespaced(fixture.admin.clone(), LEASE_NAMESPACE);
        let created = leases.create(&PostParams::default(), &foreign).await;
        assert!(created.is_ok(), "foreign lease fixture: {created:?}");
        let stolen = try_renew(&fixture.elector, &mut election, Utc::now()).await;
        assert!(
            stolen
                .as_ref()
                .is_ok_and(|outcome| *outcome == RenewOutcome::Lost),
            "foreign holder loses: {stolen:?}"
        );
    }

    /// # Panics
    /// Panics when release does not treat missing or foreign Leases as no-ops.
    #[tokio::test]
    async fn release_is_noop_for_missing_and_foreign_lease() {
        let fixture = start_single_server().await;
        assert!(fixture.is_some(), "single-server fixture did not start");
        let Some(fixture) = fixture else {
            return;
        };
        let leases = Api::<Lease>::namespaced(fixture.admin.clone(), LEASE_NAMESPACE);
        let missing = release_once(&fixture.elector, "holder").await;
        assert!(missing.is_ok(), "missing release is a no-op: {missing:?}");
        let mut foreign = lease_with(Some("foreign"), Some(0), Some(15), 0);
        foreign.metadata.resource_version = None;
        let created = leases.create(&PostParams::default(), &foreign).await;
        assert!(created.is_ok(), "foreign lease fixture: {created:?}");
        let foreign_release = release_once(&fixture.elector, "holder").await;
        assert!(foreign_release.is_ok(), "foreign release is a no-op");
        let still = leases.get_opt(LEASE_NAME).await;
        assert_eq!(
            still
                .as_ref()
                .ok()
                .and_then(|lease| lease.as_ref())
                .and_then(holder_of),
            Some("foreign"),
            "foreign release mutated the Lease"
        );
    }

    /// # Panics
    /// Panics when releasing an owned Lease does not clear its holder.
    #[tokio::test]
    async fn release_clears_owned_lease_holder() {
        let fixture = start_single_server().await;
        assert!(fixture.is_some(), "single-server fixture did not start");
        let Some(fixture) = fixture else {
            return;
        };
        let leases = Api::<Lease>::namespaced(fixture.admin.clone(), LEASE_NAMESPACE);
        let mut owned = lease_with(Some("holder"), Some(0), Some(15), 0);
        owned.metadata.resource_version = None;
        let created = leases.create(&PostParams::default(), &owned).await;
        assert!(created.is_ok(), "owned lease fixture: {created:?}");
        let released = release_once(&fixture.elector, "holder").await;
        assert!(released.is_ok(), "owned release succeeds: {released:?}");
        let cleared = leases.get_opt(LEASE_NAME).await;
        assert_eq!(
            cleared
                .as_ref()
                .ok()
                .and_then(|lease| lease.as_ref())
                .and_then(holder_of),
            None,
            "owned release did not clear holder"
        );
        release_on_shutdown(&fixture.elector, "holder").await;
    }

    /// # Panics
    /// Panics if `spawn_app_children` does not spawn all seven app controllers.
    async fn assert_coredns_and_cleanup(
        mut children: JoinSet<()>,
        mut work: Work,
        cancel: CancellationToken,
    ) {
        let before = children.len();
        spawn_addon_children(&mut children, &work, &cancel);
        assert_eq!(children.len(), before, "disabled addons spawn nothing");
        work.coredns = Some(work.elector.clone());
        spawn_addon_children(&mut children, &work, &cancel);
        assert_eq!(children.len(), before + 1, "enabled coredns spawns one");
        cancel.cancel();
        children.abort_all();
        while children.join_next().await.is_some() {}
    }

    /// # Panics
    /// Panics if `spawn_app_children` does not spawn all seven app controllers.
    #[tokio::test]
    async fn spawn_app_children_starts_all_seven_workload_controllers() {
        let Ok(uri) = "http://127.0.0.1:1".parse() else {
            return;
        };
        let Ok(client) = Client::try_from(kube::Config::new(uri)) else {
            return;
        };
        let Ok(store) = h3s_storage::SqliteStore::open_backend("memory", "").await else {
            return;
        };
        let work = Work {
            elector: client.clone(),
            namespace: client.clone(),
            node_cidrs: client.clone(),
            endpoints: client.clone(),
            deployments: client.clone(),
            daemonsets: client.clone(),
            jobs: client.clone(),
            cronjobs: client.clone(),
            statefulsets: client.clone(),
            replicasets: client.clone(),
            disruption: client.clone(),
            workload_gc: client.clone(),
            scheduler: client,
            servicelb: None,
            coredns: None,
            coredns_image: h3s_controllers::COREDNS_IMAGE.into(),
            traefik: None,
            ca_pem: String::new(),
            node_name: None,
            store: Arc::new(store),
        };
        let cancel = CancellationToken::new();
        let mut children = JoinSet::new();
        spawn_app_children(&mut children, &work, &cancel);
        assert_eq!(
            children.len(),
            7,
            "deployments, daemonsets, jobs, cronjobs, statefulsets, replicasets, disruption"
        );
        assert_coredns_and_cleanup(children, work, cancel).await;
    }

    /// # Panics
    /// Panics if `optional_client` or `traefik_client` ignore enabled flags.
    #[tokio::test]
    async fn optional_and_traefik_clients_follow_flags() {
        let dir_res = tempfile::tempdir();
        assert!(dir_res.is_ok(), "tempdir: {:?}", dir_res.as_ref().err());
        let Ok(dir) = dir_res else { return };
        let pki_dir = dir.path().join("pki");
        assert!(
            h3s_certs::private::directory(&pki_dir).is_ok(),
            "pki dir 0700"
        );
        let pki_res = h3s_certs::ClusterPki::open_or_create(&pki_dir, &["127.0.0.1".into()]);
        assert!(pki_res.is_ok(), "pki: {:?}", pki_res.as_ref().err());
        let Ok(pki) = pki_res else { return };
        let store_res = h3s_storage::SqliteStore::open_backend("memory", "").await;
        assert!(store_res.is_ok(), "store");
        let Ok(store) = store_res else { return };
        let bind = (std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 8080);
        let cfg = LeaderConfig {
            pki: Arc::new(pki),
            endpoint: "https://127.0.0.1:6443".into(),
            node_name: None,
            servicelb: false,
            coredns: true,
            coredns_image: h3s_controllers::COREDNS_IMAGE.into(),
            traefik: Some(bind),
            store: Arc::new(store),
            timing: timing(120, 20),
        };
        let id = h3s_controllers::COREDNS_ADDON_ID;
        assert!(
            matches!(optional_client(&cfg, false, id).await, Ok(None)),
            "disabled none"
        );
        assert!(
            matches!(optional_client(&cfg, true, id).await, Ok(Some(_))),
            "enabled some"
        );
        assert!(
            matches!(traefik_client(&cfg).await, Ok(Some(_))),
            "traefik some"
        );
    }
}
