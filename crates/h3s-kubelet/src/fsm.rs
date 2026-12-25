//! Pure Pod and container lifecycle state machine for the kubelet reconciler.
//!
//! `transition` and `transition_container` have no runtime, filesystem, or
//! network side effects: callers execute the returned effects asynchronously
//! and feed observations back as events.

/// Kubernetes Pod restart policy mapped to a typed enum.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) enum RestartPolicy {
    /// Always restart exited containers regardless of exit code.
    #[default]
    Always,
    /// Restart exited containers only when they exit with a non-zero status.
    OnFailure,
    /// Never restart exited containers.
    Never,
}

impl RestartPolicy {
    /// Parse a Pod spec `restartPolicy` string; defaults to [`Self::Always`].
    pub(crate) fn from_spec(value: Option<&str>) -> Self {
        match value {
            Some("OnFailure") => Self::OnFailure,
            Some("Never") => Self::Never,
            _ => Self::Always,
        }
    }

    /// Whether this policy permits restarting a container that exited with `exit_code`.
    pub(crate) fn allows_restart(self, exit_code: i32) -> bool {
        match self {
            Self::Always => true,
            Self::OnFailure => exit_code != 0,
            Self::Never => false,
        }
    }
}

/// High-level lifecycle state for one Pod managed by the kubelet.
#[non_exhaustive]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum PodRuntimeState {
    /// No sandbox exists yet and reconciliation has not started.
    #[default]
    Pending,
    /// Volumes are being prepared and the sandbox creation RPC is queued.
    SandboxCreating,
    /// A sandbox exists and its network status can be observed.
    SandboxReady,
    /// Container specs, images, or environments are being prepared.
    ContainersPreparing,
    /// At least one container is running (or terminated with restart pending).
    Running {
        /// Whether all containers currently pass readiness checks.
        ready: bool,
    },
    /// Pod deletion was requested; sandboxes and Pod directory are draining.
    Terminating,
    /// All containers exited cleanly under a non-`Always` restart policy.
    Succeeded,
    /// All containers terminated with failure under `Never` restart policy.
    Failed,
    /// The last reconciliation attempt failed and will retry.
    Error {
        /// Human-readable reason emitted in Pod status and logs.
        reason: String,
    },
}

impl PodRuntimeState {
    /// Kubernetes Pod status `phase` string for this lifecycle state.
    pub(crate) fn phase(&self) -> &'static str {
        match self {
            Self::Running { .. } | Self::Terminating => "Running",
            Self::Succeeded => "Succeeded",
            Self::Failed => "Failed",
            Self::Pending
            | Self::SandboxCreating
            | Self::SandboxReady
            | Self::ContainersPreparing
            | Self::Error { .. } => "Pending",
        }
    }

    /// Whether this state represents a ready Pod.
    pub(crate) fn is_ready(&self) -> bool {
        matches!(self, Self::Running { ready: true })
    }
}

/// Lifecycle state for an individual container inside a Pod sandbox.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ContainerState {
    /// No container instance exists yet for the current container spec.
    #[default]
    Missing,
    /// Image lookup or pull is required or currently in progress.
    ImagePulling,
    /// Image is present locally and the container can be created.
    ImageReady,
    /// Container has been created in CRI but is not yet running.
    Created,
    /// Container is currently running in CRI.
    Running,
    /// Container exited with the recorded exit status.
    Exited {
        /// Exit code reported by the container runtime.
        code: i32,
    },
    /// Restart is deferred until the exponential backoff deadline expires.
    Backoff,
}

/// Aggregate container counts observed across one Pod.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ContainerSummary {
    /// Total number of desired containers evaluated.
    pub(crate) total: u32,
    /// Number of containers currently running.
    pub(crate) running: u32,
    /// Number of running containers passing readiness checks.
    pub(crate) ready: u32,
    /// Number of containers that have exited.
    pub(crate) terminated: u32,
    /// Number of containers that exited with status code zero.
    pub(crate) succeeded: u32,
    /// Pod restart policy governing terminal vs. running phase selection.
    pub(crate) policy: RestartPolicy,
}

impl ContainerSummary {
    /// Resolve the resulting Pod lifecycle state from observed container counts.
    pub(crate) fn target_state(self) -> PodRuntimeState {
        if let Some(terminal) = self.terminal_target() {
            return terminal;
        }
        if self.running > 0 || self.terminated == self.total {
            PodRuntimeState::Running {
                ready: self.ready == self.total,
            }
        } else {
            PodRuntimeState::Pending
        }
    }

    fn terminal_target(self) -> Option<PodRuntimeState> {
        if self.terminated != self.total || self.policy == RestartPolicy::Always {
            return None;
        }
        if self.succeeded == self.total {
            return Some(PodRuntimeState::Succeeded);
        }
        (self.policy == RestartPolicy::Never).then_some(PodRuntimeState::Failed)
    }
}

/// Input event driving a single Pod lifecycle transition.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PodEvent {
    /// The API server stamped `metadata.deletionTimestamp` on the Pod.
    DeletionRequested,
    /// Reconciliation found no existing sandbox and should create one.
    EnsureSandbox,
    /// CRI finished creating a new sandbox for the Pod.
    SandboxCreated {
        /// Identifier returned by `RunPodSandbox`.
        sandbox_id: String,
    },
    /// Reconciliation observed an existing sandbox owned by this Pod.
    SandboxObserved {
        /// Identifier of the observed sandbox.
        sandbox_id: String,
    },
    /// All owned sandboxes for a terminating Pod have been removed.
    SandboxRemoved,
    /// Pod volumes and projected files have been materialized on disk.
    VolumesPrepared,
    /// All containers in the Pod were inspected and summarized.
    ContainersObserved {
        /// Rollup of observed container states.
        summary: ContainerSummary,
    },
    /// A reconciliation step failed with the given reason.
    ErrorOccurred {
        /// Reason string describing the failure.
        reason: String,
    },
}

/// Side effect emitted by [`transition`] for the async executor to perform.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PodEffect {
    /// Materialize Pod volumes and projected inputs on disk.
    PrepareVolumes,
    /// Create a new Pod sandbox via CRI.
    CreateSandbox,
    /// Reconcile containers inside the given sandbox.
    ReconcileContainers {
        /// Identifier of the active Pod sandbox.
        sandbox_id: String,
    },
    /// Stop and remove all sandboxes belonging to this Pod.
    RemoveSandboxes,
    /// Clean up volumes and remove the local Pod directory.
    CleanupPodDir,
    /// Patch Pod status on the API server.
    PublishStatus {
        /// Desired status `phase` value.
        phase: &'static str,
        /// Whether `Ready` and `ContainersReady` conditions are true.
        ready: bool,
        /// Whether the `Initialized` condition is true.
        initialized: bool,
        /// Optional error reason for `PodSyncError` updates.
        reason: Option<String>,
    },
    /// Record a reconciliation failure in agent logs.
    LogError {
        /// Reason string to emit.
        reason: String,
    },
}

/// Input event driving a single container lifecycle transition.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ContainerEvent {
    /// Container creation is requested.
    CreateContainer,
    /// Start an already-created container.
    StartContainer,
    /// Container exited; includes spec-match, policy, and backoff status.
    Exited {
        /// Exit code reported by CRI.
        code: i32,
        /// Whether the observed container hash matches the desired spec.
        same_spec: bool,
        /// Pod restart policy.
        policy: RestartPolicy,
        /// Whether the exponential backoff delay has elapsed.
        retry_due: bool,
    },
    /// Desired container spec hash changed and replacement is required.
    SpecChanged,
}

/// Side effect emitted by [`transition_container`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ContainerEffect {
    /// Ensure the container image is present via CRI.
    PullImage,
    /// Create a new container instance in CRI.
    CreateContainer,
    /// Stop the existing container instance.
    StopContainer,
    /// Start the created container instance.
    StartContainer,
    /// Remove the superseded container instance.
    RemoveContainer,
    /// Defer restart until backoff expires.
    WaitBackoff,
}

/// Compute the exponential restart backoff delay in seconds, capped at 300 s.
pub(crate) fn backoff_delay_secs(attempt: u32) -> u64 {
    10u64.saturating_mul(1u64 << attempt.min(5)).min(300)
}

/// Return whether a container restart backoff window has elapsed.
pub(crate) fn retry_due(attempt: u32, finished_at_ns: i64, now_ns: i128) -> bool {
    let delay_ns = i128::from(backoff_delay_secs(attempt)) * 1_000_000_000;
    now_ns.saturating_sub(i128::from(finished_at_ns)) >= delay_ns
}

/// Pure Pod lifecycle transition function.
pub(crate) fn transition(
    state: PodRuntimeState,
    event: PodEvent,
) -> (PodRuntimeState, Vec<PodEffect>) {
    if matches!(event, PodEvent::DeletionRequested) {
        return (
            PodRuntimeState::Terminating,
            vec![PodEffect::RemoveSandboxes],
        );
    }
    if matches!(state, PodRuntimeState::Terminating) {
        return on_terminating(&event);
    }
    if let PodEvent::ErrorOccurred { reason } = event {
        return on_pod_error(reason);
    }
    dispatch_pod_state(state, event)
}

fn on_pod_error(reason: String) -> (PodRuntimeState, Vec<PodEffect>) {
    let effect = PodEffect::PublishStatus {
        phase: "Pending",
        ready: false,
        initialized: false,
        reason: Some(reason.clone()),
    };
    let log = PodEffect::LogError {
        reason: reason.clone(),
    };
    (PodRuntimeState::Error { reason }, vec![log, effect])
}

fn dispatch_pod_state(
    state: PodRuntimeState,
    event: PodEvent,
) -> (PodRuntimeState, Vec<PodEffect>) {
    match state {
        PodRuntimeState::Pending => on_pending(&event),
        PodRuntimeState::SandboxCreating => on_sandbox_creating(event),
        PodRuntimeState::SandboxReady => on_sandbox_ready(event),
        PodRuntimeState::ContainersPreparing => on_containers_preparing(&event),
        other => dispatch_post_prepare_pod_state(other, &event),
    }
}

fn dispatch_post_prepare_pod_state(
    state: PodRuntimeState,
    event: &PodEvent,
) -> (PodRuntimeState, Vec<PodEffect>) {
    match state {
        PodRuntimeState::Running { ready } => on_running(ready, event),
        PodRuntimeState::Succeeded | PodRuntimeState::Failed => on_terminal(state, event),
        PodRuntimeState::Error { reason } => on_error_state(reason, event),
        other => (other, vec![]),
    }
}

fn on_pending(event: &PodEvent) -> (PodRuntimeState, Vec<PodEffect>) {
    match event {
        PodEvent::EnsureSandbox => (
            PodRuntimeState::SandboxCreating,
            vec![PodEffect::PrepareVolumes, PodEffect::CreateSandbox],
        ),
        PodEvent::SandboxObserved { sandbox_id } => (
            PodRuntimeState::SandboxReady,
            vec![PodEffect::ReconcileContainers {
                sandbox_id: sandbox_id.clone(),
            }],
        ),
        _ => (PodRuntimeState::Pending, vec![]),
    }
}

fn on_sandbox_creating(event: PodEvent) -> (PodRuntimeState, Vec<PodEffect>) {
    match event {
        PodEvent::SandboxCreated { sandbox_id } | PodEvent::SandboxObserved { sandbox_id } => (
            PodRuntimeState::SandboxReady,
            vec![PodEffect::ReconcileContainers { sandbox_id }],
        ),
        _ => (PodRuntimeState::SandboxCreating, vec![]),
    }
}

fn on_sandbox_ready(event: PodEvent) -> (PodRuntimeState, Vec<PodEffect>) {
    match event {
        PodEvent::VolumesPrepared => (PodRuntimeState::ContainersPreparing, vec![]),
        PodEvent::ContainersObserved { summary } => settle_containers(summary),
        PodEvent::SandboxObserved { sandbox_id } => (
            PodRuntimeState::SandboxReady,
            vec![PodEffect::ReconcileContainers { sandbox_id }],
        ),
        _ => (PodRuntimeState::SandboxReady, vec![]),
    }
}

fn on_containers_preparing(event: &PodEvent) -> (PodRuntimeState, Vec<PodEffect>) {
    match event {
        PodEvent::ContainersObserved { summary } => settle_containers(*summary),
        _ => (PodRuntimeState::ContainersPreparing, vec![]),
    }
}

fn on_running(ready: bool, event: &PodEvent) -> (PodRuntimeState, Vec<PodEffect>) {
    match event {
        PodEvent::ContainersObserved { summary } => settle_containers(*summary),
        PodEvent::SandboxObserved { sandbox_id } => (
            PodRuntimeState::Running { ready },
            vec![PodEffect::ReconcileContainers {
                sandbox_id: sandbox_id.clone(),
            }],
        ),
        _ => (PodRuntimeState::Running { ready }, vec![]),
    }
}

fn on_terminating(event: &PodEvent) -> (PodRuntimeState, Vec<PodEffect>) {
    match event {
        PodEvent::SandboxRemoved => (PodRuntimeState::Terminating, vec![PodEffect::CleanupPodDir]),
        PodEvent::ErrorOccurred { reason } => (
            PodRuntimeState::Terminating,
            vec![PodEffect::LogError {
                reason: reason.clone(),
            }],
        ),
        _ => (PodRuntimeState::Terminating, vec![]),
    }
}

fn on_terminal(state: PodRuntimeState, event: &PodEvent) -> (PodRuntimeState, Vec<PodEffect>) {
    match event {
        PodEvent::ContainersObserved { summary } => settle_containers(*summary),
        _ => (state, vec![]),
    }
}

fn on_error_state(reason: String, event: &PodEvent) -> (PodRuntimeState, Vec<PodEffect>) {
    match event {
        PodEvent::EnsureSandbox => (
            PodRuntimeState::SandboxCreating,
            vec![PodEffect::PrepareVolumes, PodEffect::CreateSandbox],
        ),
        PodEvent::SandboxObserved { sandbox_id } => (
            PodRuntimeState::SandboxReady,
            vec![PodEffect::ReconcileContainers {
                sandbox_id: sandbox_id.clone(),
            }],
        ),
        _ => (PodRuntimeState::Error { reason }, vec![]),
    }
}

fn settle_containers(summary: ContainerSummary) -> (PodRuntimeState, Vec<PodEffect>) {
    let next = summary.target_state();
    let effect = PodEffect::PublishStatus {
        phase: next.phase(),
        ready: next.is_ready(),
        initialized: true,
        reason: None,
    };
    (next, vec![effect])
}

/// Pure container lifecycle transition function.
pub(crate) fn transition_container(
    state: ContainerState,
    event: ContainerEvent,
) -> (ContainerState, Vec<ContainerEffect>) {
    match state {
        ContainerState::Missing => on_container_missing(event),
        ContainerState::ImagePulling => on_container_pulling(event),
        ContainerState::ImageReady => on_container_image_ready(event),
        ContainerState::Created => on_container_created(event),
        other => dispatch_active_container_state(other, event),
    }
}

fn dispatch_active_container_state(
    state: ContainerState,
    event: ContainerEvent,
) -> (ContainerState, Vec<ContainerEffect>) {
    match state {
        ContainerState::Running => on_container_running(event),
        ContainerState::Exited { code } => on_container_exited(code, event),
        ContainerState::Backoff => on_container_backoff(event),
        other => (other, vec![]),
    }
}

fn on_container_missing(event: ContainerEvent) -> (ContainerState, Vec<ContainerEffect>) {
    match event {
        ContainerEvent::CreateContainer => (
            ContainerState::Created,
            vec![ContainerEffect::CreateContainer],
        ),
        _ => (ContainerState::Missing, vec![]),
    }
}

fn on_container_pulling(event: ContainerEvent) -> (ContainerState, Vec<ContainerEffect>) {
    if matches!(event, ContainerEvent::CreateContainer) {
        (
            ContainerState::ImageReady,
            vec![ContainerEffect::CreateContainer],
        )
    } else {
        (ContainerState::ImagePulling, vec![])
    }
}

fn on_container_image_ready(event: ContainerEvent) -> (ContainerState, Vec<ContainerEffect>) {
    match event {
        ContainerEvent::CreateContainer => (
            ContainerState::Created,
            vec![ContainerEffect::CreateContainer],
        ),
        _ => (ContainerState::ImageReady, vec![]),
    }
}

fn on_container_created(event: ContainerEvent) -> (ContainerState, Vec<ContainerEffect>) {
    match event {
        ContainerEvent::StartContainer => (
            ContainerState::Created,
            vec![ContainerEffect::StartContainer],
        ),
        ContainerEvent::SpecChanged => replace_container(),
        _ => (ContainerState::Created, vec![]),
    }
}

fn on_container_running(event: ContainerEvent) -> (ContainerState, Vec<ContainerEffect>) {
    match event {
        ContainerEvent::Exited {
            code,
            same_spec,
            policy,
            retry_due: due,
        } => on_container_exit(code, same_spec, policy, due),
        ContainerEvent::SpecChanged => replace_container(),
        _ => (ContainerState::Running, vec![]),
    }
}

fn on_container_exited(code: i32, event: ContainerEvent) -> (ContainerState, Vec<ContainerEffect>) {
    match event {
        ContainerEvent::SpecChanged => replace_container(),
        ContainerEvent::Exited {
            code: next_code,
            same_spec,
            policy,
            retry_due: due,
        } => on_container_exit(next_code, same_spec, policy, due),
        _ => (ContainerState::Exited { code }, vec![]),
    }
}

fn on_container_backoff(event: ContainerEvent) -> (ContainerState, Vec<ContainerEffect>) {
    match event {
        ContainerEvent::SpecChanged => replace_container(),
        _ => (ContainerState::Backoff, vec![]),
    }
}

fn replace_container() -> (ContainerState, Vec<ContainerEffect>) {
    (
        ContainerState::ImagePulling,
        vec![
            ContainerEffect::PullImage,
            ContainerEffect::StopContainer,
            ContainerEffect::RemoveContainer,
        ],
    )
}

fn on_container_exit(
    code: i32,
    same_spec: bool,
    policy: RestartPolicy,
    due: bool,
) -> (ContainerState, Vec<ContainerEffect>) {
    if !same_spec {
        return replace_container();
    }
    if !policy.allows_restart(code) {
        return (ContainerState::Exited { code }, vec![]);
    }
    if due {
        (
            ContainerState::ImagePulling,
            vec![ContainerEffect::PullImage],
        )
    } else {
        (ContainerState::Backoff, vec![ContainerEffect::WaitBackoff])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sum(run: u32, rdy: u32, term: u32, ok: u32, policy: RestartPolicy) -> ContainerSummary {
        ContainerSummary {
            total: 1,
            running: run,
            ready: rdy,
            terminated: term,
            succeeded: ok,
            policy,
        }
    }

    /// # Panics
    /// Panics if restart policy parsing regresses.
    #[test]
    fn restart_policy_parsing() {
        assert_eq!(RestartPolicy::from_spec(None), RestartPolicy::Always);
        assert_eq!(
            RestartPolicy::from_spec(Some("Always")),
            RestartPolicy::Always
        );
        assert_eq!(
            RestartPolicy::from_spec(Some("OnFailure")),
            RestartPolicy::OnFailure
        );
        assert_eq!(
            RestartPolicy::from_spec(Some("Never")),
            RestartPolicy::Never
        );
        assert_eq!(RestartPolicy::from_spec(Some("X")), RestartPolicy::Always);
    }

    /// # Panics
    /// Panics if restart policy exit-code rules regress.
    #[test]
    fn restart_policy_allows_restart_rules() {
        assert!(RestartPolicy::Always.allows_restart(0));
        assert!(RestartPolicy::Always.allows_restart(1));
        assert!(!RestartPolicy::OnFailure.allows_restart(0));
        assert!(RestartPolicy::OnFailure.allows_restart(2));
        assert!(!RestartPolicy::Never.allows_restart(0));
        assert!(!RestartPolicy::Never.allows_restart(1));
    }

    /// # Panics
    /// Panics if backoff cap or deadline comparison regresses.
    #[test]
    fn backoff_and_retry_due_boundaries() {
        assert_eq!(backoff_delay_secs(0), 10);
        assert_eq!(backoff_delay_secs(1), 20);
        assert_eq!(backoff_delay_secs(4), 160);
        assert_eq!(backoff_delay_secs(5), 300);
        assert_eq!(backoff_delay_secs(99), 300);
        let fin = 1_000_000_000i64;
        assert!(!retry_due(0, fin, i128::from(fin) + 9_999_999_999));
        assert!(retry_due(0, fin, i128::from(fin) + 10_000_000_000));
    }

    /// # Panics
    /// Panics if container summary phase mapping regresses.
    #[test]
    fn container_summary_target_states() {
        let onf = RestartPolicy::OnFailure;
        let nev = RestartPolicy::Never;
        let alw = RestartPolicy::Always;
        assert_eq!(
            sum(0, 0, 1, 1, onf).target_state(),
            PodRuntimeState::Succeeded
        );
        assert_eq!(
            sum(0, 0, 1, 1, nev).target_state(),
            PodRuntimeState::Succeeded
        );
        assert_eq!(sum(0, 0, 1, 0, nev).target_state(), PodRuntimeState::Failed);
        assert_eq!(
            sum(0, 0, 1, 0, onf).target_state(),
            PodRuntimeState::Running { ready: false }
        );
        assert_eq!(
            sum(0, 0, 1, 1, alw).target_state(),
            PodRuntimeState::Running { ready: false }
        );
        assert_eq!(
            sum(1, 1, 0, 0, alw).target_state(),
            PodRuntimeState::Running { ready: true }
        );
        assert_eq!(
            sum(1, 0, 0, 0, alw).target_state(),
            PodRuntimeState::Running { ready: false }
        );
        assert_eq!(
            sum(0, 0, 0, 0, alw).target_state(),
            PodRuntimeState::Pending
        );
    }

    /// # Panics
    /// Panics if Pod phase strings or readiness checks regress.
    #[test]
    fn pod_state_phases_and_readiness() {
        let err = PodRuntimeState::Error { reason: "x".into() };
        assert_eq!(PodRuntimeState::Pending.phase(), "Pending");
        assert_eq!(PodRuntimeState::SandboxCreating.phase(), "Pending");
        assert_eq!(PodRuntimeState::SandboxReady.phase(), "Pending");
        assert_eq!(PodRuntimeState::ContainersPreparing.phase(), "Pending");
        assert_eq!(err.phase(), "Pending");
        assert_eq!(PodRuntimeState::Running { ready: false }.phase(), "Running");
        assert_eq!(PodRuntimeState::Running { ready: true }.phase(), "Running");
        assert_eq!(PodRuntimeState::Terminating.phase(), "Running");
        assert_eq!(PodRuntimeState::Succeeded.phase(), "Succeeded");
        assert_eq!(PodRuntimeState::Failed.phase(), "Failed");
        assert!(PodRuntimeState::Running { ready: true }.is_ready());
        assert!(!PodRuntimeState::Running { ready: false }.is_ready());
    }

    /// # Panics
    /// Panics if Pod sandbox setup transitions regress.
    #[test]
    fn pod_sandbox_setup_transitions() {
        let (s1, e1) = transition(PodRuntimeState::Pending, PodEvent::EnsureSandbox);
        assert_eq!(s1, PodRuntimeState::SandboxCreating);
        assert_eq!(
            e1,
            vec![PodEffect::PrepareVolumes, PodEffect::CreateSandbox]
        );
        let ev = PodEvent::SandboxCreated {
            sandbox_id: "s1".into(),
        };
        let (s2, e2) = transition(s1, ev);
        assert_eq!(s2, PodRuntimeState::SandboxReady);
        assert_eq!(
            e2,
            vec![PodEffect::ReconcileContainers {
                sandbox_id: "s1".into()
            }]
        );
        let (s3, e3) = transition(s2, PodEvent::VolumesPrepared);
        assert_eq!(s3, PodRuntimeState::ContainersPreparing);
        assert!(e3.is_empty());
        let ev2 = PodEvent::SandboxObserved {
            sandbox_id: "s2".into(),
        };
        assert_eq!(
            transition(PodRuntimeState::Pending, ev2).0,
            PodRuntimeState::SandboxReady
        );
    }

    /// # Panics
    /// Panics if Pod observation transitions regress.
    #[test]
    fn pod_observation_transitions() {
        let rdy = PodEvent::ContainersObserved {
            summary: sum(1, 1, 0, 0, RestartPolicy::Always),
        };
        let unr = PodEvent::ContainersObserved {
            summary: sum(1, 0, 0, 0, RestartPolicy::Always),
        };
        let (s1, e1) = transition(PodRuntimeState::ContainersPreparing, rdy.clone());
        assert_eq!(s1, PodRuntimeState::Running { ready: true });
        assert_eq!(e1.len(), 1);
        let obs = PodEvent::SandboxObserved {
            sandbox_id: "s1".into(),
        };
        let want_fx = vec![PodEffect::ReconcileContainers {
            sandbox_id: "s1".into(),
        }];
        assert_eq!(
            transition(s1.clone(), obs.clone()),
            (PodRuntimeState::Running { ready: true }, want_fx.clone())
        );
        assert_eq!(
            transition(s1, unr.clone()).0,
            PodRuntimeState::Running { ready: false }
        );
        assert_eq!(
            transition(PodRuntimeState::SandboxReady, obs),
            (PodRuntimeState::SandboxReady, want_fx)
        );
        assert_eq!(
            transition(PodRuntimeState::SandboxReady, unr).0,
            PodRuntimeState::Running { ready: false }
        );
        assert_eq!(
            transition(PodRuntimeState::Succeeded, rdy).0,
            PodRuntimeState::Running { ready: true }
        );
    }

    /// # Panics
    /// Panics if Pod deletion transitions regress.
    #[test]
    fn pod_deletion_transitions() {
        let states = [
            PodRuntimeState::Pending,
            PodRuntimeState::SandboxCreating,
            PodRuntimeState::SandboxReady,
            PodRuntimeState::ContainersPreparing,
            PodRuntimeState::Running { ready: true },
            PodRuntimeState::Terminating,
            PodRuntimeState::Succeeded,
            PodRuntimeState::Failed,
            PodRuntimeState::Error { reason: "b".into() },
        ];
        for state in states {
            let (next, fx) = transition(state, PodEvent::DeletionRequested);
            assert_eq!(next, PodRuntimeState::Terminating);
            assert_eq!(fx, vec![PodEffect::RemoveSandboxes]);
        }
        let (t1, fx1) = transition(PodRuntimeState::Terminating, PodEvent::SandboxRemoved);
        assert_eq!(
            (t1, fx1),
            (PodRuntimeState::Terminating, vec![PodEffect::CleanupPodDir])
        );
        let err = PodEvent::ErrorOccurred { reason: "e".into() };
        let (t2, fx2) = transition(PodRuntimeState::Terminating, err);
        assert_eq!(
            (t2, fx2),
            (
                PodRuntimeState::Terminating,
                vec![PodEffect::LogError { reason: "e".into() }]
            )
        );
    }

    /// # Panics
    /// Panics if Pod error transitions regress.
    #[test]
    fn pod_error_transitions() {
        let ev = PodEvent::ErrorOccurred { reason: "p".into() };
        let (err, efx) = transition(PodRuntimeState::SandboxReady, ev);
        assert_eq!(err, PodRuntimeState::Error { reason: "p".into() });
        assert_eq!(efx.len(), 2);
        let retry = transition(err.clone(), PodEvent::EnsureSandbox).0;
        assert_eq!(retry, PodRuntimeState::SandboxCreating);
        let obs = PodEvent::SandboxObserved {
            sandbox_id: "s".into(),
        };
        assert_eq!(
            transition(err.clone(), obs).0,
            PodRuntimeState::SandboxReady
        );
        let (n, f) = transition(err.clone(), PodEvent::SandboxRemoved);
        assert_eq!(n, err);
        assert!(f.is_empty());
    }

    /// # Panics
    /// Panics if ignored Pod events mutate state or emit effects.
    #[test]
    fn pod_ignored_events_preserve_state() {
        for st in [
            PodRuntimeState::Pending,
            PodRuntimeState::SandboxCreating,
            PodRuntimeState::ContainersPreparing,
            PodRuntimeState::Running { ready: false },
            PodRuntimeState::Terminating,
        ] {
            let (next, fx) = transition(st.clone(), PodEvent::VolumesPrepared);
            assert_eq!(next, st);
            assert!(fx.is_empty());
        }
        let (n1, f1) = transition(PodRuntimeState::Succeeded, PodEvent::EnsureSandbox);
        assert_eq!(n1, PodRuntimeState::Succeeded);
        assert!(f1.is_empty());
        let (n2, f2) = transition(PodRuntimeState::SandboxReady, PodEvent::SandboxRemoved);
        assert_eq!(n2, PodRuntimeState::SandboxReady);
        assert!(f2.is_empty());
    }

    /// # Panics
    /// Panics if container startup transitions regress.
    #[test]
    fn container_startup_transitions() {
        let create = vec![ContainerEffect::CreateContainer];
        let start = vec![ContainerEffect::StartContainer];
        let cc = ContainerEvent::CreateContainer;
        let sc = ContainerEvent::StartContainer;
        assert_eq!(
            transition_container(ContainerState::Missing, cc),
            (ContainerState::Created, create.clone())
        );
        assert_eq!(
            transition_container(ContainerState::ImagePulling, cc),
            (ContainerState::ImageReady, create.clone())
        );
        assert_eq!(
            transition_container(ContainerState::ImageReady, cc),
            (ContainerState::Created, create)
        );
        assert_eq!(
            transition_container(ContainerState::Created, sc),
            (ContainerState::Created, start)
        );
    }

    /// # Panics
    /// Panics if container spec-change replace transitions regress.
    #[test]
    fn container_replace_transitions() {
        let rep = vec![
            ContainerEffect::PullImage,
            ContainerEffect::StopContainer,
            ContainerEffect::RemoveContainer,
        ];
        for st in [
            ContainerState::Created,
            ContainerState::Running,
            ContainerState::Exited { code: 2 },
            ContainerState::Backoff,
        ] {
            assert_eq!(
                transition_container(st, ContainerEvent::SpecChanged),
                (ContainerState::ImagePulling, rep.clone())
            );
        }
    }

    /// # Panics
    /// Panics if container exit policy transitions regress.
    #[test]
    fn container_exit_policy_transitions() {
        let ex = |code, same_spec, policy, retry_due| ContainerEvent::Exited {
            code,
            same_spec,
            policy,
            retry_due,
        };
        let r = ContainerState::Running;
        assert_eq!(
            transition_container(r, ex(0, false, RestartPolicy::Never, false)).0,
            ContainerState::ImagePulling
        );
        assert_eq!(
            transition_container(r, ex(0, true, RestartPolicy::OnFailure, true)),
            (ContainerState::Exited { code: 0 }, vec![])
        );
        assert_eq!(
            transition_container(
                ContainerState::Exited { code: 0 },
                ex(3, true, RestartPolicy::Never, false)
            )
            .0,
            ContainerState::Exited { code: 3 }
        );
    }

    /// # Panics
    /// Panics if container restart backoff transitions regress.
    #[test]
    fn container_backoff_and_retry_transitions() {
        let pull = vec![ContainerEffect::PullImage];
        let wait = vec![ContainerEffect::WaitBackoff];
        let ex = |code, same_spec, policy, retry_due| ContainerEvent::Exited {
            code,
            same_spec,
            policy,
            retry_due,
        };
        let r = ContainerState::Running;
        assert_eq!(
            transition_container(r, ex(1, true, RestartPolicy::Always, false)),
            (ContainerState::Backoff, wait)
        );
        assert_eq!(
            transition_container(r, ex(1, true, RestartPolicy::Always, true)),
            (ContainerState::ImagePulling, pull.clone())
        );
        assert_eq!(
            transition_container(
                ContainerState::Running,
                ex(1, true, RestartPolicy::Always, true)
            )
            .1,
            pull
        );
    }

    /// # Panics
    /// Panics if ignored container events mutate state or emit effects.
    #[test]
    fn container_ignored_events_preserve_state() {
        for st in [
            ContainerState::Missing,
            ContainerState::ImagePulling,
            ContainerState::ImageReady,
            ContainerState::Running,
            ContainerState::Exited { code: 7 },
            ContainerState::Backoff,
        ] {
            let (next, fx) = transition_container(st, ContainerEvent::StartContainer);
            assert_eq!(next, st);
            assert!(fx.is_empty());
        }
    }
}
