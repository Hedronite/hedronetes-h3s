//! Event-driven `batch/v1` Job controller.
use super::{active, delete, identity, list, status, template_metadata, text, values, ValueAt};
use crate::Error;
use chrono::{DateTime, Utc};
use futures_util::StreamExt;
use k8s_openapi::api::{batch::v1::Job, core::v1::Pod};
use kube::{
    api::{DeleteParams, PostParams, Preconditions, PropagationPolicy},
    runtime::{controller::Action, watcher, Controller},
    Api, Client, ResourceExt,
};
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};

/// Leader-gated identity used by the Job controller.
pub const JOB_CONTROLLER_ID: &str = "system:h3s:job-controller";

const JOB_NAME_LABEL: &str = "job-name";
const BATCH_JOB_NAME_LABEL: &str = "batch.kubernetes.io/job-name";
const CONTROLLER_UID_LABEL: &str = "controller-uid";
const BATCH_CONTROLLER_UID_LABEL: &str = "batch.kubernetes.io/controller-uid";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct JobSpec {
    completions: i64,
    parallelism: i64,
    backoff_limit: i64,
    active_deadline: Option<i64>,
    ttl_after_finished: Option<i64>,
    suspend: bool,
}

struct PodCounts {
    active: Vec<Value>,
    succeeded: i64,
    failed: i64,
}

type TerminalState = (&'static str, &'static str, &'static str);

struct JobStatusInput<'a> {
    active: usize,
    counts: &'a PodCounts,
    start: Option<String>,
    completion: Option<String>,
    terminal: Option<TerminalState>,
    now_str: &'a str,
}

fn non_negative_i64(val: &Value, default: i64) -> i64 {
    val.as_i64().unwrap_or(default).max(0)
}

fn parse_job_spec(job: &Value) -> JobSpec {
    let spec = job.at("spec");
    JobSpec {
        completions: non_negative_i64(spec.at("completions"), 1),
        parallelism: non_negative_i64(spec.at("parallelism"), 1),
        backoff_limit: non_negative_i64(spec.at("backoffLimit"), 6),
        active_deadline: spec.at("activeDeadlineSeconds").as_i64(),
        ttl_after_finished: spec.at("ttlSecondsAfterFinished").as_i64(),
        suspend: spec.at("suspend").as_bool().unwrap_or(false),
    }
}

fn pod_phase(pod: &Value) -> Option<&str> {
    pod.at("status").at("phase").as_str()
}

fn is_job_owned(pod: &Value, job: &Value) -> bool {
    let Some(uid) = job.at("metadata").at("uid").as_str() else {
        return false;
    };
    let mut owners = values(pod.at("metadata").at("ownerReferences"));
    let Some(owner) = owners.next() else {
        return false;
    };
    owners.next().is_none()
        && owner.at("apiVersion") == "batch/v1"
        && owner.at("kind") == "Job"
        && owner.at("controller") == true
        && owner.at("uid").as_str() == Some(uid)
}

fn record_pod(counts: &mut PodCounts, pod: &Value) {
    match pod_phase(pod) {
        Some("Succeeded") => counts.succeeded += 1,
        Some("Failed") => counts.failed += 1,
        _ if active(pod) => counts.active.push(pod.clone()),
        _ => {}
    }
}

fn classify_pods(job: &Value, pods: &[Value]) -> PodCounts {
    let mut counts = PodCounts {
        active: Vec::new(),
        succeeded: 0,
        failed: 0,
    };
    for pod in pods.iter().filter(|p| is_job_owned(p, job)) {
        record_pod(&mut counts, pod);
    }
    counts
}

fn parse_rfc3339(val: &Value) -> Option<DateTime<Utc>> {
    val.as_str()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
}

fn remaining_secs(
    start: Option<DateTime<Utc>>,
    secs: Option<i64>,
    now: DateTime<Utc>,
) -> Option<i64> {
    let (Some(since), Some(limit)) = (start, secs) else {
        return None;
    };
    let elapsed = now.signed_duration_since(since).num_seconds();
    Some(limit.saturating_sub(elapsed).max(0))
}

fn deadline_exceeded(spec: &JobSpec, start: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    remaining_secs(start, spec.active_deadline, now) == Some(0)
}

fn ttl_expired(spec: &JobSpec, completion: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    remaining_secs(completion, spec.ttl_after_finished, now) == Some(0)
}

fn terminal_state(
    spec: &JobSpec,
    counts: &PodCounts,
    start: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Option<TerminalState> {
    if counts.succeeded >= spec.completions {
        return Some(("Complete", "Completed", "Job reached desired completions"));
    }
    if deadline_exceeded(spec, start, now) {
        return Some((
            "Failed",
            "DeadlineExceeded",
            "Job was active longer than specified deadline",
        ));
    }
    if counts.failed > spec.backoff_limit {
        return Some((
            "Failed",
            "BackoffLimitExceeded",
            "Job has reached the specified backoff limit",
        ));
    }
    None
}

fn bounded_requeue(secs: Option<i64>) -> Action {
    match secs {
        Some(rem) => Action::requeue(Duration::from_secs(u64::try_from(rem.max(1)).unwrap_or(1))),
        None => Action::await_change(),
    }
}

fn next_requeue(
    terminal: bool,
    spec: &JobSpec,
    start: Option<DateTime<Utc>>,
    completion: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Action {
    if terminal {
        return bounded_requeue(remaining_secs(completion, spec.ttl_after_finished, now));
    }
    if spec.suspend {
        return Action::await_change();
    }
    bounded_requeue(remaining_secs(start, spec.active_deadline, now))
}

fn pods_to_create(spec: &JobSpec, counts: &PodCounts, terminal: bool) -> usize {
    if terminal || spec.suspend {
        return 0;
    }
    let remaining = spec.completions.saturating_sub(counts.succeeded).max(0);
    let desired_active = spec.parallelism.min(remaining);
    let active_len = i64::try_from(counts.active.len()).unwrap_or(i64::MAX);
    usize::try_from(desired_active.saturating_sub(active_len).max(0)).unwrap_or(0)
}

fn pods_to_delete<'a>(spec: &JobSpec, counts: &'a PodCounts, terminal: bool) -> &'a [Value] {
    if terminal || spec.suspend {
        return &counts.active;
    }
    let max_active = usize::try_from(spec.parallelism.max(0)).unwrap_or(usize::MAX);
    counts.active.get(max_active..).unwrap_or(&[])
}

fn job_owner_ref(job: &Value) -> Value {
    json!({
        "apiVersion": "batch/v1",
        "kind": "Job",
        "name": job.at("metadata").at("name"),
        "uid": job.at("metadata").at("uid"),
        "controller": true,
        "blockOwnerDeletion": true
    })
}

fn job_pod_labels(job: &Value) -> Value {
    let mut labels = serde_json::Map::new();
    if let Some(tpl) = job
        .at("spec")
        .at("template")
        .at("metadata")
        .at("labels")
        .as_object()
    {
        for (k, v) in tpl {
            labels.insert(k.clone(), v.clone());
        }
    }
    let name = job.at("metadata").at("name").clone();
    let uid = job.at("metadata").at("uid").clone();
    labels.insert(JOB_NAME_LABEL.to_owned(), name.clone());
    labels.insert(BATCH_JOB_NAME_LABEL.to_owned(), name);
    labels.insert(CONTROLLER_UID_LABEL.to_owned(), uid.clone());
    labels.insert(BATCH_CONTROLLER_UID_LABEL.to_owned(), uid);
    Value::Object(labels)
}

fn job_pod_spec(job: &Value) -> Value {
    let mut spec = job.at("spec").at("template").at("spec").clone();
    if let Some(map) = spec.as_object_mut() {
        map.entry("restartPolicy".to_owned())
            .or_insert_with(|| json!("Never"));
    }
    spec
}

/// # Errors
/// Returns `Error::Invalid` when Job metadata or template metadata is incomplete.
fn build_job_pod(job: &Value) -> Result<Value, Error> {
    let name = text(job.at("metadata"), "name")?;
    let namespace = text(job.at("metadata"), "namespace")?;
    let mut meta = template_metadata(job.at("spec").at("template"))?;
    if let Some(map) = meta.as_object_mut() {
        map.insert("generateName".into(), json!(format!("{name}-")));
        map.insert("namespace".into(), json!(namespace));
        map.insert("labels".into(), job_pod_labels(job));
        map.insert("ownerReferences".into(), json!([job_owner_ref(job)]));
    }
    Ok(json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": meta,
        "spec": job_pod_spec(job)
    }))
}

fn job_conditions(existing: &Value, terminal: Option<TerminalState>, now_str: &str) -> Vec<Value> {
    let Some((kind, reason, message)) = terminal else {
        return Vec::new();
    };
    let prev = values(existing.at("conditions")).find(|c| c.at("type") == kind);
    let transition = prev
        .filter(|c| c.at("status") == "True")
        .and_then(|c| c.at("lastTransitionTime").as_str())
        .unwrap_or(now_str);
    vec![json!({
        "type": kind,
        "status": "True",
        "reason": reason,
        "message": message,
        "lastTransitionTime": transition,
        "lastProbeTime": transition
    })]
}

fn build_job_status(existing: &Value, input: &JobStatusInput<'_>) -> Value {
    let mut out = serde_json::Map::new();
    out.insert("active".into(), json!(input.active));
    out.insert("succeeded".into(), json!(input.counts.succeeded));
    out.insert("failed".into(), json!(input.counts.failed));
    if let Some(s) = &input.start {
        out.insert("startTime".into(), json!(s));
    }
    if let Some(c) = &input.completion {
        out.insert("completionTime".into(), json!(c));
    }
    let conds = job_conditions(existing, input.terminal, input.now_str);
    if !conds.is_empty() {
        out.insert("conditions".into(), json!(conds));
    }
    Value::Object(out)
}

/// # Errors
/// Returns API or serialization errors while reading the Job.
async fn live_job(api: &Api<Job>, name: &str) -> Result<Option<Value>, Error> {
    let Some(job) = api.get_opt(name).await? else {
        return Ok(None);
    };
    let val = serde_json::to_value(job)?;
    Ok(active(&val).then_some(val))
}

/// # Errors
/// Returns API errors while deleting Job-owned Pods.
async fn delete_job_pods(pods_api: &Api<Pod>, pods: &[Value]) -> Result<(), Error> {
    for pod in pods {
        delete(pods_api, pod).await?;
    }
    Ok(())
}

/// # Errors
/// Returns API, serialization, or validation errors while creating Job-owned Pods.
async fn create_job_pods(pods_api: &Api<Pod>, job: &Value, count: usize) -> Result<(), Error> {
    for _ in 0..count {
        let pod: Pod = serde_json::from_value(build_job_pod(job)?)?;
        pods_api.create(&PostParams::default(), &pod).await?;
    }
    Ok(())
}

/// # Errors
/// Returns `Error::Invalid` when Job name, uid, or resourceVersion is missing.
fn job_delete_params(job: &Value) -> Result<(String, DeleteParams), Error> {
    let (_, name, uid) = identity(job)?;
    let rv = text(job.at("metadata"), "resourceVersion")?;
    let dp = DeleteParams {
        propagation_policy: Some(PropagationPolicy::Background),
        preconditions: Some(Preconditions {
            uid: Some(uid.into()),
            resource_version: Some(rv.into()),
        }),
        ..Default::default()
    };
    Ok((name.to_owned(), dp))
}

/// # Errors
/// Returns API or identity errors while deleting an expired Job.
async fn delete_expired_job(api: &Api<Job>, job: &Value) -> Result<(), Error> {
    let (name, dp) = job_delete_params(job)?;
    match api.delete(&name, &dp).await {
        Ok(_) => Ok(()),
        Err(kube::Error::Api(e)) if matches!(e.code, 404 | 409) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn resolve_timestamps(
    job: &Value,
    terminal: bool,
    suspend: bool,
    now_str: &str,
) -> (Option<String>, Option<String>) {
    let existing_start = job.at("status").at("startTime").as_str().map(str::to_owned);
    let start = existing_start.or_else(|| (!suspend).then(|| now_str.to_owned()));
    let existing_done = job
        .at("status")
        .at("completionTime")
        .as_str()
        .map(str::to_owned);
    let done = existing_done.or_else(|| terminal.then(|| now_str.to_owned()));
    (start, done)
}

/// # Errors
/// Returns API, serialization, or validation errors while applying Pod changes and status.
async fn apply_job_changes(
    api: &Api<Job>,
    pods_api: &Api<Pod>,
    job: &Value,
    spec: &JobSpec,
    counts: &PodCounts,
    mut input: JobStatusInput<'_>,
) -> Result<(), Error> {
    let terminal = input.terminal.is_some();
    let to_delete = pods_to_delete(spec, counts, terminal);
    let to_create = pods_to_create(spec, counts, terminal);
    delete_job_pods(pods_api, to_delete).await?;
    create_job_pods(pods_api, job, to_create).await?;
    input.active = counts
        .active
        .len()
        .saturating_sub(to_delete.len())
        .saturating_add(to_create);
    status(api, job, build_job_status(job.at("status"), &input)).await
}

/// # Errors
/// Returns API, serialization, or validation errors while reconciling Job state.
async fn reconcile_job_state(
    api: &Api<Job>,
    pods_api: &Api<Pod>,
    job: &Value,
    pods: &[Value],
    now: DateTime<Utc>,
) -> Result<Action, Error> {
    let spec = parse_job_spec(job);
    let counts = classify_pods(job, pods);
    let start_dt = parse_rfc3339(job.at("status").at("startTime"));
    let term = terminal_state(&spec, &counts, start_dt, now);
    let now_str = now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let (start_opt, done_opt) = resolve_timestamps(job, term.is_some(), spec.suspend, &now_str);
    let done_dt = done_opt
        .as_deref()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc));
    if term.is_some() && ttl_expired(&spec, done_dt, now) {
        delete_expired_job(api, job).await?;
        return Ok(Action::await_change());
    }
    let input = JobStatusInput {
        active: counts.active.len(),
        counts: &counts,
        start: start_opt,
        completion: done_opt,
        terminal: term,
        now_str: &now_str,
    };
    apply_job_changes(api, pods_api, job, &spec, &counts, input).await?;
    let next_start = start_dt.or_else(|| (!spec.suspend).then_some(now));
    Ok(next_requeue(
        term.is_some(),
        &spec,
        next_start,
        done_dt,
        now,
    ))
}

/// Reconciles one Job against its owned Pods and returns the next controller action.
///
/// # Errors
/// Returns API, serialization, or validation errors encountered during reconciliation.
pub async fn job_once(client: &Client, namespace: &str, name: &str) -> Result<Action, Error> {
    let api = Api::<Job>::namespaced(client.clone(), namespace);
    let Some(job) = live_job(&api, name).await? else {
        return Ok(Action::await_change());
    };
    let pods_api = Api::<Pod>::namespaced(client.clone(), namespace);
    let pods = list(&pods_api).await?;
    reconcile_job_state(&api, &pods_api, &job, &pods, Utc::now()).await
}

/// Runs the event-driven Job controller watching Jobs and their owned Pods.
///
/// # Errors
/// Returns `Error::Stopped` if the controller stream terminates unexpectedly.
pub async fn run_job_controller(client: Client) -> Result<(), Error> {
    Controller::new(Api::<Job>::all(client.clone()), watcher::Config::default())
        .owns(Api::<Pod>::all(client.clone()), watcher::Config::default())
        .run(
            |job, client: Arc<Client>| async move {
                let ns = job
                    .namespace()
                    .ok_or(Error::Invalid("Job namespace missing"))?;
                job_once(&client, &ns, &job.name_any()).await
            },
            |_, _: &Error, _| Action::requeue(Duration::from_secs(5)),
            Arc::new(client),
        )
        .for_each(|result| async move {
            drop(result);
        })
        .await;
    Err(Error::Stopped)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_job(spec: &Value, status: &Value) -> Value {
        json!({
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {"name": "pi", "namespace": "default", "uid": "j-1", "resourceVersion": "1"},
            "spec": spec,
            "status": status
        })
    }

    fn sample_pod(uid: &str, phase: &str, owner_uid: &str, api_version: &str) -> Value {
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": format!("pi-{uid}"),
                "namespace": "default",
                "uid": uid,
                "resourceVersion": "2",
                "ownerReferences": [{
                    "apiVersion": api_version,
                    "kind": "Job",
                    "name": "pi",
                    "uid": owner_uid,
                    "controller": true
                }]
            },
            "status": {"phase": phase}
        })
    }

    fn base_spec() -> JobSpec {
        JobSpec {
            completions: 2,
            parallelism: 2,
            backoff_limit: 1,
            active_deadline: Some(30),
            ttl_after_finished: Some(45),
            suspend: false,
        }
    }

    /// # Panics
    /// Panics if default Job spec parsing or pod classification drifts.
    #[test]
    fn defaults_and_pod_classification_follow_ownership() {
        let job = sample_job(
            &json!({"template": {"spec": {"containers": []}}}),
            &json!({}),
        );
        let spec = parse_job_spec(&job);
        assert_eq!(spec.completions, 1, "default completions is 1");
        assert_eq!(spec.parallelism, 1, "default parallelism is 1");
        assert_eq!(spec.backoff_limit, 6, "default backoffLimit is 6");
        let mut term = sample_pod("p6", "Running", "j-1", "batch/v1");
        if let Some(m) = term.get_mut("metadata").and_then(Value::as_object_mut) {
            m.insert("deletionTimestamp".into(), json!("2026-01-01T00:00:00Z"));
        }
        let pods = [
            sample_pod("p1", "Succeeded", "j-1", "batch/v1"),
            sample_pod("p2", "Failed", "j-1", "batch/v1"),
            sample_pod("p3", "Running", "j-1", "batch/v1"),
            sample_pod("p4", "Succeeded", "other", "batch/v1"),
            sample_pod("p5", "Succeeded", "j-1", "apps/v1"),
            term,
        ];
        let counts = classify_pods(&job, &pods);
        assert_eq!(counts.succeeded, 1, "only matching succeeded pod");
        assert_eq!(counts.failed, 1, "only matching failed pod");
        assert_eq!(counts.active.len(), 1, "only matching active pod");
    }

    /// # Panics
    /// Panics if completion, deadline, or backoff decisions drift.
    #[test]
    fn terminal_state_checks_completion_deadline_and_backoff() {
        let t0 = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let t60 = t0 + chrono::Duration::seconds(60);
        let spec = base_spec();
        let ok = PodCounts {
            active: vec![],
            succeeded: 2,
            failed: 0,
        };
        let dl = PodCounts {
            active: vec![],
            succeeded: 0,
            failed: 0,
        };
        let bo = PodCounts {
            active: vec![],
            succeeded: 0,
            failed: 2,
        };
        assert_eq!(
            terminal_state(&spec, &ok, Some(t0), t60).map(|t| t.0),
            Some("Complete"),
            "complete wins"
        );
        assert_eq!(
            terminal_state(&spec, &dl, Some(t0), t60).map(|t| t.1),
            Some("DeadlineExceeded"),
            "deadline exceeded"
        );
        assert_eq!(
            terminal_state(&spec, &bo, Some(t60), t60).map(|t| t.1),
            Some("BackoffLimitExceeded"),
            "backoff exceeded"
        );
    }

    /// # Panics
    /// Panics if TTL expiry, requeue timing, or suspend handling drifts.
    #[test]
    fn ttl_requeue_and_suspend_behave_deterministically() {
        let t0 = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let t60 = t0 + chrono::Duration::seconds(60);
        let spec = base_spec();
        let empty = PodCounts {
            active: vec![],
            succeeded: 0,
            failed: 0,
        };
        assert!(ttl_expired(&spec, Some(t0), t60), "ttl expired at 60 > 45");
        assert!(!ttl_expired(&spec, Some(t60), t60), "ttl not expired at 0");
        assert_eq!(
            next_requeue(true, &spec, Some(t0), Some(t60), t60),
            Action::requeue(Duration::from_secs(45)),
            "ttl requeue"
        );
        assert_eq!(
            next_requeue(false, &spec, Some(t60), None, t60),
            Action::requeue(Duration::from_secs(30)),
            "deadline requeue"
        );
        let susp = JobSpec {
            suspend: true,
            active_deadline: None,
            ttl_after_finished: None,
            ..spec
        };
        assert_eq!(
            next_requeue(false, &susp, Some(t0), None, t60),
            Action::await_change(),
            "suspend awaits change"
        );
        assert_eq!(pods_to_create(&susp, &empty, false), 0, "suspend creates 0");
    }

    /// # Panics
    /// Panics if `pods_to_create` or `pods_to_delete` math drifts.
    #[test]
    fn scaling_respects_parallelism_completions_and_terminal() {
        let spec = JobSpec {
            completions: 3,
            parallelism: 2,
            backoff_limit: 2,
            active_deadline: None,
            ttl_after_finished: None,
            suspend: false,
        };
        let counts = PodCounts {
            active: vec![sample_pod("p1", "Running", "j-1", "batch/v1")],
            succeeded: 1,
            failed: 0,
        };
        assert_eq!(pods_to_create(&spec, &counts, false), 1, "min(2,3-1)-1=1");
        let excess = PodCounts {
            active: vec![
                sample_pod("a", "Running", "j-1", "batch/v1"),
                sample_pod("b", "Running", "j-1", "batch/v1"),
                sample_pod("c", "Running", "j-1", "batch/v1"),
            ],
            succeeded: 0,
            failed: 0,
        };
        assert_eq!(
            pods_to_delete(&spec, &excess, false).len(),
            1,
            "trim excess"
        );
        assert_eq!(pods_to_delete(&spec, &excess, true).len(), 3, "trim all");
    }

    /// # Panics
    /// Panics if `build_job_pod` labels/defaults or `job_conditions` transition handling drift.
    #[test]
    fn pod_template_and_conditions_preserve_contract() {
        let job = sample_job(
            &json!({"template": {"metadata": {"labels": {"app": "pi"}}, "spec": {"containers": [{"name": "c", "image": "img"}]}}}),
            &json!({}),
        );
        let built = build_job_pod(&job).unwrap();
        assert_eq!(
            built.pointer("/metadata/labels/job-name"),
            Some(&json!("pi")),
            "job-name label"
        );
        assert_eq!(
            built.pointer("/metadata/labels/batch.kubernetes.io~1controller-uid"),
            Some(&json!("j-1")),
            "controller-uid label"
        );
        assert_eq!(
            built.pointer("/spec/restartPolicy"),
            Some(&json!("Never")),
            "default restartPolicy"
        );
        let existing = json!({"conditions": [{"type": "Complete", "status": "True", "lastTransitionTime": "2026-01-01T00:00:00Z"}]});
        let conds = job_conditions(
            &existing,
            Some(("Complete", "Completed", "ok")),
            "2026-01-02T00:00:00Z",
        );
        assert_eq!(
            conds.first().and_then(|c| c.get("lastTransitionTime")),
            Some(&json!("2026-01-01T00:00:00Z")),
            "preserves transition time"
        );
    }

    /// # Panics
    /// Panics if timestamp parsing, backoff boundary, or active trimming drifts.
    #[test]
    fn boundaries_and_rfc3339_hold() {
        assert!(
            parse_rfc3339(&json!("2026-01-01T00:00:00Z")).is_some(),
            "parses valid rfc3339"
        );
        let spec = JobSpec {
            completions: 2,
            parallelism: 2,
            backoff_limit: 1,
            active_deadline: None,
            ttl_after_finished: None,
            suspend: false,
        };
        let at_limit = PodCounts {
            active: vec![
                sample_pod("a", "Running", "j-1", "batch/v1"),
                sample_pod("b", "Running", "j-1", "batch/v1"),
            ],
            succeeded: 0,
            failed: 1,
        };
        assert!(
            terminal_state(&spec, &at_limit, None, Utc::now()).is_none(),
            "failed == backoffLimit is not Failed"
        );
        assert!(
            pods_to_delete(&spec, &at_limit, false).is_empty(),
            "active == parallelism deletes 0"
        );
    }

    /// # Panics
    /// Panics if status fields or condition presence drift.
    #[test]
    fn build_job_status_sets_fields_and_conditions() {
        let counts = PodCounts {
            active: vec![],
            succeeded: 0,
            failed: 1,
        };
        let st_in = JobStatusInput {
            active: 2,
            counts: &counts,
            start: Some("s".into()),
            completion: None,
            terminal: None,
            now_str: "n",
        };
        let st = build_job_status(&json!({}), &st_in);
        assert_eq!(st.get("active"), Some(&json!(2)), "status carries active");
        assert!(
            st.get("conditions").is_none(),
            "non-terminal omits conditions"
        );
        let term = Some(("Complete", "Completed", "ok"));
        let term_in = JobStatusInput {
            active: 0,
            counts: &counts,
            start: Some("s".into()),
            completion: Some("c".into()),
            terminal: term,
            now_str: "n",
        };
        assert!(
            build_job_status(&json!({}), &term_in)
                .get("conditions")
                .is_some(),
            "terminal sets conditions"
        );
    }

    /// # Panics
    /// Panics if timestamp resolution or delete params drift.
    #[test]
    fn timestamps_and_delete_params_hold() {
        let job = sample_job(&json!({}), &json!({}));
        assert_eq!(
            resolve_timestamps(&job, false, true, "now").0,
            None,
            "suspend leaves startTime None"
        );
        assert_eq!(
            resolve_timestamps(&job, false, false, "now").0.as_deref(),
            Some("now"),
            "active sets startTime"
        );
        let (_, dp) = job_delete_params(&job).unwrap();
        assert_eq!(
            dp.propagation_policy,
            Some(PropagationPolicy::Background),
            "background delete policy"
        );
        assert!(dp.preconditions.is_some(), "delete sets preconditions");
    }
}

#[cfg(test)]
mod api_tests {
    use super::*;
    use crate::test_support::MockApi;

    fn list_body(items: &[Value]) -> Value {
        json!({"apiVersion": "v1", "kind": "List", "metadata": {"resourceVersion": "1"}, "items": items})
    }

    fn job_fixture(spec: &Value, status: &Value) -> Value {
        json!({
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {"name": "pi", "namespace": "default", "uid": "j-1", "resourceVersion": "1"},
            "spec": spec,
            "status": status
        })
    }

    /// # Panics
    /// Panics if `job_once` misses pod creation or status updates.
    #[tokio::test]
    async fn job_once_creates_pods_and_updates_status() {
        let api = MockApi::start().await;
        let job = job_fixture(
            &json!({"completions": 1, "parallelism": 1, "template": {"metadata": {"labels": {"app": "pi"}}, "spec": {"containers": [{"name": "c", "image": "img"}]}}}),
            &json!({}),
        );
        api.route(
            "GET",
            "/apis/batch/v1/namespaces/default/jobs/pi",
            200,
            job.clone(),
        );
        api.route(
            "GET",
            "/api/v1/namespaces/default/pods",
            200,
            list_body(&[]),
        );
        api.route("POST", "/api/v1/namespaces/default/pods", 201, json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"pi-1","namespace":"default"}}));
        api.route(
            "PUT",
            "/apis/batch/v1/namespaces/default/jobs/pi/status",
            200,
            job,
        );
        let action = job_once(&api.client, "default", "pi").await.unwrap();
        assert_eq!(action, Action::await_change(), "no timer pending");
        let reqs = api.requests();
        assert!(
            reqs.iter()
                .any(|(m, p, _)| m == "POST" && p.ends_with("/pods")),
            "creates pod"
        );
        assert!(
            reqs.iter()
                .any(|(m, p, _)| m == "PUT" && p.ends_with("/jobs/pi/status")),
            "updates status"
        );
    }

    /// # Panics
    /// Panics if TTL-expired completed Jobs are not deleted.
    #[tokio::test]
    async fn job_once_deletes_ttl_expired_completed_job() {
        let done_api = MockApi::start().await;
        let done_job = job_fixture(
            &json!({"completions": 1, "ttlSecondsAfterFinished": 0, "template": {"spec": {"containers": []}}}),
            &json!({"startTime": "2026-01-01T00:00:00Z", "completionTime": "2026-01-01T00:00:01Z"}),
        );
        let succeeded = json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"pi-ok","namespace":"default","uid":"u1","ownerReferences":[{"apiVersion":"batch/v1","kind":"Job","name":"pi","uid":"j-1","controller":true}]},"status":{"phase":"Succeeded"}});
        done_api.route(
            "GET",
            "/apis/batch/v1/namespaces/default/jobs/pi",
            200,
            done_job,
        );
        done_api.route(
            "GET",
            "/api/v1/namespaces/default/pods",
            200,
            list_body(&[succeeded]),
        );
        done_api.route(
            "DELETE",
            "/apis/batch/v1/namespaces/default/jobs/pi",
            200,
            json!({"kind":"Status","status":"Success"}),
        );
        let done_action = job_once(&done_api.client, "default", "pi").await.unwrap();
        assert_eq!(
            done_action,
            Action::await_change(),
            "deleted job awaits change"
        );
        assert!(
            done_api
                .requests()
                .iter()
                .any(|(m, p, _)| m == "DELETE" && p.ends_with("/jobs/pi")),
            "ttl deletes job"
        );
    }

    /// # Panics
    /// Panics if missing jobs issue writes or `run_job_controller` returns early.
    #[tokio::test]
    async fn missing_job_noops_and_controller_stays_pending() {
        let missing = MockApi::start().await;
        assert_eq!(
            job_once(&missing.client, "default", "pi").await.unwrap(),
            Action::await_change(),
            "404 returns await_change"
        );
        assert_eq!(missing.requests().len(), 1, "only GET job on 404");

        let api = MockApi::start().await;
        let mut task = tokio::spawn(run_job_controller(api.client.clone()));
        let outcome = tokio::time::timeout(Duration::from_millis(80), &mut task).await;
        assert!(outcome.is_err(), "job controller returned early");
        task.abort();
        drop(task.await);
    }

    fn seed_suspend_routes(api: &MockApi) {
        let sj = job_fixture(
            &json!({"suspend": true, "template": {"spec": {"containers": []}}}),
            &json!({}),
        );
        let pod = json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"pi-run","namespace":"default","uid":"u1","resourceVersion":"2","ownerReferences":[{"apiVersion":"batch/v1","kind":"Job","name":"pi","uid":"j-1","controller":true}]},"status":{"phase":"Running"}});
        api.route(
            "GET",
            "/apis/batch/v1/namespaces/default/jobs/pi",
            200,
            sj.clone(),
        );
        api.route(
            "GET",
            "/api/v1/namespaces/default/pods",
            200,
            list_body(&[pod]),
        );
        api.route(
            "DELETE",
            "/api/v1/namespaces/default/pods/pi-run",
            200,
            json!({"kind":"Status","status":"Success"}),
        );
        api.route(
            "PUT",
            "/apis/batch/v1/namespaces/default/jobs/pi/status",
            200,
            sj,
        );
    }

    /// # Panics
    /// Panics if suspended Jobs fail to delete active Pods.
    #[tokio::test]
    async fn suspend_deletes_active_pods() {
        let api = MockApi::start().await;
        seed_suspend_routes(&api);
        let act = job_once(&api.client, "default", "pi").await.unwrap();
        assert_eq!(act, Action::await_change(), "suspend awaits");
        let reqs = api.requests();
        assert!(
            reqs.iter()
                .any(|(m, p, _)| m == "DELETE" && p.ends_with("/pods/pi-run")),
            "deletes pod"
        );
    }

    /// # Panics
    /// Panics if active deadline does not schedule a bounded requeue.
    #[tokio::test]
    async fn active_deadline_schedules_bounded_requeue() {
        let api = MockApi::start().await;
        let dl_job = job_fixture(
            &json!({"completions": 1, "activeDeadlineSeconds": 30, "template": {"spec": {"containers": []}}}),
            &json!({}),
        );
        let jobs = Api::<Job>::namespaced(api.client.clone(), "default");
        let pods = Api::<Pod>::namespaced(api.client.clone(), "default");
        api.route("POST", "/api/v1/namespaces/default/pods", 201, json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"pi-1","namespace":"default"}}));
        api.route(
            "PUT",
            "/apis/batch/v1/namespaces/default/jobs/pi/status",
            200,
            dl_job.clone(),
        );
        let act = reconcile_job_state(&jobs, &pods, &dl_job, &[], Utc::now())
            .await
            .unwrap();
        assert_eq!(
            act,
            Action::requeue(Duration::from_secs(30)),
            "active deadline requeues"
        );
    }

    /// # Panics
    /// Panics if a non-terminal Job with a past `completionTime` and `ttlSecondsAfterFinished: 0` is deleted.
    #[tokio::test]
    async fn non_terminal_job_with_stale_completion_time_is_not_ttl_deleted() {
        let api = MockApi::start().await;
        let spec = json!({"completions": 1, "ttlSecondsAfterFinished": 0, "template": {"spec": {"containers": []}}});
        let status =
            json!({"startTime": "2026-01-01T00:00:00Z", "completionTime": "2026-01-01T00:00:01Z"});
        let job = job_fixture(&spec, &status);
        let jobs = Api::<Job>::namespaced(api.client.clone(), "default");
        let pods = Api::<Pod>::namespaced(api.client.clone(), "default");
        api.route("POST", "/api/v1/namespaces/default/pods", 201, json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"pi-1","namespace":"default"}}));
        api.route(
            "PUT",
            "/apis/batch/v1/namespaces/default/jobs/pi/status",
            200,
            job.clone(),
        );
        let act = reconcile_job_state(&jobs, &pods, &job, &[], Utc::now())
            .await
            .unwrap();
        assert_eq!(
            act,
            Action::await_change(),
            "non-terminal job awaits change"
        );
        let reqs = api.requests();
        assert!(
            !reqs
                .iter()
                .any(|(m, p, _)| m == "DELETE" && p.ends_with("/jobs/pi")),
            "must not TTL-delete non-terminal job"
        );
        assert!(
            reqs.iter()
                .any(|(m, p, _)| m == "POST" && p.ends_with("/pods")),
            "still creates missing pod"
        );
    }

    /// # Panics
    /// Panics if `delete_expired_job` mishandles 404, 409, or 500 API responses.
    #[tokio::test]
    async fn delete_expired_job_ignores_404_409_and_surfaces_500() {
        let job = job_fixture(&json!({}), &json!({}));
        for (code, want_ok) in [(404, true), (409, true), (500, false)] {
            let api = MockApi::start().await;
            api.route("DELETE", "/apis/batch/v1/namespaces/default/jobs/pi", code, json!({"kind":"Status","status":"Failure","code":code,"reason":"Err","message":"e"}));
            let jobs = Api::<Job>::namespaced(api.client, "default");
            assert_eq!(
                delete_expired_job(&jobs, &job).await.is_ok(),
                want_ok,
                "status code {code}"
            );
        }
    }
}
