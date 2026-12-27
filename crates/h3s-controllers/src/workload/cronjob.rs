//! Event-driven `batch/v1` CronJob controller.
use super::{active, cron::CronSchedule, delete, list, status, text, values, ValueAt};
use crate::Error;
use chrono::{DateTime, Utc};
use futures_util::StreamExt;
use k8s_openapi::api::batch::v1::{CronJob, Job};
use kube::{
    api::PostParams,
    runtime::{controller::Action, watcher, Controller},
    Api, Client, ResourceExt,
};
use serde_json::{json, Value};
use std::{cmp::Ordering, sync::Arc, time::Duration};

/// Leader-gated identity used by the CronJob controller.
pub const CRONJOB_CONTROLLER_ID: &str = "system:h3s:cronjob-controller";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum JobOutcome {
    Active,
    Succeeded,
    Failed,
}

struct JobBuckets<'a> {
    active: Vec<&'a Value>,
    succeeded: Vec<&'a Value>,
    failed: Vec<&'a Value>,
}

fn is_cronjob_owned(job: &Value, cj: &Value) -> bool {
    let Some(uid) = cj.at("metadata").at("uid").as_str() else {
        return false;
    };
    let mut owners = values(job.at("metadata").at("ownerReferences"));
    let Some(owner) = owners.next() else {
        return false;
    };
    owners.next().is_none()
        && owner.at("apiVersion") == "batch/v1"
        && owner.at("kind") == "CronJob"
        && owner.at("controller") == true
        && owner.at("uid").as_str() == Some(uid)
}

fn has_true_condition(job: &Value, kind: &str) -> bool {
    values(job.at("status").at("conditions"))
        .any(|c| c.at("type") == kind && c.at("status") == "True")
}

fn job_outcome(job: &Value) -> JobOutcome {
    if has_true_condition(job, "Complete") {
        JobOutcome::Succeeded
    } else if has_true_condition(job, "Failed") {
        JobOutcome::Failed
    } else {
        JobOutcome::Active
    }
}

fn record_job<'a>(buckets: &mut JobBuckets<'a>, job: &'a Value) {
    match job_outcome(job) {
        JobOutcome::Succeeded => buckets.succeeded.push(job),
        JobOutcome::Failed => buckets.failed.push(job),
        JobOutcome::Active if active(job) => buckets.active.push(job),
        JobOutcome::Active => {}
    }
}

fn bucket_jobs<'a>(cj: &Value, jobs: &'a [Value]) -> JobBuckets<'a> {
    let mut buckets = JobBuckets {
        active: Vec::new(),
        succeeded: Vec::new(),
        failed: Vec::new(),
    };
    for job in jobs.iter().filter(|j| is_cronjob_owned(j, cj)) {
        record_job(&mut buckets, job);
    }
    buckets
}

fn parse_ts(val: &Value) -> Option<DateTime<Utc>> {
    val.as_str()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
}

fn fmt_ts(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn deadline_allows(cj: &Value, due: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    let Some(secs) = cj.at("spec").at("startingDeadlineSeconds").as_i64() else {
        return true;
    };
    now.signed_duration_since(due).num_seconds() <= secs.max(0)
}

fn cronjob_job_name(cj_name: &str, due: DateTime<Utc>) -> String {
    format!("{cj_name}-{}", due.timestamp().div_euclid(60))
}

fn job_owner_ref(cj: &Value) -> Value {
    json!({
        "apiVersion": "batch/v1",
        "kind": "CronJob",
        "name": cj.at("metadata").at("name"),
        "uid": cj.at("metadata").at("uid"),
        "controller": true,
        "blockOwnerDeletion": true
    })
}

/// # Errors
/// Returns `Error::Invalid` when CronJob metadata is missing name or namespace.
fn build_cron_job(cj: &Value, due: DateTime<Utc>) -> Result<Value, Error> {
    let name = text(cj.at("metadata"), "name")?;
    let namespace = text(cj.at("metadata"), "namespace")?;
    let mut meta = cj
        .at("spec")
        .at("jobTemplate")
        .at("metadata")
        .as_object()
        .cloned()
        .unwrap_or_default();
    meta.insert("name".into(), json!(cronjob_job_name(name, due)));
    meta.insert("namespace".into(), json!(namespace));
    meta.insert("ownerReferences".into(), json!([job_owner_ref(cj)]));
    Ok(json!({
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": Value::Object(meta),
        "spec": cj.at("spec").at("jobTemplate").at("spec").clone()
    }))
}

fn history_limit(cj: &Value, key: &str, default: usize) -> usize {
    cj.at("spec")
        .at(key)
        .as_i64()
        .and_then(|v| usize::try_from(v.max(0)).ok())
        .unwrap_or(default)
}

fn cmp_oldest_first(a: &Value, b: &Value) -> Ordering {
    let ta = a
        .at("metadata")
        .at("creationTimestamp")
        .as_str()
        .unwrap_or("");
    let tb = b
        .at("metadata")
        .at("creationTimestamp")
        .as_str()
        .unwrap_or("");
    ta.cmp(tb).then_with(|| {
        let na = a.at("metadata").at("name").as_str().unwrap_or("");
        let nb = b.at("metadata").at("name").as_str().unwrap_or("");
        na.cmp(nb)
    })
}

fn select_pruned<'a>(jobs: &[&'a Value], limit: usize) -> Vec<&'a Value> {
    if jobs.len() <= limit {
        return Vec::new();
    }
    let mut sorted = jobs.to_vec();
    sorted.sort_by(|a, b| cmp_oldest_first(a, b));
    sorted.into_iter().take(jobs.len() - limit).collect()
}

fn active_refs(jobs: &[&Value]) -> Vec<Value> {
    jobs.iter()
        .map(|j| {
            json!({
                "apiVersion": "batch/v1",
                "kind": "Job",
                "name": j.at("metadata").at("name"),
                "namespace": j.at("metadata").at("namespace"),
                "uid": j.at("metadata").at("uid")
            })
        })
        .collect()
}

fn latest_success_time(cj: &Value, succeeded: &[&Value]) -> Option<String> {
    let mut best = parse_ts(cj.at("status").at("lastSuccessfulTime"));
    for job in succeeded {
        if let Some(done) = parse_ts(job.at("status").at("completionTime")) {
            best = best.max(Some(done));
        }
    }
    best.map(fmt_ts)
}

fn build_cronjob_status(
    cj: &Value,
    active_jobs: &[&Value],
    scheduled: Option<DateTime<Utc>>,
    succeeded: &[&Value],
) -> Value {
    let mut out = serde_json::Map::new();
    let refs = active_refs(active_jobs);
    if !refs.is_empty() {
        out.insert("active".into(), json!(refs));
    }
    if let Some(ts) = scheduled.map(fmt_ts) {
        out.insert("lastScheduleTime".into(), json!(ts));
    }
    if let Some(ts) = latest_success_time(cj, succeeded) {
        out.insert("lastSuccessfulTime".into(), json!(ts));
    }
    Value::Object(out)
}

/// # Errors
/// Returns API or serialization errors while reading the CronJob.
async fn live_cronjob(api: &Api<CronJob>, name: &str) -> Result<Option<Value>, Error> {
    let Some(cj) = api.get_opt(name).await? else {
        return Ok(None);
    };
    let val = serde_json::to_value(cj)?;
    Ok(active(&val).then_some(val))
}

/// # Errors
/// Returns API errors while deleting expired history Jobs.
async fn delete_jobs(jobs_api: &Api<Job>, list: &[&Value]) -> Result<(), Error> {
    for job in list {
        delete(jobs_api, job).await?;
    }
    Ok(())
}

/// # Errors
/// Returns API errors while pruning succeeded or failed Job history.
async fn prune_history(
    jobs_api: &Api<Job>,
    cj: &Value,
    buckets: &JobBuckets<'_>,
) -> Result<(), Error> {
    let ok_lim = history_limit(cj, "successfulJobsHistoryLimit", 3);
    let fail_lim = history_limit(cj, "failedJobsHistoryLimit", 1);
    delete_jobs(jobs_api, &select_pruned(&buckets.succeeded, ok_lim)).await?;
    delete_jobs(jobs_api, &select_pruned(&buckets.failed, fail_lim)).await
}

/// # Errors
/// Returns any non-409 API error from Job creation.
fn ignore_conflict(res: Result<Job, kube::Error>) -> Result<(), Error> {
    match res {
        Ok(_) => Ok(()),
        Err(kube::Error::Api(e)) if e.code == 409 => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// # Errors
/// Returns API or validation errors while creating a scheduled Job.
async fn create_job_idempotent(
    jobs_api: &Api<Job>,
    cj: &Value,
    due: DateTime<Utc>,
) -> Result<(), Error> {
    let job: Job = serde_json::from_value(build_cron_job(cj, due)?)?;
    ignore_conflict(jobs_api.create(&PostParams::default(), &job).await)
}

/// # Errors
/// Returns API errors when `Replace` policy deletes active Jobs.
async fn enforce_concurrency(
    jobs_api: &Api<Job>,
    cj: &Value,
    active_jobs: &[&Value],
) -> Result<bool, Error> {
    let policy = cj
        .at("spec")
        .at("concurrencyPolicy")
        .as_str()
        .unwrap_or("Allow");
    if policy == "Forbid" && !active_jobs.is_empty() {
        return Ok(false);
    }
    if policy == "Replace" {
        delete_jobs(jobs_api, active_jobs).await?;
    }
    Ok(true)
}

/// # Errors
/// Returns API or validation errors while enforcing concurrency policy and creating the Job.
async fn schedule_due(
    jobs_api: &Api<Job>,
    cj: &Value,
    active_jobs: &[&Value],
    due: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<bool, Error> {
    if !deadline_allows(cj, due, now) {
        return Ok(false);
    }
    if !enforce_concurrency(jobs_api, cj, active_jobs).await? {
        return Ok(false);
    }
    create_job_idempotent(jobs_api, cj, due).await?;
    Ok(true)
}

/// # Errors
/// Returns API or validation errors when scheduling the latest due Job.
async fn maybe_schedule(
    jobs_api: &Api<Job>,
    cj: &Value,
    active_jobs: &[&Value],
    schedule: &CronSchedule,
    now: DateTime<Utc>,
) -> Result<Option<DateTime<Utc>>, Error> {
    let prev = parse_ts(cj.at("status").at("lastScheduleTime"));
    if cj.at("spec").at("suspend").as_bool().unwrap_or(false) {
        return Ok(prev);
    }
    let since = prev
        .or_else(|| parse_ts(cj.at("metadata").at("creationTimestamp")))
        .unwrap_or(now);
    let Some(due) = schedule.latest_due(since, now) else {
        return Ok(prev);
    };
    if schedule_due(jobs_api, cj, active_jobs, due, now).await? {
        Ok(Some(due))
    } else {
        Ok(prev)
    }
}

fn next_wait(schedule: &CronSchedule, suspend: bool, now: DateTime<Utc>) -> Option<Duration> {
    if suspend {
        return None;
    }
    let next = schedule.next_after(now)?;
    let secs = next.signed_duration_since(now).num_seconds().max(1);
    u64::try_from(secs).ok().map(Duration::from_secs)
}

/// # Errors
/// Returns API or validation errors while pruning history and scheduling due Jobs.
async fn sync_cronjob_jobs(
    api: &Api<CronJob>,
    jobs_api: &Api<Job>,
    cj: &Value,
    schedule: &CronSchedule,
    now: DateTime<Utc>,
) -> Result<(), Error> {
    let jobs = list(jobs_api).await?;
    let buckets = bucket_jobs(cj, &jobs);
    prune_history(jobs_api, cj, &buckets).await?;
    let scheduled = maybe_schedule(jobs_api, cj, &buckets.active, schedule, now).await?;
    let desired = build_cronjob_status(cj, &buckets.active, scheduled, &buckets.succeeded);
    status(api, cj, desired).await
}

/// # Errors
/// Returns API, serialization, schedule parsing, or validation errors.
async fn reconcile_live_cronjob(
    api: &Api<CronJob>,
    jobs_api: &Api<Job>,
    cj: &Value,
    now: DateTime<Utc>,
) -> Result<Option<Duration>, Error> {
    let schedule = CronSchedule::parse(text(cj.at("spec"), "schedule")?)?;
    sync_cronjob_jobs(api, jobs_api, cj, &schedule, now).await?;
    let suspend = cj.at("spec").at("suspend").as_bool().unwrap_or(false);
    Ok(next_wait(&schedule, suspend, now))
}

/// Reconciles one CronJob against its owned Jobs and returns the optional wait until next tick.
///
/// # Errors
/// Returns API, serialization, schedule parsing, or validation errors.
pub async fn cronjob_once(
    client: &Client,
    namespace: &str,
    name: &str,
    now: DateTime<Utc>,
) -> Result<Option<Duration>, Error> {
    let api = Api::<CronJob>::namespaced(client.clone(), namespace);
    let Some(cj) = live_cronjob(&api, name).await? else {
        return Ok(None);
    };
    let jobs_api = Api::<Job>::namespaced(client.clone(), namespace);
    reconcile_live_cronjob(&api, &jobs_api, &cj, now).await
}

/// Reconciles one CronJob at the supplied Unix epoch timestamp (UTC seconds).
///
/// # Errors
/// Returns API, serialization, schedule parsing, validation, or invalid-timestamp errors.
pub async fn cronjob_once_at_epoch(
    client: &Client,
    namespace: &str,
    name: &str,
    unix_secs: i64,
) -> Result<Option<Duration>, Error> {
    let now = DateTime::<Utc>::from_timestamp(unix_secs, 0)
        .ok_or(Error::Invalid("invalid unix timestamp"))?;
    cronjob_once(client, namespace, name, now).await
}

/// Runs the event-driven CronJob controller watching CronJobs and their owned Jobs.
///
/// # Errors
/// Returns `Error::Stopped` if the controller stream terminates unexpectedly.
pub async fn run_cronjob_controller(client: Client) -> Result<(), Error> {
    Controller::new(
        Api::<CronJob>::all(client.clone()),
        watcher::Config::default(),
    )
    .owns(Api::<Job>::all(client.clone()), watcher::Config::default())
    .run(
        |cj, client: Arc<Client>| async move {
            let ns = cj
                .namespace()
                .ok_or(Error::Invalid("CronJob namespace missing"))?;
            let wait = cronjob_once(&client, &ns, &cj.name_any(), Utc::now()).await?;
            Ok(wait.map_or_else(Action::await_change, Action::requeue))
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
    use crate::test_support::MockApi;
    use chrono::TimeZone;

    /// # Panics
    /// Panics if the literal UTC timestamp is invalid.
    fn utc(y: i32, m: u32, d: u32, h: u32, min: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, m, d, h, min, 0).single().unwrap()
    }

    fn sample_cj(policy: &str, suspend: bool) -> Value {
        json!({
            "apiVersion": "batch/v1",
            "kind": "CronJob",
            "metadata": {"name": "nightly", "namespace": "default", "uid": "cj-1", "resourceVersion": "1", "creationTimestamp": "2026-01-01T00:00:00Z"},
            "spec": {
                "schedule": "*/5 * * * *",
                "concurrencyPolicy": policy,
                "suspend": suspend,
                "successfulJobsHistoryLimit": 2,
                "failedJobsHistoryLimit": 1,
                "jobTemplate": {"metadata": {"labels": {"app": "n"}}, "spec": {"template": {"spec": {"containers": []}}}}
            },
            "status": {}
        })
    }

    fn sample_job(name: &str, created: &str, cond: Option<&str>, done: Option<&str>) -> Value {
        let mut st = serde_json::Map::new();
        if let Some(c) = cond {
            st.insert("conditions".into(), json!([{"type": c, "status": "True"}]));
        }
        if let Some(d) = done {
            st.insert("completionTime".into(), json!(d));
        }
        json!({
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {
                "name": name,
                "namespace": "default",
                "uid": format!("u-{name}"),
                "resourceVersion": "2",
                "creationTimestamp": created,
                "ownerReferences": [{"apiVersion": "batch/v1", "kind": "CronJob", "name": "nightly", "uid": "cj-1", "controller": true}]
            },
            "status": Value::Object(st)
        })
    }

    fn list_body(items: &[Value]) -> Value {
        json!({"apiVersion": "v1", "kind": "List", "metadata": {"resourceVersion": "1"}, "items": items})
    }

    /// # Panics
    /// Panics if history selection, ownership, or deterministic naming drifts.
    #[test]
    fn helpers_bucket_sort_prune_and_name_deterministically() {
        let cj = sample_cj("Allow", false);
        let j1 = sample_job(
            "a",
            "2026-01-01T00:05:00Z",
            Some("Complete"),
            Some("2026-01-01T00:06:00Z"),
        );
        let j2 = sample_job(
            "b",
            "2026-01-01T00:10:00Z",
            Some("Complete"),
            Some("2026-01-01T00:11:00Z"),
        );
        let j3 = sample_job("c", "2026-01-01T00:15:00Z", Some("Failed"), None);
        let j4 = sample_job("d", "2026-01-01T00:20:00Z", None, None);
        let jobs = [j1, j2, j3, j4];
        let b = bucket_jobs(&cj, &jobs);
        assert_eq!(
            (b.succeeded.len(), b.failed.len(), b.active.len()),
            (2, 1, 1),
            "buckets"
        );
        assert_eq!(
            select_pruned(&b.succeeded, 1)
                .first()
                .and_then(|j| j.pointer("/metadata/name")),
            Some(&json!("a")),
            "oldest"
        );
        assert_eq!(
            cronjob_job_name("nightly", utc(2026, 1, 1, 0, 5)),
            "nightly-29453765",
            "name"
        );
        let st = build_cronjob_status(&cj, &b.active, Some(utc(2026, 1, 1, 0, 5)), &b.succeeded);
        assert_eq!(
            st.get("lastSuccessfulTime"),
            Some(&json!("2026-01-01T00:11:00Z")),
            "lastSuccess"
        );
    }

    fn bad_owner_job(good: &Value, key: &str, val: Value) -> Value {
        let mut copy = good.clone();
        if let Some(o) = copy
            .pointer_mut("/metadata/ownerReferences/0")
            .and_then(Value::as_object_mut)
        {
            o.insert(key.into(), val);
        }
        copy
    }

    /// # Panics
    /// Panics if `is_cronjob_owned` accepts mismatched owner references.
    #[test]
    fn ownership_rejects_mismatched_refs() {
        let cj = sample_cj("Allow", false);
        let good = sample_job("ok", "2026-01-01T00:05:00Z", None, None);
        assert!(is_cronjob_owned(&good, &cj), "good owner");
        let mut two = good.clone();
        if let Some(a) = two
            .pointer_mut("/metadata/ownerReferences")
            .and_then(Value::as_array_mut)
        {
            a.push(json!({"apiVersion":"batch/v1","kind":"CronJob","name":"x","uid":"y"}));
        }
        for bad in [
            bad_owner_job(&good, "apiVersion", json!("apps/v1")),
            bad_owner_job(&good, "kind", json!("Job")),
            bad_owner_job(&good, "controller", json!(false)),
            bad_owner_job(&good, "uid", json!("other")),
            two,
        ] {
            assert!(!is_cronjob_owned(&bad, &cj), "must reject {bad}");
        }
    }

    /// # Panics
    /// Panics if terminating jobs stay active or `history_limit` defaults drift.
    #[test]
    fn active_filter_and_history_limit_are_strict() {
        let cj = sample_cj("Allow", false);
        let good = sample_job("ok", "2026-01-01T00:05:00Z", None, None);
        let mut term = good.clone();
        if let Some(m) = term.get_mut("metadata").and_then(Value::as_object_mut) {
            m.insert("deletionTimestamp".into(), json!("2026-01-01T00:10:00Z"));
        }
        let list = [good, term];
        assert_eq!(
            bucket_jobs(&cj, &list).active.len(),
            1,
            "excludes terminating"
        );
        assert_eq!(
            history_limit(&cj, "successfulJobsHistoryLimit", 3),
            2,
            "explicit 2"
        );
        assert_eq!(history_limit(&cj, "unsetLimit", 3), 3, "default 3");
    }

    /// # Panics
    /// Panics if `Forbid` policy creates a Job while one is active.
    #[tokio::test]
    async fn forbid_skips_when_active_job_exists() {
        let now = utc(2026, 1, 1, 0, 12);
        let active_j = sample_job("act", "2026-01-01T00:05:00Z", None, None);
        let api = MockApi::start().await;
        api.route(
            "GET",
            "/apis/batch/v1/namespaces/default/cronjobs/nightly",
            200,
            sample_cj("Forbid", false),
        );
        api.route(
            "GET",
            "/apis/batch/v1/namespaces/default/jobs",
            200,
            list_body(&[active_j]),
        );
        api.route(
            "PUT",
            "/apis/batch/v1/namespaces/default/cronjobs/nightly/status",
            200,
            sample_cj("Forbid", false),
        );
        assert!(cronjob_once(&api.client, "default", "nightly", now)
            .await
            .unwrap()
            .is_some());
        assert!(
            !api.requests()
                .iter()
                .any(|(m, p, _)| m == "POST" && p.ends_with("/jobs")),
            "Forbid skips"
        );
    }

    fn seed_replace_routes(api: &MockApi) {
        let active_j = sample_job("act", "2026-01-01T00:05:00Z", None, None);
        let cj = sample_cj("Replace", false);
        let new_j = sample_job("nightly-29453770", "2026-01-01T00:10:00Z", None, None);
        api.route(
            "GET",
            "/apis/batch/v1/namespaces/default/cronjobs/nightly",
            200,
            cj.clone(),
        );
        api.route(
            "GET",
            "/apis/batch/v1/namespaces/default/jobs",
            200,
            list_body(&[active_j]),
        );
        api.route(
            "DELETE",
            "/apis/batch/v1/namespaces/default/jobs/act",
            200,
            json!({"kind": "Status", "status": "Success"}),
        );
        api.route("POST", "/apis/batch/v1/namespaces/default/jobs", 201, new_j);
        api.route(
            "PUT",
            "/apis/batch/v1/namespaces/default/cronjobs/nightly/status",
            200,
            cj,
        );
    }

    /// # Panics
    /// Panics if `Replace` policy fails to delete the active Job and create a new one.
    #[tokio::test]
    async fn replace_deletes_active_and_creates_new_job() {
        let api = MockApi::start().await;
        seed_replace_routes(&api);
        let wait = cronjob_once(&api.client, "default", "nightly", utc(2026, 1, 1, 0, 12))
            .await
            .unwrap();
        assert!(wait.is_some(), "requeues");
        let reqs = api.requests();
        assert!(
            reqs.iter()
                .any(|(m, p, _)| m == "DELETE" && p.ends_with("/jobs/act")),
            "deletes"
        );
        assert!(
            reqs.iter()
                .any(|(m, p, _)| m == "POST" && p.ends_with("/jobs")),
            "creates"
        );
    }

    /// # Panics
    /// Panics if `ignore_conflict` mishandles 409 vs 500 or `cronjob_once_at_epoch` fails.
    #[tokio::test]
    async fn conflict_helper_and_epoch_wrapper_cover_errors() {
        let err_409 = kube::Error::Api(kube::core::ErrorResponse {
            status: "Failure".into(),
            message: "e".into(),
            reason: "AlreadyExists".into(),
            code: 409,
        });
        let err_500 = kube::Error::Api(kube::core::ErrorResponse {
            status: "Failure".into(),
            message: "e".into(),
            reason: "Err".into(),
            code: 500,
        });
        assert!(ignore_conflict(Err(err_409)).is_ok(), "409 ignored");
        assert!(ignore_conflict(Err(err_500)).is_err(), "500 surfaced");
        let missing = MockApi::start().await;
        assert!(
            cronjob_once_at_epoch(&missing.client, "default", "nightly", i64::MAX)
                .await
                .is_err(),
            "bad ts"
        );
        assert_eq!(
            cronjob_once_at_epoch(&missing.client, "default", "nightly", 1_700_000_000)
                .await
                .unwrap(),
            None
        );
    }

    /// # Panics
    /// Panics if suspended CronJobs schedule Jobs or return a requeue wait.
    #[tokio::test]
    async fn suspend_skips_scheduling_and_returns_none() {
        let susp = MockApi::start().await;
        susp.route(
            "GET",
            "/apis/batch/v1/namespaces/default/cronjobs/nightly",
            200,
            sample_cj("Allow", true),
        );
        susp.route(
            "GET",
            "/apis/batch/v1/namespaces/default/jobs",
            200,
            list_body(&[]),
        );
        assert_eq!(
            cronjob_once(&susp.client, "default", "nightly", utc(2026, 1, 1, 0, 12))
                .await
                .unwrap(),
            None
        );
    }

    /// # Panics
    /// Panics if deadline-missed CronJobs create stale Jobs or controller loop returns early.
    #[tokio::test]
    async fn deadline_skips_stale_and_controller_stays_pending() {
        let mut dl_cj = sample_cj("Allow", false);
        if let Some(m) = dl_cj.get_mut("spec").and_then(Value::as_object_mut) {
            m.insert("startingDeadlineSeconds".into(), json!(30));
        }
        let dl = MockApi::start().await;
        dl.route(
            "GET",
            "/apis/batch/v1/namespaces/default/cronjobs/nightly",
            200,
            dl_cj,
        );
        dl.route(
            "GET",
            "/apis/batch/v1/namespaces/default/jobs",
            200,
            list_body(&[]),
        );
        assert!(
            cronjob_once(&dl.client, "default", "nightly", utc(2026, 1, 1, 0, 12))
                .await
                .unwrap()
                .is_some()
        );
        assert!(!dl
            .requests()
            .iter()
            .any(|(m, p, _)| m == "POST" && p.ends_with("/jobs")));
        let mut task = tokio::spawn(run_cronjob_controller(dl.client.clone()));
        assert!(tokio::time::timeout(Duration::from_millis(80), &mut task)
            .await
            .is_err());
        task.abort();
        drop(task.await);
    }

    fn numbered_job(prefix: &str, idx: u8, cond: &str) -> Value {
        sample_job(
            &format!("{prefix}{idx}"),
            &format!("2026-01-01T00:0{idx}:00Z"),
            Some(cond),
            None,
        )
    }

    /// # Panics
    /// Panics if `select_pruned`, `active_refs`, or `build_cronjob_status` contracts drift.
    #[test]
    fn pruning_active_refs_and_status_contracts_hold() {
        let cj = sample_cj("Allow", false);
        let jobs: Vec<Value> = (1..=5).map(|i| numbered_job("j", i, "Complete")).collect();
        let refs_in: Vec<&Value> = jobs.iter().collect();
        assert_eq!(select_pruned(&refs_in, 2).len(), 3, "5 - 2 = 3 pruned");
        assert!(active_refs(&[]).is_empty(), "empty refs");
        let one = active_refs(refs_in.get(..1).unwrap_or(&[]));
        let r = one.first();
        assert_eq!(
            r.and_then(|v| v.get("name")),
            Some(&json!("j1")),
            "ref name"
        );
        assert_eq!(
            r.and_then(|v| v.get("namespace")),
            Some(&json!("default")),
            "ref ns"
        );
        assert_eq!(
            r.and_then(|v| v.get("uid")),
            Some(&json!("u-j1")),
            "ref uid"
        );
        assert!(
            build_cronjob_status(&cj, &[], None, &[])
                .get("active")
                .is_none(),
            "omits empty"
        );
        assert!(
            build_cronjob_status(&cj, refs_in.get(..1).unwrap_or(&[]), None, &[])
                .get("active")
                .is_some(),
            "sets active"
        );
    }

    /// # Panics
    /// Panics if `prune_history` fails to delete excess succeeded and failed Jobs.
    #[tokio::test]
    async fn prune_history_deletes_excess_succeeded_and_failed_jobs() {
        let cj = sample_cj("Allow", false);
        let oks: Vec<Value> = (1..=3).map(|i| numbered_job("ok", i, "Complete")).collect();
        let fails: Vec<Value> = (1..=2).map(|i| numbered_job("f", i, "Failed")).collect();
        let buckets = JobBuckets {
            active: vec![],
            succeeded: oks.iter().collect(),
            failed: fails.iter().collect(),
        };
        let api = MockApi::start().await;
        let ok_resp = json!({"kind": "Status", "status": "Success"});
        api.route(
            "DELETE",
            "/apis/batch/v1/namespaces/default/jobs/ok1",
            200,
            ok_resp.clone(),
        );
        api.route(
            "DELETE",
            "/apis/batch/v1/namespaces/default/jobs/f1",
            200,
            ok_resp,
        );
        let jobs = Api::<Job>::namespaced(api.client.clone(), "default");
        assert!(
            prune_history(&jobs, &cj, &buckets).await.is_ok(),
            "prune ok"
        );
        let reqs = api.requests();
        assert!(
            reqs.iter()
                .any(|(m, p, _)| m == "DELETE" && p.ends_with("/jobs/ok1")),
            "del ok1"
        );
        assert!(
            reqs.iter()
                .any(|(m, p, _)| m == "DELETE" && p.ends_with("/jobs/f1")),
            "del f1"
        );
    }
}
