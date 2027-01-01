//! Pod log and exec subresources. The API resolves the assigned node and
//! container from stored status, then calls the kubelet over the supervisor
//! tunnel with the cluster kubelet client — never the caller's certificate.
use crate::{bad, key, kubelet, object, Api, Failure, Result, Target};
use axum::{
    body::{to_bytes, Body, Bytes},
    extract::{
        ws::{close_code, CloseFrame, Message, WebSocketUpgrade},
        FromRequest,
    },
    http::{Request, StatusCode},
    response::{IntoResponse, Response},
};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::{collections::BTreeMap, time::Duration};

const LOG_BYTES: usize = 2 * 1024 * 1024;
const LOG_WS_PROTOCOLS: [&str; 4] = [
    "v5.channel.k8s.io",
    "v4.channel.k8s.io",
    "channel.k8s.io",
    "binary.k8s.io",
];

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_log_query(q: &BTreeMap<String, String>) -> Result<()> {
    for key in q.keys() {
        if !matches!(
            key.as_str(),
            "container"
                | "follow"
                | "previous"
                | "timestamps"
                | "tailLines"
                | "sinceSeconds"
                | "limitBytes"
                | "timeout"
                | "pretty"
                | "insecureSkipTLSVerifyBackend"
        ) {
            return Err(bad("unsupported log query parameter"));
        }
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn log_attempt(pod: &Value, q: &BTreeMap<String, String>) -> Result<(String, u32)> {
    let previous = flag(q, "previous")?;
    let (container, mut attempt, _) =
        resolve_container(pod, q.get("container").map(String::as_str))?;
    if previous {
        if attempt == 0 {
            return Err(bad("previous container log is not available"));
        }
        attempt -= 1;
    }
    Ok((container, attempt))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn tail_lines(q: &BTreeMap<String, String>) -> Result<Option<u32>> {
    match q.get("tailLines") {
        None => Ok(None),
        Some(value) => value
            .parse::<u32>()
            .map(Some)
            .map_err(|error| bad(format!("invalid tailLines: {error}"))),
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn log_query(
    q: &BTreeMap<String, String>,
    container: String,
    attempt: u32,
    uid: String,
) -> Result<Vec<(String, String)>> {
    let timestamps = flag(q, "timestamps")?;
    let tail_lines = tail_lines(q)?;
    let mut query = vec![
        ("uid".to_string(), uid),
        ("container".to_string(), container),
        ("attempt".to_string(), attempt.to_string()),
    ];
    if timestamps {
        query.push(("timestamps".to_string(), "true".into()));
    }
    if let Some(lines) = tail_lines {
        query.push(("tailLines".to_string(), lines.to_string()));
    }
    Ok(query)
}

struct LogRequest {
    node: String,
    query: Vec<(String, String)>,
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn pod_uid(pod: &Value) -> Result<String> {
    crate::json_at(pod, &["metadata", "uid"])
        .as_str()
        .filter(|uid| !uid.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| Failure::new(500, "InternalError", "Pod uid is missing"))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn log_request(pod: &Value, q: &BTreeMap<String, String>) -> Result<LogRequest> {
    let node = assigned_node(pod)?.to_owned();
    let (container, attempt) = log_attempt(pod, q)?;
    let uid = pod_uid(pod)?;
    let mut query = log_query(q, container, attempt, uid)?;
    append_log_filters(&mut query, q);
    Ok(LogRequest { node, query })
}

fn append_log_filters(query: &mut Vec<(String, String)>, q: &BTreeMap<String, String>) {
    for key in ["sinceSeconds", "limitBytes"] {
        if let Some(value) = q.get(key) {
            query.push((key.to_owned(), value.clone()));
        }
    }
}

/// # Errors
/// Returns 400 when a boolean log flag is not true/false/1/0.
fn validate_log_flags(q: &BTreeMap<String, String>) -> Result<()> {
    for name in [
        "timestamps",
        "previous",
        "pretty",
        "insecureSkipTLSVerifyBackend",
    ] {
        flag(q, name)?;
    }
    Ok(())
}

/// # Errors
/// Returns 400 for an invalid timeout duration log option.
fn validate_log_timeout(q: &BTreeMap<String, String>) -> Result<()> {
    if let Some(timeout) = q.get("timeout") {
        let digits = timeout.trim_end_matches(['s', 'm', 'h']);
        if digits.is_empty() || digits.parse::<u64>().is_err() {
            return Err(bad("invalid timeout parameter"));
        }
    }
    Ok(())
}

/// # Errors
/// Returns 400 for invalid duration or numeric log options.
fn validate_log_options(q: &BTreeMap<String, String>) -> Result<()> {
    validate_log_flags(q)?;
    for name in ["sinceSeconds", "limitBytes"] {
        if q.get(name)
            .is_some_and(|value| value.parse::<u64>().is_err())
        {
            return Err(bad(format!("invalid {name} parameter")));
        }
    }
    validate_log_timeout(q)
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn resolve_log(
    api: &Api,
    target: &Target,
    q: &BTreeMap<String, String>,
) -> Result<(bool, LogRequest)> {
    validate_log_options(q)?;
    let follow = flag(q, "follow")?;
    let pod = load_pod(api, target).await?;
    let request = log_request(&pod, q)?;
    Ok((follow, request))
}

/// # Errors
/// Returns an error when the operation or validation fails.
pub async fn logs(
    api: &Api,
    target: &Target,
    q: &BTreeMap<String, String>,
    request: Request<Body>,
) -> Result<axum::response::Response> {
    validate_log_query(q)?;
    let (follow, log) = resolve_log(api, target, q).await?;
    let response = kubelet::forward(
        api,
        &log.node,
        "GET",
        "containerLogs",
        &log.query,
        LOG_BYTES,
    )
    .await?;
    if follow || websocket_upgrade(&request) {
        return stream_or_upgrade(api.clone(), target.clone(), log, follow, response, request)
            .await;
    }
    Ok(response)
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn stream_or_upgrade(
    api: Api,
    target: Target,
    log: LogRequest,
    follow: bool,
    response: Response,
    request: Request<Body>,
) -> Result<Response> {
    let initial = to_bytes(response.into_body(), LOG_BYTES)
        .await
        .map_err(|error| {
            Failure::new(
                502,
                "BadGateway",
                format!("kubelet log response failed: {error}"),
            )
        })?;
    if websocket_upgrade(&request) {
        return websocket_logs(api, target, log, follow, initial.to_vec(), request).await;
    }
    let stream = log_stream(api, target, log, follow, initial.to_vec());
    Ok((
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; charset=utf-8",
        )],
        Body::from_stream(stream),
    )
        .into_response())
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn websocket_logs(
    api: Api,
    target: Target,
    log: LogRequest,
    follow: bool,
    initial: Vec<u8>,
    request: Request<Body>,
) -> Result<Response> {
    let ws = WebSocketUpgrade::from_request(request, &())
        .await
        .map_err(|error| bad(format!("websocket upgrade failed: {error}")))?;
    Ok(ws
        .protocols(LOG_WS_PROTOCOLS)
        .on_upgrade(move |mut socket| async move {
            let binary = matches!(
                socket.protocol().and_then(|value| value.to_str().ok()),
                Some("binary.k8s.io")
            );
            let mut stream = Box::pin(log_stream(api, target, log, follow, initial));
            loop {
                tokio::select! {
                    chunk = stream.next() => match chunk {
                        Some(Ok(bytes)) => {
                            let frame = if binary {
                                Message::Binary(bytes)
                            } else {
                                channel(1, &bytes)
                            };
                            if socket.send(frame).await.is_err() {
                                break;
                            }
                        }
                        _ => break,
                    },
                    incoming = socket.next() => match incoming {
                        None | Some(Ok(Message::Close(_))) | Some(Err(_)) => break,
                        _ => {}
                    },
                }
            }
            drop(socket.send(exec_websocket_close()).await);
            drop(socket.close().await);
        }))
}

fn log_stream(
    api: Api,
    target: Target,
    log: LogRequest,
    follow: bool,
    initial: Vec<u8>,
) -> impl futures_util::Stream<Item = std::result::Result<Bytes, std::io::Error>> + Send {
    async_stream::stream! {
        let mut sent = initial.len();
        if !initial.is_empty() {
            yield Ok::<Bytes, std::io::Error>(Bytes::from(initial));
        }
        if follow {
            while sent.lt(&LOG_BYTES) {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let Ok(response) = kubelet::forward(
                    &api, &log.node, "GET", "containerLogs", &log.query, LOG_BYTES,
                ).await else {
                    break;
                };
                let Ok(snapshot) = to_bytes(response.into_body(), LOG_BYTES).await else {
                    break;
                };
                if snapshot.len().gt(&sent) {
                    let end = snapshot.len().min(LOG_BYTES);
                    if let Some(chunk) = snapshot.get(sent..end) {
                        sent = end;
                        yield Ok::<Bytes, std::io::Error>(Bytes::from(chunk.to_vec()));
                    }
                }
                let Ok(pod) = load_pod(&api, &target).await else { break; };
                let phase = crate::json_at(&pod, &["status", "phase"]).as_str();
                if matches!(phase, Some("Succeeded" | "Failed")) { break; }
            }
        }
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_exec_keys(q: &BTreeMap<String, String>) -> Result<()> {
    for key in q.keys() {
        if !matches!(
            key.as_str(),
            "container"
                | "stdin"
                | "stdout"
                | "stderr"
                | "tty"
                | "timeoutSeconds"
                | "timeout"
                | "pretty"
        ) {
            return Err(bad("unsupported exec query parameter"));
        }
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_exec_streaming(q: &BTreeMap<String, String>) -> Result<()> {
    for name in ["stdin", "tty", "stdout", "stderr"] {
        let enabled = flag(q, name)?;
        if enabled && matches!(name, "stdin" | "tty") {
            return Err(Failure::new(
                400,
                "BadRequest",
                "streaming exec (stdin/tty) is not implemented",
            ));
        }
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn validate_exec_query(q: &BTreeMap<String, String>, commands: &[String]) -> Result<()> {
    validate_exec_keys(q)?;
    validate_exec_streaming(q)?;
    if commands.is_empty() || commands.iter().any(String::is_empty) {
        return Err(bad("exec requires a command"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn exec_timeout(q: &BTreeMap<String, String>) -> Result<u32> {
    match q.get("timeoutSeconds") {
        None => Ok(10),
        Some(value) => value
            .parse::<u32>()
            .ok()
            .filter(|seconds| (1..=30).contains(seconds))
            .ok_or_else(|| bad("invalid timeoutSeconds")),
    }
}

fn exec_query(container_id: String, timeout: u32, commands: &[String]) -> Vec<(String, String)> {
    let mut query = vec![
        ("containerId".to_string(), container_id),
        ("timeoutSeconds".to_string(), timeout.to_string()),
    ];
    for command in commands {
        query.push(("command".to_string(), command.clone()));
    }
    query
}

fn websocket_upgrade(request: &Request<Body>) -> bool {
    request
        .headers()
        .get("upgrade")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.eq_ignore_ascii_case("websocket"))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn exec_container(pod: &Value, q: &BTreeMap<String, String>) -> Result<String> {
    let (_, _, container_id) = resolve_container(pod, q.get("container").map(String::as_str))?;
    if container_id.is_empty() {
        return Err(Failure::new(409, "Conflict", "container is not running"));
    }
    Ok(container_id)
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn resolve_exec(
    api: &Api,
    target: &Target,
    q: &BTreeMap<String, String>,
    commands: &[String],
) -> Result<(String, Vec<(String, String)>)> {
    validate_exec_query(q, commands)?;
    let pod = load_pod(api, target).await?;
    let container_id = exec_container(&pod, q)?;
    let node = assigned_node(&pod)?.to_owned();
    let timeout = exec_timeout(q)?;
    Ok((node, exec_query(container_id, timeout, commands)))
}

/// # Errors
/// Returns an error when the operation or validation fails.
pub async fn exec(
    api: &Api,
    target: &Target,
    q: &BTreeMap<String, String>,
    commands: &[String],
    request: Request<Body>,
) -> Result<axum::response::Response> {
    let (node, query) = resolve_exec(api, target, q, commands).await?;
    let stdout = matches!(
        q.get("stdout").map(String::as_str),
        None | Some("true" | "1")
    );
    let stderr = matches!(
        q.get("stderr").map(String::as_str),
        None | Some("true" | "1")
    );
    if websocket_upgrade(&request) {
        return websocket_exec(api.clone(), node, query, request, stdout, stderr).await;
    }
    kubelet::forward(api, &node, "POST", "exec", &query, LOG_BYTES).await
}

#[derive(Clone, Copy)]
enum ExecProtocol {
    V5,
    V4,
    Legacy,
}

#[derive(Clone, Copy)]
struct ExecOutput {
    protocol: ExecProtocol,
    stdout: bool,
    stderr: bool,
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn websocket_exec(
    api: Api,
    node: String,
    query: Vec<(String, String)>,
    request: Request<Body>,
    stdout: bool,
    stderr: bool,
) -> Result<axum::response::Response> {
    let ws = WebSocketUpgrade::from_request(request, &())
        .await
        .map_err(|_| bad("websocket upgrade failed"))?;
    let ws = ws.protocols([
        "v5.channel.k8s.io",
        "v4.channel.k8s.io",
        "v3.channel.k8s.io",
        "channel.k8s.io",
    ]);
    let selected = ws.selected_protocol().and_then(|value| value.to_str().ok());
    let protocol = if matches!(selected, Some("v5.channel.k8s.io")) {
        ExecProtocol::V5
    } else if matches!(selected, Some("v4.channel.k8s.io")) {
        ExecProtocol::V4
    } else {
        ExecProtocol::Legacy
    };
    let output = ExecOutput {
        protocol,
        stdout,
        stderr,
    };
    Ok(ws.on_upgrade(move |socket| websocket_exec_session(socket, api, node, query, output)))
}

async fn websocket_exec_session(
    mut socket: axum::extract::ws::WebSocket,
    api: Api,
    node: String,
    query: Vec<(String, String)>,
    output: ExecOutput,
) {
    let frames = exec_forward_frames(&api, &node, &query, output).await;
    for message in frames {
        if socket.send(message).await.is_err() {
            break;
        }
    }
    let drain = tokio::time::sleep(Duration::from_millis(50));
    tokio::pin!(drain);
    loop {
        tokio::select! {
            _ = &mut drain => break,
            incoming = socket.next() => match incoming {
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => break,
                _ => {}
            },
        }
    }
    // kubectl's error stream treats a 1005 (no status) close as failure
    // even when stdout already arrived. Close normally after the status frames.
    drop(socket.send(exec_websocket_close()).await);
    drop(socket.close().await);
}

fn exec_websocket_close() -> Message {
    Message::Close(Some(CloseFrame {
        code: close_code::NORMAL,
        reason: "".into(),
    }))
}

async fn exec_forward_frames(
    api: &Api,
    node: &str,
    query: &[(String, String)],
    output: ExecOutput,
) -> Vec<Message> {
    match kubelet::forward(api, node, "POST", "exec", query, LOG_BYTES).await {
        Ok(response) => exec_frames(response, output)
            .await
            .unwrap_or_else(|error| vec![status_frame(&error.value())]),
        Err(error) => vec![status_frame(&error.value())],
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn exec_frames(response: Response, output: ExecOutput) -> Result<Vec<Message>> {
    let (parts, body) = response.into_parts();
    let bytes = to_bytes(body, LOG_BYTES)
        .await
        .map_err(|_| Failure::new(502, "BadGateway", "kubelet exec response failed"))?;
    if !parts.status.is_success() {
        return Ok(vec![status_frame(&failure_status(parts.status, &bytes))]);
    }
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_| Failure::new(502, "BadGateway", "kubelet exec returned invalid JSON"))?;
    Ok(exec_success_frames(&value, output))
}

fn failure_status(status: StatusCode, bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap_or_else(|_| {
        json!({"apiVersion":"v1","kind":"Status","status":"Failure","message":String::from_utf8_lossy(bytes),"code":status.as_u16()})
    })
}

fn exec_success_frames(value: &Value, output: ExecOutput) -> Vec<Message> {
    let mut frames: Vec<Message> = [
        ("stdout", output.stdout, 1u8),
        ("stderr", output.stderr, 2u8),
    ]
    .into_iter()
    .filter(|(_, enabled, _)| *enabled)
    .filter_map(|(key, _, id)| {
        value
            .get(key)
            .and_then(Value::as_str)
            .filter(|text| text.len().gt(&0))
            .map(|text| channel(id, text.as_bytes()))
    })
    .collect();
    let is_v5 = matches!(output.protocol, ExecProtocol::V5);
    let closes = [(is_v5, output.stdout, 1u8), (is_v5, output.stderr, 2u8)];
    frames.extend(closes.into_iter().filter_map(|(v5, enabled, id)| {
        if matches!((v5, enabled), (true, true)) {
            Some(channel(255, &[id]))
        } else {
            None
        }
    }));
    let exit = value.get("exitCode").and_then(Value::as_i64).unwrap_or(0);
    if !matches!((output.protocol, exit), (ExecProtocol::Legacy, 0)) {
        frames.push(exit_status_frame(exit));
    }
    frames
}

fn exit_status_frame(exit: i64) -> Message {
    if matches!(exit, 0) {
        return status_frame(
            &json!({"apiVersion":"v1","kind":"Status","status":"Success","metadata":{}}),
        );
    }
    status_frame(&json!({
        "apiVersion":"v1",
        "kind":"Status",
        "metadata":{},
        "status":"Failure",
        "message":format!("command terminated with exit code {exit}"),
        "reason":"NonZeroExitCode",
        "details":{"causes":[{"reason":"ExitCode","message":exit.to_string()}]}
    }))
}

fn channel(id: u8, data: &[u8]) -> Message {
    let mut buf = Vec::with_capacity(1 + data.len());
    buf.push(id);
    buf.extend_from_slice(data);
    Message::Binary(buf.into())
}
fn status_frame(value: &Value) -> Message {
    channel(3, value.to_string().as_bytes())
}

/// # Errors
/// Returns an error when the operation or validation fails.
async fn load_pod(api: &Api, target: &Target) -> Result<Value> {
    let ns = target
        .namespace
        .as_ref()
        .ok_or_else(|| bad("namespaced writes and named reads require a namespace"))?;
    let name = target
        .name
        .as_ref()
        .ok_or_else(|| bad("Pod name is required"))?;
    let stored = api
        .store
        .get(&key(format!("/registry/pods/{ns}/{name}"))?)
        .await?
        .ok_or_else(|| Failure::new(404, "NotFound", "object not found"))?;
    object(stored)
}
/// # Errors
/// Returns an error when the operation or validation fails.
fn assigned_node(pod: &Value) -> Result<&str> {
    pod["spec"]["nodeName"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| bad("Pod is not assigned to a node"))
}
/// # Errors
/// Returns an error when the operation or validation fails.
fn resolve_container(pod: &Value, requested: Option<&str>) -> Result<(String, u32, String)> {
    let spec = pod["spec"]["containers"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if spec.is_empty() {
        return Err(bad("Pod has no containers"));
    }
    let name = match requested {
        Some(name) => {
            if !spec.iter().any(|c| c["name"].as_str() == Some(name)) {
                return Err(bad("container not found in Pod spec"));
            }
            name.to_owned()
        }
        None if spec.len() == 1 => spec[0]["name"]
            .as_str()
            .ok_or_else(|| bad("container name is required"))?
            .to_owned(),
        None => {
            return Err(bad(
                "a container name is required when a Pod has more than one container",
            ))
        }
    };
    let status = pod["status"]["containerStatuses"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|c| c["name"].as_str() == Some(name.as_str()));
    let attempt = status.and_then(|c| c["restartCount"].as_u64()).unwrap_or(0) as u32;
    let raw_id = status.and_then(|c| c["containerID"].as_str()).unwrap_or("");
    let id = raw_id
        .strip_prefix("containerd://")
        .unwrap_or(raw_id)
        .to_owned();
    Ok((name, attempt, id))
}
/// # Errors
/// Returns an error when the operation or validation fails.
fn flag(q: &BTreeMap<String, String>, name: &str) -> Result<bool> {
    match q.get(name).map(String::as_str) {
        None => Ok(false),
        Some("true") | Some("1") => Ok(true),
        Some("false") | Some("0") => Ok(false),
        Some(_) => Err(bad(format!("invalid {name} parameter"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics when a precondition or fixture check fails.
    #[test]
    fn exec_websocket_closes_with_normal_code() {
        match exec_websocket_close() {
            Message::Close(Some(frame)) => {
                assert_eq!(frame.code, close_code::NORMAL);
                assert!(frame.reason.is_empty());
            }
            other => panic!("expected Close 1000, got {other:?}"),
        }
    }
    fn query(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    /// # Panics
    /// Panics when a precondition or fixture check fails.
    fn response(status: u16, body: &str) -> Response {
        Response::builder()
            .status(status)
            .body(Body::from(body.to_owned()))
            .unwrap()
    }

    /// # Panics
    /// Panics when a precondition or fixture check fails.
    fn frame_id(frame: &Message) -> u8 {
        match frame {
            Message::Binary(bytes) => bytes.first().copied().unwrap_or_default(),
            _ => unreachable!("expected binary frame"),
        }
    }

    fn output(v5: bool, stdout: bool, stderr: bool) -> ExecOutput {
        ExecOutput {
            protocol: if v5 {
                ExecProtocol::V5
            } else {
                ExecProtocol::V4
            },
            stdout,
            stderr,
        }
    }

    fn legacy_output(stdout: bool, stderr: bool) -> ExecOutput {
        ExecOutput {
            protocol: ExecProtocol::Legacy,
            stdout,
            stderr,
        }
    }

    fn status_value(message: &Message) -> Value {
        match message {
            Message::Binary(bytes) => bytes
                .get(1..)
                .and_then(|raw| serde_json::from_slice::<Value>(raw).ok())
                .unwrap_or(Value::Null),
            _ => Value::Null,
        }
    }

    /// # Panics
    /// Panics when exec response frames or query/flag helpers misclassify inputs.
    #[tokio::test]
    async fn exec_frames_and_query_helpers_cover_success_failure_and_errors() {
        let frames = exec_frames(
            response(200, r#"{"stdout":"out","stderr":"err","exitCode":0}"#),
            output(false, true, true),
        )
        .await
        .unwrap();
        assert_eq!(
            frames.iter().map(frame_id).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        let nonzero = exec_frames(
            response(200, r#"{"stdout":"out","exitCode":7}"#),
            output(false, true, true),
        )
        .await
        .unwrap();
        assert_eq!(nonzero.iter().map(frame_id).collect::<Vec<_>>(), vec![1, 3]);
        let empty = exec_frames(response(200, "{}"), output(false, true, true))
            .await
            .unwrap();
        assert_eq!(empty.iter().map(frame_id).collect::<Vec<_>>(), vec![3]);
        let json_error = exec_frames(
            response(409, r#"{"kind":"Status","status":"Failure"}"#),
            output(false, true, true),
        )
        .await
        .unwrap();
        assert_eq!(json_error.first().map(frame_id), Some(3));
        let text_error = exec_frames(response(500, "kubelet exploded"), output(false, true, true))
            .await
            .unwrap();
        assert_eq!(text_error.first().map(frame_id), Some(3));
        assert_eq!(
            exec_frames(response(200, "not-json"), output(false, true, true))
                .await
                .unwrap_err()
                .code,
            502
        );
        assert!(
            exec_success_frames(
                &json!({"stdout":"x","stderr":"y","exitCode":2}),
                output(false, true, true)
            )
            .len()
                == 3
        );
        assert_eq!(exec_query("cid".into(), 5, &["echo".into()]).len(), 3);
        assert_eq!(exec_timeout(&query(&[])).unwrap(), 10);
        assert_eq!(exec_timeout(&query(&[("timeoutSeconds", "1")])).unwrap(), 1);
        assert_eq!(
            exec_timeout(&query(&[("timeoutSeconds", "30")])).unwrap(),
            30
        );
        assert_eq!(
            exec_timeout(&query(&[("timeoutSeconds", "31")]))
                .unwrap_err()
                .code,
            400
        );
        assert_eq!(
            exec_timeout(&query(&[("timeoutSeconds", "x")]))
                .unwrap_err()
                .code,
            400
        );
        assert!(validate_exec_query(&query(&[("container", "c")]), &["sh".into()]).is_ok());
        assert_eq!(
            validate_exec_query(&query(&[("bad", "1")]), &["sh".into()])
                .unwrap_err()
                .code,
            400
        );
        assert_eq!(
            validate_exec_query(&query(&[("stdin", "true")]), &["sh".into()])
                .unwrap_err()
                .code,
            400
        );
        assert_eq!(
            validate_exec_query(&query(&[("tty", "1")]), &["sh".into()])
                .unwrap_err()
                .code,
            400
        );
        assert_eq!(validate_exec_query(&query(&[]), &[]).unwrap_err().code, 400);
        assert_eq!(
            validate_exec_query(&query(&[]), &["".into()])
                .unwrap_err()
                .code,
            400
        );
        let ws = Request::builder()
            .header("upgrade", "websocket")
            .body(Body::empty())
            .unwrap();
        assert!(websocket_upgrade(&ws));
        let plain = Request::builder().body(Body::empty()).unwrap();
        assert!(!websocket_upgrade(&plain));
        let pod = json!({"metadata":{"uid":"uid-1"},"spec":{"nodeName":"node-a","containers":[{"name":"web"}]},"status":{"containerStatuses":[{"name":"web","restartCount":2,"containerID":"containerd://abc"}]}});
        assert_eq!(
            resolve_container(&pod, None).unwrap(),
            ("web".into(), 2, "abc".into())
        );
        assert_eq!(resolve_container(&pod, Some("web")).unwrap().2, "abc");
        assert!(resolve_container(&pod, Some("missing")).is_err());
        assert_eq!(pod_uid(&pod).unwrap(), "uid-1");
        assert_eq!(pod_uid(&json!({})).unwrap_err().code, 500);
        assert_eq!(assigned_node(&pod).unwrap(), "node-a");
        assert_eq!(assigned_node(&json!({"spec":{}})).unwrap_err().code, 400);
        assert!(flag(&query(&[("stdout", "true")]), "stdout").unwrap());
        assert!(flag(&query(&[("stdout", "0")]), "stdout").is_ok());
        assert!(flag(&query(&[("stdout", "bad")]), "stdout").is_err());
        assert_eq!(
            query(&[("container", "web")])
                .get("container")
                .map(String::as_str),
            Some("web")
        );
        let missing = json!({"spec":{"containers":[]}});
        assert!(resolve_container(&missing, None).is_err());
        let multi = json!({"spec":{"containers":[{"name":"a"},{"name":"b"}]}});
        assert!(resolve_container(&multi, None).is_err());
        assert!(validate_log_query(&query(&[("container", "c")])).is_ok());
        assert!(validate_log_query(&query(&[("bad", "1")])).is_err());
        assert!(tail_lines(&query(&[("tailLines", "10")])).unwrap() == Some(10));
        assert!(tail_lines(&query(&[("tailLines", "x")])).is_err());
        assert!(
            log_query(
                &query(&[("timestamps", "true"), ("tailLines", "5")]),
                "c".into(),
                1,
                "uid".into()
            )
            .unwrap()
            .len()
                == 5
        );
        assert_eq!(exec_container(&json!({"spec":{"containers":[{"name":"a"}]},"status":{"containerStatuses":[{"name":"a","containerID":"containerd://x"}]}}), &query(&[])).unwrap(), "x");
        assert_eq!(
            exec_container(&json!({"spec":{"containers":[{"name":"a"}]}}), &query(&[]))
                .unwrap_err()
                .code,
            409
        );
        assert_eq!(exec_container(&json!({"spec":{"containers":[{"name":"a"}]},"status":{"containerStatuses":[{"name":"a","containerID":"containerd://x"}]}}), &query(&[("container","missing")])).unwrap_err().code, 400);
        assert_eq!(frames.len(), 3);
    }

    /// # Panics
    /// Panics when a missing node is not turned into an ERROR status frame.
    #[tokio::test]
    async fn exec_forward_frames_reports_missing_node() {
        let store: std::sync::Arc<dyn h3s_storage::Storage> =
            std::sync::Arc::new(h3s_storage::SqliteStore::open(":memory:").await.unwrap());
        let api = Api::new(store).await.unwrap();
        let frames = exec_forward_frames(
            &api,
            "missing",
            &[("command".into(), "sh".into())],
            output(false, true, true),
        )
        .await;
        assert_eq!(frames.len(), 1);
        assert_eq!(frames.first().map(frame_id), Some(3));
    }
    /// # Panics
    /// Panics when log request assembly misses assigned node or uid validation.
    #[test]
    fn log_request_assembles_kubelet_query_and_rejects_missing_uid() {
        let pod = json!({"metadata":{"uid":"uid-1"},"spec":{"nodeName":"node-a","containers":[{"name":"web"}]},"status":{"containerStatuses":[{"name":"web","restartCount":1,"containerID":"containerd://abc"}]}});
        let request = log_request(
            &pod,
            &query(&[
                ("container", "web"),
                ("previous", "true"),
                ("timestamps", "true"),
                ("tailLines", "5"),
            ]),
        )
        .unwrap();
        assert_eq!(request.node, "node-a");
        assert_eq!(request.query.len(), 5);
        assert_eq!(
            request.query.get(2),
            Some(&("attempt".to_string(), "0".to_string()))
        );
        assert!(log_request(
            &json!({"metadata":{},"spec":{"nodeName":"node-a","containers":[{"name":"web"}]}}),
            &query(&[])
        )
        .is_err());
        assert!(log_request(&json!({"metadata":{"uid":"u"},"spec":{}}), &query(&[])).is_err());
    }

    /// # Panics
    /// Panics when exec resolution accepts invalid targets or omits node assignment.
    #[tokio::test]
    async fn resolve_exec_handles_validation_errors_and_success() {
        let store: std::sync::Arc<dyn h3s_storage::Storage> =
            std::sync::Arc::new(h3s_storage::SqliteStore::open(":memory:").await.unwrap());
        store
            .create(h3s_storage::StoredObject {
                key: h3s_storage::StoreKey::new("/registry/pods/team-a/owned").unwrap(),
                value: serde_json::to_vec(&json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"owned","namespace":"team-a","uid":"u"},"spec":{"nodeName":"node-a","containers":[{"name":"web","image":"x"}]},"status":{"containerStatuses":[{"name":"web","containerID":"containerd://abc"}]}})).unwrap(),
                revision: 0,
            })
            .await
            .unwrap();
        let api = Api::new(store).await.unwrap();
        let target =
            crate::resources::Target::parse("/api/v1/namespaces/team-a/pods/owned/exec").unwrap();
        assert!(
            resolve_exec(&api, &target, &query(&[("bad", "1")]), &["sh".into()])
                .await
                .is_err()
        );
        assert!(
            resolve_exec(&api, &target, &query(&[("stdin", "true")]), &["sh".into()])
                .await
                .is_err()
        );
        assert!(resolve_exec(&api, &target, &query(&[]), &[]).await.is_err());
        assert!(resolve_exec(
            &api,
            &target,
            &query(&[("timeoutSeconds", "0")]),
            &["sh".into()]
        )
        .await
        .is_err());
        let missing =
            crate::resources::Target::parse("/api/v1/namespaces/team-a/pods/missing/exec").unwrap();
        assert!(resolve_exec(&api, &missing, &query(&[]), &["sh".into()])
            .await
            .is_err());
        let (node, query) = resolve_exec(
            &api,
            &target,
            &query(&[("timeoutSeconds", "5")]),
            &["echo".into()],
        )
        .await
        .unwrap();
        assert_eq!(node, "node-a");
        assert_eq!(query.len(), 3);
    }
    /// # Panics
    /// Panics when a request without websocket upgrade headers is accepted.
    #[tokio::test]
    async fn websocket_exec_rejects_non_upgrade_request() {
        let store: std::sync::Arc<dyn h3s_storage::Storage> =
            std::sync::Arc::new(h3s_storage::SqliteStore::open(":memory:").await.unwrap());
        let api = crate::Api::new(store).await.unwrap();
        let request = Request::builder().body(Body::empty()).unwrap();
        let error = websocket_exec(api, "node".into(), vec![], request, true, true)
            .await
            .unwrap_err();
        assert_eq!(error.code, 400);
    }
    /// # Panics
    /// Panics when failure status payloads or exit-code frame selection are wrong.
    #[test]
    fn exec_success_frames_and_failure_status_cover_status_payloads() {
        let failure = failure_status(axum::http::StatusCode::INTERNAL_SERVER_ERROR, b"boom");
        assert_eq!(crate::json_at(&failure, &["code"]), &json!(500));
        assert_eq!(
            crate::json_at(&failure, &["message"]).as_str(),
            Some("boom")
        );
        for (exit, expected) in [(0, "Success"), (7, "NonZeroExitCode")] {
            let frames = exec_success_frames(&json!({"exitCode":exit}), output(false, true, true));
            let text = frames
                .first()
                .and_then(|frame| match frame {
                    Message::Binary(bytes) => Some(
                        String::from_utf8_lossy(bytes.get(1..).unwrap_or_default()).into_owned(),
                    ),
                    _ => None,
                })
                .unwrap_or_default();
            assert!(text.contains(expected), "{text}");
        }
    }

    /// # Panics
    /// Panics when log option validation or filter assembly drifts.
    #[test]
    fn log_options_validate_and_append_window_filters() {
        let good = query(&[
            ("timestamps", "true"),
            ("pretty", "1"),
            ("insecureSkipTLSVerifyBackend", "false"),
            ("timeout", "5s"),
            ("sinceSeconds", "10"),
            ("limitBytes", "20"),
        ]);
        assert!(validate_log_query(&good).is_ok(), "allowed keys");
        assert!(validate_log_options(&good).is_ok(), "valid options");
        for (name, value) in [
            ("timestamps", "maybe"),
            ("pretty", "x"),
            ("insecureSkipTLSVerifyBackend", "x"),
            ("sinceSeconds", "x"),
            ("limitBytes", "-1"),
            ("timeout", "nope"),
            ("timeout", ""),
        ] {
            assert!(
                validate_log_options(&query(&[(name, value)])).is_err(),
                "reject {name}={value}"
            );
        }
        let mut assembled = Vec::new();
        append_log_filters(&mut assembled, &good);
        assert_eq!(
            assembled,
            vec![
                ("sinceSeconds".to_owned(), "10".to_owned()),
                ("limitBytes".to_owned(), "20".to_owned())
            ],
            "filters"
        );
        let pod = json!({"metadata":{"uid":"uid-1"},"spec":{"nodeName":"node-a","containers":[{"name":"web"}]},"status":{"containerStatuses":[{"name":"web","restartCount":1,"containerID":"containerd://abc"}]}});
        let request = log_request(&pod, &good).unwrap_or_else(|_| unreachable!("log request"));
        assert_eq!(request.query.len(), 6, "query includes since/limit");
    }

    /// # Panics
    /// Panics when a non-upgrade request is accepted for websocket logs.
    #[tokio::test]
    async fn websocket_logs_rejects_non_upgrade_request() {
        let store: std::sync::Arc<dyn h3s_storage::Storage> =
            std::sync::Arc::new(h3s_storage::SqliteStore::open(":memory:").await.unwrap());
        let api = crate::Api::new(store).await.unwrap();
        let request = Request::builder().body(Body::empty()).unwrap();
        let target =
            crate::resources::Target::parse("/api/v1/namespaces/default/pods/web/log").unwrap();
        let log = LogRequest {
            node: "node".into(),
            query: Vec::new(),
        };
        let error = websocket_logs(api, target, log, false, Vec::new(), request)
            .await
            .err()
            .map(|failure| failure.code);
        assert_eq!(error, Some(400), "upgrade required");
    }

    /// # Panics
    /// Panics when the log stream emits wrong initial data or ignores follow termination.
    #[tokio::test]
    async fn log_stream_yields_initial_and_stops_when_kubelet_is_unavailable() {
        let store: std::sync::Arc<dyn h3s_storage::Storage> =
            std::sync::Arc::new(h3s_storage::SqliteStore::open(":memory:").await.unwrap());
        let api = crate::Api::new(store).await.unwrap();
        let target =
            crate::resources::Target::parse("/api/v1/namespaces/default/pods/web/log").unwrap();
        let stream = log_stream(
            api.clone(),
            target.clone(),
            LogRequest {
                node: "missing".into(),
                query: Vec::new(),
            },
            false,
            b"hi".to_vec(),
        );
        let chunks: Vec<_> = futures_util::StreamExt::collect::<Vec<_>>(stream).await;
        assert_eq!(chunks.len(), 1, "single initial chunk");
        assert!(
            chunks
                .first()
                .and_then(|item| item.as_ref().ok())
                .is_some_and(|bytes| bytes.as_ref() == b"hi"),
            "initial bytes"
        );
        let unavailable = LogRequest {
            node: "missing".into(),
            query: Vec::new(),
        };
        let stream = log_stream(api, target, unavailable, true, b"hi".to_vec());
        let collect = futures_util::StreamExt::collect::<Vec<_>>(stream);
        let chunks: Vec<_> = tokio::time::timeout(Duration::from_secs(5), collect)
            .await
            .unwrap_or_default();
        assert_eq!(chunks.len(), 1, "ends when kubelet/node unavailable");
    }

    /// # Panics
    /// Panics when legacy exec success omits status while errors or modern protocols keep it.
    #[test]
    fn legacy_exec_omits_only_zero_exit_status_frame() {
        let zero = json!({"stdout": "out", "stderr": "err", "exitCode": 0});
        assert_eq!(
            exec_success_frames(&zero, legacy_output(true, true))
                .iter()
                .map(frame_id)
                .collect::<Vec<_>>(),
            vec![1, 2],
            "legacy zero exit omits status"
        );
        let failed = json!({"stdout": "out", "exitCode": 7});
        assert_eq!(
            exec_success_frames(&failed, legacy_output(true, false))
                .iter()
                .map(frame_id)
                .collect::<Vec<_>>(),
            vec![1, 3],
            "legacy nonzero exit keeps status"
        );
        assert_eq!(
            exec_success_frames(&json!({"exitCode": 0}), legacy_output(false, false)).len(),
            0,
            "empty legacy success emits no frames"
        );
    }

    /// # Panics
    /// Panics when exec output flags or v5 close frames drift.
    #[test]
    fn exec_success_frames_honors_stdout_stderr_and_v5_closes() {
        let value = json!({"stdout": "out", "stderr": "err", "exitCode": 0});
        let ids = |output| {
            exec_success_frames(&value, output)
                .iter()
                .map(frame_id)
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(output(false, true, true)), vec![1, 2, 3], "default");
        assert_eq!(ids(output(false, false, true)), vec![2, 3], "stderr only");
        assert_eq!(ids(output(false, true, false)), vec![1, 3], "stdout only");
        assert_eq!(ids(output(false, false, false)), vec![3], "both off");
        assert_eq!(ids(output(true, true, true)), vec![1, 2, 255, 255, 3], "v5");
        assert_eq!(ids(output(true, false, true)), vec![2, 255, 3], "v5 stderr");
        assert_eq!(ids(output(true, true, false)), vec![1, 255, 3], "v5 stdout");
        let frames = exec_success_frames(&value, output(true, true, true));
        let closes = frames
            .iter()
            .filter_map(|frame| match frame {
                Message::Binary(bytes) if bytes.first() == Some(&255) => Some(bytes.to_vec()),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(closes, vec![vec![255, 1], vec![255, 2]], "close payloads");
        let suppressed = exec_success_frames(&value, output(true, false, false));
        assert_eq!(
            suppressed.iter().map(frame_id).collect::<Vec<_>>(),
            vec![3],
            "no closes when outputs disabled"
        );
    }

    /// # Panics
    /// Panics when exec Status JSON drifts from client-go CodeExitError.
    #[test]
    fn exit_status_frame_matches_success_and_nonzero_json() {
        let success = exit_status_frame(0);
        assert_eq!(frame_id(&success), 3, "success channel");
        assert_eq!(
            status_value(&success),
            json!({"apiVersion":"v1","kind":"Status","metadata":{},"status":"Success"}),
            "success status"
        );
        let failure = exit_status_frame(7);
        assert_eq!(frame_id(&failure), 3, "failure channel");
        assert_eq!(
            status_value(&failure),
            json!({
                "apiVersion":"v1",
                "kind":"Status",
                "metadata":{},
                "status":"Failure",
                "message":"command terminated with exit code 7",
                "reason":"NonZeroExitCode",
                "details":{"causes":[{"reason":"ExitCode","message":"7"}]}
            }),
            "nonzero status"
        );
    }

    /// # Panics
    /// Panics when stdout/stderr query flag validation drifts.
    #[test]
    fn validate_exec_streaming_checks_output_flags() {
        assert!(validate_exec_streaming(&query(&[])).is_ok(), "defaults");
        assert!(
            validate_exec_streaming(&query(&[("stdout", "false"), ("stderr", "0")])).is_ok(),
            "disabled outputs"
        );
        for name in ["stdout", "stderr"] {
            let error = validate_exec_streaming(&query(&[(name, "bad")]))
                .err()
                .map(|failure| failure.code);
            assert_eq!(error, Some(400), "invalid {name}");
        }
    }
}
