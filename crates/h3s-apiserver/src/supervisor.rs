//! Certificate-only native worker tunnel. Kubernetes API RBAC cannot turn an
//! ordinary client or administrator into a node tunnel identity.
use crate::{key, transport::ConnectionContext, Api, Failure, Result};
use axum::{
    body::Body,
    extract::{ws::Message, FromRequestParts, WebSocketUpgrade},
    http::Request,
    response::Response,
};
use futures_util::{future::ready, SinkExt, StreamExt};
use h3s_auth::User;
use h3s_supervisor::{
    socket::{Frame, MAX_FRAME},
    ReserveError, PROTOCOL,
};
use std::io;

/// # Errors
/// Returns `400` when the request lacks the single supported supervisor protocol header.
fn check_ws_protocol(request: &Request<Body>) -> Result<()> {
    let protocols: Vec<_> = request
        .headers()
        .get_all("sec-websocket-protocol")
        .iter()
        .collect();
    if protocols.len() != 1 || protocols.first().and_then(|p| p.to_str().ok()) != Some(PROTOCOL) {
        return Err(Failure::new(
            400,
            "BadRequest",
            "unsupported supervisor protocol",
        ));
    }
    Ok(())
}

/// # Errors
/// Returns `400` when the upgrade request is not a native GET without query or Origin.
fn validate_upgrade_request(request: &Request<Body>) -> Result<()> {
    if request.method() != "GET"
        || request.uri().query().is_some()
        || request.headers().contains_key("origin")
    {
        return Err(Failure::new(
            400,
            "BadRequest",
            "supervisor requires a native WebSocket GET without query or Origin",
        ));
    }
    check_ws_protocol(request)
}

/// # Errors
/// Returns `403` when the node lacks its enrollment identity or registered Node record.
async fn require_registered_node(api: &Api, node: &str) -> Result<()> {
    for path in [
        format!("/registry/h3s-node-identities/{node}"),
        format!("/registry/nodes/{node}"),
    ] {
        if api.store.get(&key(path)?).await?.is_none() {
            return Err(Failure::new(
                403,
                "Forbidden",
                "supervisor requires registered node enrollment",
            ));
        }
    }
    Ok(())
}

/// # Errors
/// Returns `409` if already connected or `429` if supervisor capacity is exhausted.
fn reserve_node_tunnel(api: &Api, node: &str) -> Result<h3s_supervisor::Registration> {
    api.supervisor.reserve(node).map_err(|error| match error {
        ReserveError::AlreadyConnected => Failure::new(
            409,
            "Conflict",
            format!("node supervisor already connected: {error}"),
        ),
        ReserveError::Capacity => Failure::new(
            429,
            "TooManyRequests",
            format!("supervisor capacity reached: {error}"),
        ),
    })
}

fn map_data_message(message: Message) -> Frame {
    match message {
        Message::Binary(b) => Frame::Binary(b),
        Message::Ping(b) => Frame::Ping(b),
        Message::Pong(b) => Frame::Pong(b),
        _ => Frame::Close,
    }
}

/// # Errors
/// Returns InvalidData when a text frame arrives on the binary supervisor socket.
fn map_ws_message(message: Message) -> io::Result<Frame> {
    if matches!(message, Message::Text(_)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected WebSocket text",
        ));
    }
    Ok(map_data_message(message))
}

/// # Errors
/// Returns an I/O error when receiving fails or a text frame arrives.
fn ws_to_frame(message: std::result::Result<Message, axum::Error>) -> io::Result<Frame> {
    let msg = message.map_err(|error| {
        io::Error::other(format!("supervisor WebSocket receive failed: {error}"))
    })?;
    map_ws_message(msg)
}

fn frame_to_ws(frame: Frame) -> Message {
    match frame {
        Frame::Binary(b) => Message::Binary(b),
        Frame::Ping(b) => Message::Ping(b),
        Frame::Pong(b) => Message::Pong(b),
        Frame::Close => Message::Close(None),
    }
}

/// # Errors
/// Returns `403` for non-node callers, `400` for invalid upgrade requests, `409`/`429`
/// on reservation conflict/capacity, or `500` when connection lifecycle state is absent.
fn require_context(request: &Request<Body>) -> Result<ConnectionContext> {
    request
        .extensions()
        .get::<ConnectionContext>()
        .cloned()
        .ok_or_else(|| Failure::new(500, "InternalError", "missing connection lifecycle"))
}

/// # Errors
/// Returns `500` when connection lifecycle state is missing or `400` on invalid upgrade.
async fn extract_ws_upgrade(
    request: Request<Body>,
) -> Result<(ConnectionContext, WebSocketUpgrade)> {
    let context = require_context(&request)?;
    let (mut parts, _) = request.into_parts();
    let ws = WebSocketUpgrade::from_request_parts(&mut parts, &())
        .await
        .map_err(|error| {
            Failure::new(
                400,
                "BadRequest",
                format!("invalid WebSocket upgrade: {error}"),
            )
        })?;
    Ok((context, ws))
}

/// # Errors
/// Returns an error when the operation or validation fails.
pub async fn connect(api: &Api, user: &User, request: Request<Body>) -> Result<Response> {
    let node = user.node_name().ok_or_else(|| {
        Failure::new(
            403,
            "Forbidden",
            "supervisor requires an enrolled node certificate",
        )
    })?;
    validate_upgrade_request(&request)?;
    require_registered_node(api, node).await?;
    let (context, ws) = extract_ws_upgrade(request).await?;
    let registration = reserve_node_tunnel(api, node)?;
    Ok(ws
        .protocols([PROTOCOL])
        .max_frame_size(MAX_FRAME)
        .max_message_size(MAX_FRAME)
        .write_buffer_size(16 * 1024)
        .max_write_buffer_size(128 * 1024)
        .on_upgrade(move |socket| async move {
            let socket = socket
                .map(ws_to_frame)
                .sink_map_err(|error| io::Error::other(format!("supervisor WebSocket send failed: {error}")))
                .with(|frame: Frame| ready(Ok::<_, io::Error>(frame_to_ws(frame))));
            // Keep the TLS connection permit until the upgraded socket closes, and
            // terminate upgrades when the API process shuts down or serve is dropped.
            tokio::select! { _ = context.shutdown.cancelled() => {}, _ = registration.serve(socket) => {} }
            drop(context);
        }))
}
