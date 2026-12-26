#![expect(
    clippy::expect_used,
    reason = "workers unwrap handles created in the same scope"
)]
use crate::{
    mux_config,
    socket::{bridge, Frame, Socket, MAX_FRAME, PIPE_BUFFER},
    KUBELET, PROTOCOL,
};
use futures_util::{
    future::{poll_fn, ready},
    SinkExt, StreamExt,
};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    task::JoinSet,
    time::Instant,
};
use tokio_tungstenite::{
    connect_async_tls_with_config,
    tungstenite::{
        client::IntoClientRequest,
        protocol::{Message, WebSocketConfig},
    },
    Connector,
};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
fn transport_error() -> io::Error {
    io::Error::other("supervisor WebSocket transport failed")
}

/// Builds and validates the WSS upgrade request for a worker tunnel.
///
/// # Errors
/// Returns `InvalidInput` or transport errors for invalid scheme, target, or URI.
///
/// # Panics
/// Panics only if the static protocol header constant fails to parse.
fn build_worker_request(
    url: &str,
    target: SocketAddr,
) -> io::Result<tokio_tungstenite::tungstenite::handshake::client::Request> {
    if !target.ip().is_loopback() || !url.starts_with("wss://") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "supervisor requires WSS and loopback destination",
        ));
    }
    let mut request = url.into_client_request().map_err(|_| transport_error())?;
    validate_worker_uri(request.uri())?;
    request.headers_mut().insert(
        "sec-websocket-protocol",
        PROTOCOL.parse().expect("fixed protocol"),
    );
    Ok(request)
}
/// Ensures the tunnel URI has a userinfo-free authority and fixed path.
///
/// # Errors
/// Returns `InvalidInput` when the authority or path is invalid.
fn validate_worker_uri(uri: &tokio_tungstenite::tungstenite::http::Uri) -> io::Result<()> {
    let valid_authority = uri.authority().is_some_and(|a| !a.as_str().contains('@'));
    let valid_path = uri.path_and_query().map(|p| p.as_str()) == Some("/v1-h3s/connect");
    if !valid_authority || !valid_path {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "supervisor requires a server authority and the fixed connect path",
        ));
    }
    Ok(())
}
fn worker_ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(MAX_FRAME))
        .max_frame_size(Some(MAX_FRAME))
        .write_buffer_size(16 * 1024)
        .max_write_buffer_size(128 * 1024)
}
/// Maps control or unexpected WebSocket messages into supervisor frames.
///
/// # Errors
/// Returns `InvalidData` for non-binary, non-control messages.
fn classify_ws_control(message: Message) -> io::Result<Frame> {
    match message {
        Message::Ping(b) => Ok(Frame::Ping(b)),
        Message::Pong(b) => Ok(Frame::Pong(b)),
        Message::Close(_) => Ok(Frame::Close),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected WebSocket message",
        )),
    }
}
/// Maps a decoded WebSocket message into a supervisor frame.
///
/// # Errors
/// Returns `InvalidData` for unsupported message variants.
fn classify_ws_message(message: Message) -> io::Result<Frame> {
    match message {
        Message::Binary(b) => Ok(Frame::Binary(b)),
        other => classify_ws_control(other),
    }
}
/// Converts a fallible tungstenite message into a supervisor frame.
///
/// # Errors
/// Returns transport or `InvalidData` errors.
fn adapt_in_message(
    message: Result<Message, tokio_tungstenite::tungstenite::Error>,
) -> io::Result<Frame> {
    let message = message
        .map_err(|err| io::Error::other(format!("supervisor WebSocket transport failed: {err}")))?;
    classify_ws_message(message)
}
fn adapt_out_frame(frame: Frame) -> Message {
    match frame {
        Frame::Binary(b) => Message::Binary(b),
        Frame::Ping(b) => Message::Ping(b),
        Frame::Pong(b) => Message::Pong(b),
        Frame::Close => Message::Close(None),
    }
}
/// Verifies that the server echoed the required supervisor subprotocol.
///
/// # Errors
/// Returns transport error when the negotiated subprotocol differs.
fn validate_worker_protocol(proto: Option<&str>) -> io::Result<()> {
    if proto != Some(PROTOCOL) {
        return Err(transport_error());
    }
    Ok(())
}
/// Connects the worker TLS WebSocket and verifies protocol negotiation.
///
/// # Errors
/// Returns transport errors on timeout, connect, or protocol mismatch.
async fn connect_worker_socket(
    request: tokio_tungstenite::tungstenite::handshake::client::Request,
    tls: Arc<rustls::ClientConfig>,
) -> io::Result<impl Socket> {
    let config = worker_ws_config();
    let (socket, response) = tokio::time::timeout(
        Duration::from_secs(10),
        connect_async_tls_with_config(request, Some(config), true, Some(Connector::Rustls(tls))),
    )
    .await
    .map_err(|_| transport_error())?
    .map_err(|_| transport_error())?;
    validate_worker_protocol(
        response
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok()),
    )?;
    Ok(socket
        .map(adapt_in_message)
        .sink_map_err(|_| transport_error())
        .with(|m: Frame| ready(Ok::<_, io::Error>(adapt_out_frame(m)))))
}
/// The production agent always selects 127.0.0.1:10250. A non-loopback target is
/// rejected even when this library is called directly. No CRI socket forwarding.
///
/// # Errors
/// Returns input, connection, or tunnel transport errors.
pub async fn run_worker(
    url: &str,
    tls: Arc<rustls::ClientConfig>,
    target: SocketAddr,
) -> io::Result<()> {
    let request = build_worker_request(url, target)?;
    let socket = connect_worker_socket(request, tls).await?;
    eprintln!("h3s supervisor connected");
    serve_worker(socket, target).await
}
/// Run one independent supervised WSS tunnel worker per configured endpoint.
pub async fn run_workers(urls: &[String], tls: Arc<rustls::ClientConfig>, target: SocketAddr) {
    run_workers_with(urls, move |url| {
        let tls = Arc::clone(&tls);
        async move { run_worker(&url, tls, target).await }
    })
    .await;
}

async fn run_workers_with<F, Fut>(urls: &[String], run: F)
where
    F: Fn(String) -> Fut + Clone + Send + 'static,
    Fut: std::future::Future<Output = io::Result<()>> + Send + 'static,
{
    let mut workers = JoinSet::new();
    for url in urls {
        let run = run.clone();
        let url = url.clone();
        workers.spawn(async move { supervise_worker(url, run).await });
    }
    while workers.join_next().await.is_some() {}
}

fn reset_delay(elapsed: Duration, delay: u64) -> u64 {
    if elapsed > Duration::from_secs(60) {
        1
    } else {
        delay
    }
}

fn grow_delay(delay: u64) -> u64 {
    (delay * 2).min(30)
}

async fn supervise_worker<F, Fut>(url: String, mut run: F)
where
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = io::Result<()>>,
{
    let mut delay = 1;
    loop {
        let started = Instant::now();
        let result = run(url.clone()).await;
        delay = reset_delay(started.elapsed(), delay);
        drop(result);
        tokio::time::sleep(Duration::from_secs(delay)).await;
        delay = grow_delay(delay);
    }
}

/// Serves inbound multiplexed streams over an established worker socket.
///
/// # Errors
/// Returns transport errors from yamux or the socket bridge.
pub(crate) async fn serve_worker(socket: impl Socket, target: SocketAddr) -> io::Result<()> {
    let (io, pipe) = tokio::io::duplex(PIPE_BUFFER);
    let mut conn = yamux::Connection::new(io.compat(), mux_config(), yamux::Mode::Server);
    let mut tasks = JoinSet::new();
    let mux = async {
        loop {
            tokio::select! {
                next=poll_fn(|cx|conn.poll_next_inbound(cx))=>match next {
                    Some(Ok(stream))=>{
                        if tasks.len()>=crate::MAX_STREAMS {drop(stream);continue;}
                        tasks.spawn(forward(stream,target));
                    }
                    Some(Err(_))=>return Err(transport_error()),None=>return Ok(()),
                },
                Some(_)=tasks.join_next(),if !tasks.is_empty()=>{},
            }
        }
    };
    tokio::select! { result=mux=>result,result=bridge(socket,pipe)=>result }
}
/// Reads the single-byte service discriminator with a 3s timeout.
///
/// # Errors
/// Returns transport errors on timeout or read failure.
async fn read_service_tag(
    stream: &mut tokio_util::compat::Compat<yamux::Stream>,
) -> io::Result<u8> {
    tokio::time::timeout(Duration::from_secs(3), stream.read_u8())
        .await
        .map_err(|err| io::Error::other(format!("supervisor WebSocket transport failed: {err}")))?
}
/// Sends a rejection byte (`0`) and shuts down the stream.
///
/// # Errors
/// Returns I/O errors from write or shutdown.
async fn reject_stream(stream: &mut tokio_util::compat::Compat<yamux::Stream>) -> io::Result<()> {
    stream.write_u8(0).await?;
    stream.shutdown().await
}
async fn connect_kubelet(target: SocketAddr) -> Option<TcpStream> {
    tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(target))
        .await
        .ok()
        .and_then(Result::ok)
}
/// Acknowledges (`1`) and copies bytes bidirectionally to the kubelet socket.
///
/// # Errors
/// Returns I/O errors from write, flush, or bidirectional copy.
async fn relay_kubelet(
    stream: &mut tokio_util::compat::Compat<yamux::Stream>,
    socket: &mut TcpStream,
) -> io::Result<()> {
    stream.write_u8(1).await?;
    stream.flush().await?;
    let _ = tokio::io::copy_bidirectional(stream, socket).await?;
    Ok(())
}
/// Validates the service discriminator and relays a stream to the loopback kubelet.
///
/// # Errors
/// Returns I/O errors from stream handshake or relay.
async fn forward(stream: yamux::Stream, target: SocketAddr) -> io::Result<()> {
    let mut stream = stream.compat();
    if read_service_tag(&mut stream).await? != KUBELET {
        return reject_stream(&mut stream).await;
    }
    let Some(mut socket) = connect_kubelet(target).await else {
        return reject_stream(&mut stream).await;
    };
    relay_kubelet(&mut stream, &mut socket).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn test_tls() -> Arc<rustls::ClientConfig> {
        Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
        )
    }

    /// # Panics
    /// Panics when backoff reset or growth does not follow the bounded contract.
    #[test]
    fn worker_delay_resets_past_minute_and_caps_at_thirty_seconds() {
        assert_eq!(
            reset_delay(Duration::from_secs(60), 8),
            8,
            "exact minute does not reset"
        );
        assert_eq!(
            reset_delay(Duration::from_secs(61), 8),
            1,
            "past minute resets"
        );
        assert_eq!(grow_delay(1), 2, "double one");
        assert_eq!(grow_delay(16), 30, "cap at thirty");
        assert_eq!(grow_delay(30), 30, "stay capped");
    }

    /// # Panics
    /// Panics when per-endpoint supervision does not start independently and stop on cancel.
    #[tokio::test(start_paused = true)]
    async fn workers_supervise_each_endpoint_with_independent_backoff() {
        let starts = Arc::new(AtomicU64::new(0));
        let observed = Arc::clone(&starts);
        let run = move |_url: String| {
            let observed = Arc::clone(&observed);
            async move {
                observed.fetch_add(1, Ordering::Relaxed);
                Err(io::Error::other("down"))
            }
        };
        let urls = vec![
            "wss://a/v1-h3s/connect".to_owned(),
            "wss://b/v1-h3s/connect".to_owned(),
        ];
        let task = tokio::spawn(async move { run_workers_with(&urls, run).await });
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(starts.load(Ordering::Relaxed) >= 4, "both workers retried");
        task.abort();
        let joined = task.await;
        assert!(joined.is_err(), "aborted fanout stops");
    }

    /// # Panics
    /// Panics when real worker fanout fails to start and be cancellable.
    #[tokio::test]
    async fn run_workers_spawns_real_workers_and_stops_when_aborted() {
        let urls = vec!["wss://127.0.0.1:1/v1-h3s/connect".to_owned()];
        let tls = test_tls();
        let task = tokio::spawn(async move {
            run_workers(&urls, tls, "127.0.0.1:1".parse().expect("loopback")).await
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        task.abort();
        let joined = task.await;
        assert!(joined.is_err(), "aborted real fanout stops");
    }

    /// # Panics
    /// Panics when worker request validation accepts invalid URLs or targets.
    #[test]
    fn worker_request_validation_rejects_bad_scheme_target_authority_and_path() {
        let loop_addr: SocketAddr = "127.0.0.1:10250".parse().expect("loopback");
        let pub_addr: SocketAddr = "192.0.2.1:10250".parse().expect("public");
        assert!(
            build_worker_request("ws://127.0.0.1:1/v1-h3s/connect", loop_addr).is_err(),
            "ws scheme rejected"
        );
        assert!(
            build_worker_request("wss://127.0.0.1:1/v1-h3s/connect", pub_addr).is_err(),
            "non-loopback target rejected"
        );
        assert!(
            build_worker_request("wss://u:p@127.0.0.1:1/v1-h3s/connect", loop_addr).is_err(),
            "userinfo authority rejected"
        );
        assert!(
            build_worker_request("wss://127.0.0.1:1/wrong", loop_addr).is_err(),
            "non-connect path rejected"
        );
        let ok = build_worker_request("wss://127.0.0.1:1/v1-h3s/connect", loop_addr)
            .expect("valid request");
        assert_eq!(
            ok.headers()
                .get("sec-websocket-protocol")
                .and_then(|v| v.to_str().ok()),
            Some(PROTOCOL),
            "protocol header set"
        );
        let cfg = worker_ws_config();
        assert_eq!(cfg.max_frame_size, Some(MAX_FRAME), "frame cap matches");
        assert_eq!(cfg.write_buffer_size, 16 * 1024, "write buffer matches");
        assert_eq!(
            cfg.max_write_buffer_size,
            128 * 1024,
            "max write buffer matches"
        );
        assert!(
            validate_worker_protocol(Some(PROTOCOL)).is_ok(),
            "matching proto accepted"
        );
        assert!(
            validate_worker_protocol(Some("wrong")).is_err(),
            "wrong proto rejected"
        );
        assert!(
            validate_worker_protocol(None).is_err(),
            "missing proto rejected"
        );
    }

    /// # Panics
    /// Panics when inbound WebSocket frame adaptation misclassifies variants.
    #[test]
    fn worker_inbound_message_adapter_covers_all_variants() {
        let b = bytes::Bytes::from_static(b"abc");
        assert!(
            matches!(adapt_in_message(Ok(Message::Binary(b.clone()))).expect("bin"), Frame::Binary(x) if x == b),
            "bin"
        );
        assert!(
            matches!(adapt_in_message(Ok(Message::Ping(b.clone()))).expect("ping"), Frame::Ping(x) if x == b),
            "ping"
        );
        assert!(
            matches!(
                adapt_in_message(Ok(Message::Pong(b))).expect("pong"),
                Frame::Pong(_)
            ),
            "pong"
        );
        assert!(
            matches!(
                adapt_in_message(Ok(Message::Close(None))).expect("close"),
                Frame::Close
            ),
            "close"
        );
        let bad = adapt_in_message(Ok(Message::Text("no".into()))).expect_err("text rejected");
        assert_eq!(bad.kind(), io::ErrorKind::InvalidData, "text rejected");
    }

    /// # Panics
    /// Panics when outbound WebSocket frame adaptation misclassifies variants.
    #[test]
    fn worker_outbound_frame_adapter_covers_all_variants() {
        let b = bytes::Bytes::from_static(b"abc");
        assert!(
            matches!(
                adapt_out_frame(Frame::Binary(b.clone())),
                Message::Binary(_)
            ),
            "bin"
        );
        assert!(
            matches!(adapt_out_frame(Frame::Ping(b.clone())), Message::Ping(_)),
            "ping"
        );
        assert!(
            matches!(adapt_out_frame(Frame::Pong(b)), Message::Pong(_)),
            "pong"
        );
        assert!(
            matches!(adapt_out_frame(Frame::Close), Message::Close(None)),
            "close"
        );
    }

    /// # Panics
    /// Panics if the mock yamux forwarding fixture fails.
    async fn run_forward_case(tag: u8, target: SocketAddr, echo: bool) -> u8 {
        let (c_io, s_io) = tokio::io::duplex(PIPE_BUFFER);
        let mut c = yamux::Connection::new(c_io.compat(), mux_config(), yamux::Mode::Client);
        let mut s = yamux::Connection::new(s_io.compat(), mux_config(), yamux::Mode::Server);
        let srv = tokio::spawn(async move {
            let Some(Ok(stream)) = poll_fn(|cx| s.poll_next_inbound(cx)).await else {
                return;
            };
            let fwd = tokio::spawn(forward(stream, target));
            while let Some(Ok(_)) = poll_fn(|cx| s.poll_next_inbound(cx)).await {}
            drop(fwd.await);
        });
        let mut stream = poll_fn(|cx| c.poll_new_outbound(cx))
            .await
            .expect("out")
            .compat();
        let drive = tokio::spawn(async move {
            while let Some(Ok(_)) = poll_fn(|cx| c.poll_next_inbound(cx)).await {}
        });
        stream.write_u8(tag).await.expect("write tag");
        stream.flush().await.expect("flush");
        let ack = stream.read_u8().await.expect("ack");
        if echo {
            stream.write_all(b"pong").await.expect("send payload");
            stream.flush().await.expect("flush payload");
            let mut got = [0u8; 4];
            stream.read_exact(&mut got).await.expect("read echo");
            assert_eq!(&got, b"pong", "echoed payload");
        }
        srv.abort();
        drive.abort();
        ack
    }

    /// # Panics
    /// Panics when forward does not handle bad tag, closed port, or echo relay.
    #[tokio::test]
    async fn forward_handles_bad_tag_closed_port_and_echo_relay() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let echo = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 4];
            sock.read_exact(&mut buf).await.expect("read");
            sock.write_all(&buf).await.expect("write");
        });
        assert_eq!(
            run_forward_case(9, addr, false).await,
            0,
            "bad tag rejected"
        );
        let closed: SocketAddr = "127.0.0.1:1".parse().expect("closed");
        assert_eq!(
            run_forward_case(KUBELET, closed, false).await,
            0,
            "closed target rejected"
        );
        assert_eq!(
            run_forward_case(KUBELET, addr, true).await,
            1,
            "echo target accepted"
        );
        drop(echo.await);
    }

    /// # Panics
    /// Panics when run_worker fails to reject invalid input before connecting.
    #[tokio::test]
    async fn run_worker_rejects_invalid_input_immediately() {
        let err = run_worker(
            "http://127.0.0.1:1/v1-h3s/connect",
            test_tls(),
            "127.0.0.1:10250".parse().expect("loopback"),
        )
        .await
        .expect_err("invalid scheme");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "invalid scheme");
    }
}
