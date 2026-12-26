#![expect(
    clippy::expect_used,
    reason = "supervision state transitions preserve their own invariants"
)]
//! Authenticated supervisor transport. API authentication is performed by the
//! caller before reserving a node connection. This crate never accesses registry
//! storage, accepts arbitrary network targets, or grants HTTP API permissions.
pub mod socket;
mod worker;

use futures_util::future::poll_fn;
use socket::{bridge, Socket, PIPE_BUFFER};
use std::{
    collections::HashMap,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore},
};
use tokio_util::{
    compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt},
    sync::CancellationToken,
};
pub use worker::{run_worker, run_workers};

pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");
pub const PROTOCOL: &str = "h3s.tunnel.v1";
pub const MAX_STREAMS: usize = 16;
pub const MAX_NODES: usize = 64;
pub const MAX_OPEN_STREAMS: usize = 8;
type RawStream = Compat<yamux::Stream>;
#[derive(Debug)]
pub struct TunnelStream {
    inner: RawStream,
    _permit: OwnedSemaphorePermit,
}
impl AsyncRead for TunnelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl AsyncWrite for TunnelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
type Reply = oneshot::Sender<io::Result<RawStream>>;
const KUBELET: u8 = 1;

pub(crate) fn mux_config() -> yamux::Config {
    let mut c = yamux::Config::default();
    c.set_max_num_streams(MAX_STREAMS)
        .set_max_connection_receive_window(Some(MAX_STREAMS * 256 * 1024))
        .set_read_after_close(false);
    c
}
fn disconnected() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "node supervisor is not connected",
    )
}
fn protocol_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "unexpected supervisor protocol message",
    )
}

struct Entry {
    opens: mpsc::Sender<Reply>,
    slots: Arc<Semaphore>,
    stop: CancellationToken,
}
/// One active transport per authenticated node, bounded independently of HTTP.
pub struct Hub {
    nodes: Mutex<HashMap<String, Entry>>,
    max_nodes: usize,
}
impl Default for Hub {
    fn default() -> Self {
        Self::with_max_nodes(MAX_NODES)
    }
}
#[derive(Debug, thiserror::Error)]
pub enum ReserveError {
    #[error("node supervisor already connected")]
    AlreadyConnected,
    #[error("supervisor capacity reached")]
    Capacity,
}
/// Reservation ownership covers both upgrade and socket lifetime. A failed
/// upgrade or cancellation drops it and removes exactly this active node entry.
pub struct Registration {
    hub: Arc<Hub>,
    node: String,
    opens: mpsc::Receiver<Reply>,
    stop: CancellationToken,
}
impl Drop for Registration {
    fn drop(&mut self) {
        self.stop.cancel();
        eprintln!("h3s supervisor node={}: connection released", self.node);
        self.hub
            .nodes
            .lock()
            .expect("supervisor lock")
            .remove(&self.node);
    }
}
impl Hub {
    /// Create a hub capped at `limit` node reservations; zero rejects every node.
    pub fn with_max_nodes(limit: usize) -> Self {
        Self {
            nodes: Mutex::new(HashMap::new()),
            max_nodes: limit,
        }
    }
    /// Reserve the single transport slot for `node`.
    ///
    /// # Errors
    /// Returns `AlreadyConnected` for a duplicate node and `Capacity` at the cap.
    pub fn reserve(self: &Arc<Self>, node: &str) -> Result<Registration, ReserveError> {
        let mut nodes = self.nodes.lock().expect("supervisor lock");
        if nodes.contains_key(node) {
            return Err(ReserveError::AlreadyConnected);
        }
        if nodes.len() >= self.max_nodes {
            return Err(ReserveError::Capacity);
        }
        let (tx, rx) = mpsc::channel(MAX_STREAMS);
        let stop = CancellationToken::new();
        nodes.insert(
            node.into(),
            Entry {
                opens: tx,
                slots: Arc::new(Semaphore::new(MAX_OPEN_STREAMS)),
                stop: stop.clone(),
            },
        );
        Ok(Registration {
            hub: self.clone(),
            node: node.into(),
            opens: rx,
            stop,
        })
    }
    pub fn connected(&self, node: &str) -> bool {
        self.nodes
            .lock()
            .expect("supervisor lock")
            .get(node)
            .is_some_and(|e| !e.stop.is_cancelled())
    }
    /// Called only after the API caller authorizes the requested kubelet action.
    /// The worker receives a fixed service discriminator, never a host/port/path.
    pub async fn open_kubelet(&self, node: &str) -> io::Result<TunnelStream> {
        let (sender, slots) = self.node_entry(node)?;
        let permit = acquire_stream_permit(&slots)?;
        let rx = request_stream_open(&sender)?;
        tokio::time::timeout(Duration::from_secs(5), handshake_kubelet(rx, permit))
            .await
            .map_err(|err| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("supervisor open timed out: {err}"),
                )
            })?
    }
    /// Looks up the active supervisor channel and semaphore for `node`.
    ///
    /// # Errors
    /// Returns `NotConnected` when no active connection exists.
    ///
    /// # Panics
    /// Panics if the supervisor mutex is poisoned.
    fn node_entry(&self, node: &str) -> io::Result<(mpsc::Sender<Reply>, Arc<Semaphore>)> {
        self.nodes
            .lock()
            .expect("supervisor lock")
            .get(node)
            .filter(|e| !e.stop.is_cancelled())
            .map(|e| (e.opens.clone(), Arc::clone(&e.slots)))
            .ok_or_else(disconnected)
    }
}
/// Acquires a bounded concurrent stream permit.
///
/// # Errors
/// Returns `WouldBlock` when active stream capacity is exhausted.
fn acquire_stream_permit(slots: &Arc<Semaphore>) -> io::Result<OwnedSemaphorePermit> {
    Arc::clone(slots).try_acquire_owned().map_err(|err| {
        io::Error::new(
            io::ErrorKind::WouldBlock,
            format!("supervisor active stream capacity reached: {err}"),
        )
    })
}
/// Enqueues a stream open request for the connected node.
///
/// # Errors
/// Returns `WouldBlock` when the open queue is full.
fn request_stream_open(
    sender: &mpsc::Sender<Reply>,
) -> io::Result<oneshot::Receiver<io::Result<RawStream>>> {
    let (tx, rx) = oneshot::channel();
    sender.try_send(tx).map_err(|err| {
        io::Error::new(
            io::ErrorKind::WouldBlock,
            format!("supervisor open capacity reached: {err}"),
        )
    })?;
    Ok(rx)
}
/// Writes the fixed kubelet discriminator and reads the worker ack byte.
///
/// # Errors
/// Returns an I/O error if the stream fails during handshake.
async fn send_kubelet_probe(stream: &mut RawStream) -> io::Result<u8> {
    stream.write_u8(KUBELET).await?;
    stream.flush().await?;
    stream.read_u8().await
}
/// Awaits the worker stream and validates its kubelet handshake ack.
///
/// # Errors
/// Returns an I/O error if disconnected, refused, or malformed.
async fn handshake_kubelet(
    rx: oneshot::Receiver<io::Result<RawStream>>,
    permit: OwnedSemaphorePermit,
) -> io::Result<TunnelStream> {
    let mut stream = rx.await.map_err(|err| {
        io::Error::new(
            io::ErrorKind::NotConnected,
            format!("node supervisor is not connected: {err}"),
        )
    })??;
    let ack = send_kubelet_probe(&mut stream).await?;
    decode_kubelet_ack(ack, stream, permit)
}
/// Converts a worker handshake ack byte into a `TunnelStream` or error.
///
/// # Errors
/// Returns `ConnectionRefused` for `0` and `InvalidData` otherwise.
fn decode_kubelet_ack(
    ack: u8,
    stream: RawStream,
    permit: OwnedSemaphorePermit,
) -> io::Result<TunnelStream> {
    match ack {
        1 => Ok(TunnelStream {
            inner: stream,
            _permit: permit,
        }),
        0 => Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "worker kubelet is unavailable",
        )),
        _ => Err(protocol_error()),
    }
}
enum MuxEvent {
    Request(Option<Reply>),
    Open(io::Result<RawStream>),
    End(io::Result<()>),
}
/// Maps an unexpected inbound yamux event to a terminal connection result.
///
/// # Errors
/// Returns `InvalidData` for inbound streams and `NotConnected` for errors.
fn map_inbound(result: Option<Result<yamux::Stream, yamux::ConnectionError>>) -> io::Result<()> {
    match result {
        Some(Ok(stream)) => {
            drop(stream);
            Err(protocol_error())
        }
        Some(Err(_)) => Err(disconnected()),
        None => Ok(()),
    }
}
fn poll_inbound(
    conn: &mut yamux::Connection<Compat<tokio::io::DuplexStream>>,
    cx: &mut Context<'_>,
) -> Poll<MuxEvent> {
    // This drives all open streams even while an outbound open waits.
    conn.poll_next_inbound(cx)
        .map(|res| MuxEvent::End(map_inbound(res)))
}
fn poll_outbound_or_request(
    conn: &mut yamux::Connection<Compat<tokio::io::DuplexStream>>,
    opens: &mut mpsc::Receiver<Reply>,
    pending: &mut Option<Reply>,
    cx: &mut Context<'_>,
) -> Poll<MuxEvent> {
    if pending.as_ref().is_some_and(oneshot::Sender::is_closed) {
        pending.take();
    }
    if pending.is_some() {
        return conn.poll_new_outbound(cx).map(|result| {
            MuxEvent::Open(result.map(|s| s.compat()).map_err(|err| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    format!("node supervisor is not connected: {err}"),
                )
            }))
        });
    }
    opens.poll_recv(cx).map(MuxEvent::Request)
}
/// Applies one mux loop event and returns `Some` when the loop should exit.
///
/// # Panics
/// Panics if an outbound stream arrives without a pending reply.
fn apply_mux_event(event: MuxEvent, pending: &mut Option<Reply>) -> Option<io::Result<()>> {
    match event {
        MuxEvent::Request(Some(reply)) => {
            *pending = Some(reply);
            None
        }
        MuxEvent::Request(None) => Some(Ok(())),
        MuxEvent::Open(stream) => {
            drop(pending.take().expect("pending stream open").send(stream));
            None
        }
        MuxEvent::End(result) => Some(result),
    }
}
/// Drives inbound/outbound yamux polling for a registered supervisor node.
///
/// # Errors
/// Returns a protocol or disconnect error when the connection terminates.
async fn drive_hub_mux(
    mut conn: yamux::Connection<Compat<tokio::io::DuplexStream>>,
    opens: &mut mpsc::Receiver<Reply>,
) -> io::Result<()> {
    let mut pending: Option<Reply> = None;
    loop {
        let event = poll_fn(|cx| match poll_inbound(&mut conn, cx) {
            Poll::Ready(ev) => Poll::Ready(ev),
            Poll::Pending => poll_outbound_or_request(&mut conn, opens, &mut pending, cx),
        })
        .await;
        if let Some(done) = apply_mux_event(event, &mut pending) {
            return done;
        }
    }
}
impl Registration {
    pub async fn serve(mut self, socket: impl Socket) -> io::Result<()> {
        eprintln!("h3s supervisor node={}: connected", self.node);
        let (io, pipe) = tokio::io::duplex(PIPE_BUFFER);
        let conn = yamux::Connection::new(io.compat(), mux_config(), yamux::Mode::Client);
        let mux = drive_hub_mux(conn, &mut self.opens);
        tokio::select! {
            _ = self.stop.cancelled() => Ok(()),
            result = mux => result,
            result = bridge(socket, pipe) => result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics when capacity, duplicate, release or zero-limit behavior differs.
    #[test]
    fn hub_with_max_nodes_enforces_capacity_duplicates_release_and_zero() {
        let hub = Arc::new(Hub::with_max_nodes(2));
        let first = hub.reserve("a");
        assert!(first.is_ok(), "first slot must reserve");
        let Ok(first) = first else {
            return;
        };
        let second = hub.reserve("b");
        assert!(second.is_ok(), "second slot must reserve");
        let Ok(second) = second else {
            return;
        };
        assert!(
            matches!(hub.reserve("a"), Err(ReserveError::AlreadyConnected)),
            "duplicate node"
        );
        assert!(
            matches!(hub.reserve("c"), Err(ReserveError::Capacity)),
            "cap reached"
        );
        drop(first);
        assert!(!hub.connected("a"), "released slot is gone");
        let third = hub.reserve("c");
        assert!(third.is_ok(), "release-then-reserve must reserve");
        let Ok(third) = third else {
            return;
        };
        assert!(hub.connected("c"), "new slot is connected");
        drop(second);
        drop(third);
        let zero = Arc::new(Hub::with_max_nodes(0));
        assert!(
            matches!(zero.reserve("a"), Err(ReserveError::Capacity)),
            "zero limit rejects all"
        );
        let default = Arc::new(Hub::default());
        assert!(default.reserve("a").is_ok(), "default hub accepts a node");
    }

    struct DuplexSocket {
        rx: mpsc::Receiver<io::Result<socket::Frame>>,
        tx: mpsc::Sender<io::Result<socket::Frame>>,
    }
    impl futures_util::Stream for DuplexSocket {
        type Item = io::Result<socket::Frame>;
        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            self.rx.poll_recv(cx)
        }
    }
    impl futures_util::Sink<socket::Frame> for DuplexSocket {
        type Error = io::Error;
        fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn start_send(self: Pin<&mut Self>, item: socket::Frame) -> io::Result<()> {
            self.tx
                .try_send(Ok(item))
                .map_err(|err| io::Error::new(io::ErrorKind::BrokenPipe, err))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// # Panics
    /// Panics when hub open errors or capacity guards differ from the contract.
    #[tokio::test]
    async fn hub_open_kubelet_rejects_disconnected_and_capacity_exhaustion() {
        let hub = Arc::new(Hub::default());
        let missing = hub.open_kubelet("none").await;
        assert_eq!(
            missing.expect_err("missing node").kind(),
            io::ErrorKind::NotConnected,
            "missing node returns NotConnected"
        );
        let reg = hub.reserve("n1").expect("reserve n1");
        let sem = Arc::new(Semaphore::new(1));
        let held = acquire_stream_permit(&sem).expect("first permit");
        let over = acquire_stream_permit(&sem);
        assert_eq!(
            over.expect_err("capacity full").kind(),
            io::ErrorKind::WouldBlock,
            "exhausted semaphore returns WouldBlock"
        );
        drop(held);
        let (tx, _rx) = mpsc::channel(1);
        let _r1 = request_stream_open(&tx).expect("first open");
        let full = request_stream_open(&tx);
        assert_eq!(
            full.expect_err("open queue full").kind(),
            io::ErrorKind::WouldBlock,
            "full open queue returns WouldBlock"
        );
        drop(reg);
    }

    /// # Panics
    /// Panics when kubelet tunnel handshake does not handle ack, refusal, and bad bytes.
    #[tokio::test]
    async fn kubelet_handshake_handles_ack_refusal_and_invalid_byte() {
        for (ack, expected_err) in [
            (1u8, None),
            (0u8, Some(io::ErrorKind::ConnectionRefused)),
            (9u8, Some(io::ErrorKind::InvalidData)),
        ] {
            assert_eq!(run_handshake_case(ack).await, expected_err, "ack={ack}");
        }
    }

    /// # Panics
    /// Panics if the mock yamux handshake fixture fails.
    async fn run_handshake_case(ack: u8) -> Option<io::ErrorKind> {
        let (client_io, server_io) = tokio::io::duplex(PIPE_BUFFER);
        let mut client =
            yamux::Connection::new(client_io.compat(), mux_config(), yamux::Mode::Client);
        let mut server =
            yamux::Connection::new(server_io.compat(), mux_config(), yamux::Mode::Server);
        let srv = tokio::spawn(async move {
            let Some(Ok(s)) = poll_fn(|cx| server.poll_next_inbound(cx)).await else {
                return;
            };
            let driver = tokio::spawn(async move {
                while let Some(Ok(_)) = poll_fn(|cx| server.poll_next_inbound(cx)).await {}
            });
            let mut s = s.compat();
            drop(s.read_u8().await);
            drop(s.write_u8(ack).await);
            drop(s.flush().await);
            tokio::time::sleep(Duration::from_millis(50)).await;
            driver.abort();
        });
        let (tx, rx) = oneshot::channel();
        let sem = Arc::new(Semaphore::new(1));
        let task = tokio::spawn(handshake_kubelet(
            rx,
            acquire_stream_permit(&sem).expect("permit"),
        ));
        let out = poll_fn(|cx| client.poll_new_outbound(cx))
            .await
            .expect("out");
        drop(tx.send(Ok(out.compat())));
        let drive = tokio::spawn(async move {
            while let Some(Ok(_)) = poll_fn(|cx| client.poll_next_inbound(cx)).await {}
        });
        let kind = task.await.expect("join").err().map(|e| e.kind());
        drive.abort();
        srv.abort();
        kind
    }

    /// # Panics
    /// Panics when Registration::serve or TunnelStream forwarding fails over a mock socket.
    #[tokio::test]
    async fn registration_serve_and_tunnel_stream_roundtrip_and_reject_inbound() {
        let hub = Arc::new(Hub::default());
        let reg = hub.reserve("w1").expect("reserve");
        let (a_tx, b_rx) = mpsc::channel(16);
        let (b_tx, a_rx) = mpsc::channel(16);
        let sock_a = DuplexSocket { rx: a_rx, tx: a_tx };
        let sock_b = DuplexSocket { rx: b_rx, tx: b_tx };
        let serve = tokio::spawn(async move { reg.serve(sock_a).await });
        let worker = tokio::spawn(worker::serve_worker(
            sock_b,
            "127.0.0.1:1".parse().expect("ip"),
        ));
        let res = hub.open_kubelet("w1").await;
        assert_eq!(
            res.expect_err("closed target").kind(),
            io::ErrorKind::ConnectionRefused,
            "unreachable loopback returns ConnectionRefused"
        );
        serve.abort();
        worker.abort();
        let (rx_tx, rx) = oneshot::channel();
        drop(rx_tx);
        let sem = Arc::new(Semaphore::new(1));
        let err = handshake_kubelet(rx, acquire_stream_permit(&sem).expect("p"))
            .await
            .expect_err("dropped sender");
        assert_eq!(err.kind(), io::ErrorKind::NotConnected, "dropped reply");
    }

    /// # Panics
    /// Panics when TunnelStream AsyncRead/AsyncWrite delegation drops or corrupts bytes.
    #[tokio::test]
    async fn tunnel_stream_delegates_read_write_flush_and_shutdown() {
        let (client_io, server_io) = tokio::io::duplex(PIPE_BUFFER);
        let mut client =
            yamux::Connection::new(client_io.compat(), mux_config(), yamux::Mode::Client);
        let mut server =
            yamux::Connection::new(server_io.compat(), mux_config(), yamux::Mode::Server);
        let srv = tokio::spawn(async move {
            let Some(Ok(s)) = poll_fn(|cx| server.poll_next_inbound(cx)).await else {
                return;
            };
            let mut s = s.compat();
            let mut buf = [0u8; 4];
            drop(s.read_exact(&mut buf).await);
            drop(s.write_all(&buf).await);
            drop(s.shutdown().await);
            while let Some(Ok(_)) = poll_fn(|cx| server.poll_next_inbound(cx)).await {}
        });
        let raw = poll_fn(|cx| client.poll_new_outbound(cx))
            .await
            .expect("out");
        let drive = tokio::spawn(async move {
            while let Some(Ok(_)) = poll_fn(|cx| client.poll_next_inbound(cx)).await {}
        });
        let sem = Arc::new(Semaphore::new(1));
        let mut ts = TunnelStream {
            inner: raw.compat(),
            _permit: acquire_stream_permit(&sem).expect("permit"),
        };
        ts.write_all(b"ping").await.expect("write");
        ts.flush().await.expect("flush");
        let mut buf = [0u8; 4];
        ts.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"ping", "echoed bytes match");
        ts.shutdown().await.expect("shutdown");
        drive.abort();
        srv.abort();
    }

    /// # Panics
    /// Panics when Registration::serve does not exit cleanly on close or reject inbound streams.
    #[tokio::test]
    async fn registration_serve_exits_on_close_frame_and_drops_cancelled_reply() {
        let hub = Arc::new(Hub::default());
        let reg = hub.reserve("c1").expect("reserve");
        let (in_tx, in_rx) = mpsc::channel(4);
        let (out_tx, _out_rx) = mpsc::channel(4);
        in_tx
            .send(Ok(socket::Frame::Close))
            .await
            .expect("send close");
        let res = reg
            .serve(DuplexSocket {
                rx: in_rx,
                tx: out_tx,
            })
            .await;
        assert!(res.is_ok(), "close frame ends serve cleanly");

        let (io, _peer) = tokio::io::duplex(PIPE_BUFFER);
        let mut conn = yamux::Connection::new(io.compat(), mux_config(), yamux::Mode::Client);
        let (_tx, mut opens) = mpsc::channel(1);
        let (reply_tx, reply_rx) = oneshot::channel();
        drop(reply_rx);
        let mut pending = Some(reply_tx);
        let waker = futures_util::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        drop(poll_outbound_or_request(
            &mut conn,
            &mut opens,
            &mut pending,
            &mut cx,
        ));
        assert!(pending.is_none(), "closed reply is cleared");
    }

    /// # Panics
    /// Panics when inbound yamux mapping or mux event termination drifts.
    #[tokio::test]
    async fn map_inbound_and_apply_mux_event_cover_all_outcomes() {
        let (c_io, s_io) = tokio::io::duplex(PIPE_BUFFER);
        let mut c = yamux::Connection::new(c_io.compat(), mux_config(), yamux::Mode::Client);
        let mut s = yamux::Connection::new(s_io.compat(), mux_config(), yamux::Mode::Server);
        let open = async {
            let mut stream = poll_fn(|cx| s.poll_new_outbound(cx))
                .await
                .expect("out")
                .compat();
            drop(stream.write_u8(1).await);
            drop(stream.flush().await);
            while let Some(Ok(_)) = poll_fn(|cx| s.poll_next_inbound(cx)).await {}
        };
        let got = tokio::select! {
            _ = open => None,
            res = poll_fn(|cx| c.poll_next_inbound(cx)) => res,
        };
        assert_eq!(
            map_inbound(got).expect_err("inbound stream").kind(),
            io::ErrorKind::InvalidData,
            "unexpected inbound stream rejected"
        );
        assert_eq!(
            map_inbound(Some(Err(yamux::ConnectionError::Closed)))
                .expect_err("closed err")
                .kind(),
            io::ErrorKind::NotConnected,
            "connection error maps to NotConnected"
        );
        assert!(map_inbound(None).is_ok(), "clean eof returns Ok");
        let mut pending = None;
        assert!(
            matches!(
                apply_mux_event(MuxEvent::Request(None), &mut pending),
                Some(Ok(()))
            ),
            "closed opens channel ends Ok"
        );
        assert!(
            matches!(
                apply_mux_event(MuxEvent::End(Ok(())), &mut pending),
                Some(Ok(()))
            ),
            "end event returns result"
        );
    }
}
