//! Bounded WebSocket byte transport with active peer liveness checks.
use bytes::Bytes;
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use std::{
    io,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    sync::{mpsc, watch},
    time::Instant,
};

pub const MAX_FRAME: usize = 64 * 1024;
pub const PIPE_BUFFER: usize = 64 * 1024;
/// Only binary application frames are accepted. Text never becomes tunnel data.
#[derive(Debug)]
pub enum Frame {
    Binary(Bytes),
    Ping(Bytes),
    Pong(Bytes),
    Close,
}
pub trait Socket:
    Stream<Item = io::Result<Frame>> + Sink<Frame, Error = io::Error> + Unpin + Send
{
}
impl<T> Socket for T where
    T: Stream<Item = io::Result<Frame>> + Sink<Frame, Error = io::Error> + Unpin + Send
{
}
fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "supervisor transport stalled")
}

struct RxState {
    write: tokio::io::WriteHalf<DuplexStream>,
    control_tx: mpsc::Sender<Frame>,
    ack_tx: watch::Sender<Instant>,
    expected: Arc<AtomicU64>,
}
/// Writes a bounded binary frame payload into the duplex pipe.
///
/// # Errors
/// Returns `InvalidData` when oversized or `TimedOut`/I/O errors.
async fn write_binary_frame(
    write: &mut tokio::io::WriteHalf<DuplexStream>,
    data: &[u8],
) -> io::Result<()> {
    if data.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized tunnel frame",
        ));
    }
    tokio::time::timeout(Duration::from_secs(10), write.write_all(data))
        .await
        .map_err(|err| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("supervisor transport stalled: {err}"),
            )
        })?
}
/// Queues a pong response for a bounded ping payload.
///
/// # Errors
/// Returns `InvalidData` when oversized or `BrokenPipe` if closed.
async fn reply_ping_frame(control_tx: &mpsc::Sender<Frame>, data: Bytes) -> io::Result<()> {
    if data.len() > 125 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "oversized ping"));
    }
    control_tx
        .send(Frame::Pong(data))
        .await
        .map_err(|err| io::Error::new(io::ErrorKind::BrokenPipe, err))
}
fn record_pong_ack(ack_tx: &watch::Sender<Instant>, expected: &AtomicU64, data: &[u8]) {
    if data == expected.load(Ordering::Relaxed).to_be_bytes() {
        ack_tx.send_replace(Instant::now());
    }
}
/// Processes a single incoming socket frame and returns whether to continue.
///
/// # Errors
/// Propagates frame validation, backpressure, or pipe write errors.
async fn handle_rx_frame(frame: Frame, state: &mut RxState) -> io::Result<bool> {
    match frame {
        Frame::Binary(data) => write_binary_frame(&mut state.write, &data)
            .await
            .map(|()| true),
        Frame::Ping(data) => reply_ping_frame(&state.control_tx, data)
            .await
            .map(|()| true),
        Frame::Pong(data) => {
            record_pong_ack(&state.ack_tx, &state.expected, data.as_ref());
            Ok(true)
        }
        Frame::Close => Ok(false),
    }
}
/// Reads incoming frames until EOF, close frame, or transport error.
///
/// # Errors
/// Propagates stream read or frame handling errors.
async fn run_receive(
    mut source: impl Stream<Item = io::Result<Frame>> + Unpin,
    mut state: RxState,
) -> io::Result<()> {
    while let Some(frame) = source.next().await {
        if !handle_rx_frame(frame?, &mut state).await? {
            return Ok(());
        }
    }
    Ok(())
}
/// Checks peer pong freshness and constructs the next keepalive ping.
///
/// # Errors
/// Returns `TimedOut` when no matching pong arrived within 30s.
fn next_ping_frame(ack_rx: &watch::Receiver<Instant>, nonce: &AtomicU64) -> io::Result<Frame> {
    if ack_rx.borrow().elapsed() > Duration::from_secs(30) {
        return Err(timed_out());
    }
    let n = nonce.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    Ok(Frame::Ping(Bytes::copy_from_slice(&n.to_be_bytes())))
}
/// Selects the next outbound ping, pong, or binary frame to transmit.
///
/// # Errors
/// Propagates timeout or pipe read errors.
async fn next_tx_frame(
    tick: &mut tokio::time::Interval,
    read: &mut tokio::io::ReadHalf<DuplexStream>,
    buffer: &mut [u8],
    control_rx: &mut mpsc::Receiver<Frame>,
    ack_rx: &watch::Receiver<Instant>,
    nonce: &AtomicU64,
) -> io::Result<Option<Frame>> {
    tokio::select! {
        _ = tick.tick() => next_ping_frame(ack_rx, nonce).map(Some),
        Some(frame) = control_rx.recv() => Ok(Some(frame)),
        count = read.read(buffer) => {
            let count = count?;
            let slice = buffer.get(..count).unwrap_or_default();
            Ok((count > 0).then(|| Frame::Binary(Bytes::copy_from_slice(slice))))
        }
    }
}
/// Pumps outbound frames to the socket sink with per-send timeouts.
///
/// # Errors
/// Propagates keepalive timeout, pipe read, or sink errors.
async fn run_transmit(
    mut sink: impl Sink<Frame, Error = io::Error> + Unpin,
    mut read: tokio::io::ReadHalf<DuplexStream>,
    mut control_rx: mpsc::Receiver<Frame>,
    ack_rx: watch::Receiver<Instant>,
    nonce: Arc<AtomicU64>,
) -> io::Result<()> {
    let mut tick = tokio::time::interval(Duration::from_secs(10));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut buffer = vec![0u8; 16 * 1024];
    while let Some(frame) = next_tx_frame(
        &mut tick,
        &mut read,
        &mut buffer,
        &mut control_rx,
        &ack_rx,
        &nonce,
    )
    .await?
    {
        tokio::time::timeout(Duration::from_secs(10), sink.send(frame))
            .await
            .map_err(|err| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("supervisor transport stalled: {err}"),
                )
            })??;
    }
    Ok(())
}
/// Bridges a bounded WebSocket transport to a duplex byte pipe.
///
/// # Errors
/// Returns timeout, validation, or underlying transport errors.
pub async fn bridge(socket: impl Socket, pipe: DuplexStream) -> io::Result<()> {
    let (sink, source) = socket.split();
    let (read, write) = tokio::io::split(pipe);
    let (control_tx, control_rx) = mpsc::channel(4);
    let (ack_tx, ack_rx) = watch::channel(Instant::now());
    let nonce = Arc::new(AtomicU64::new(0));
    let rx_state = RxState {
        write,
        control_tx,
        ack_tx,
        expected: Arc::clone(&nonce),
    };
    tokio::select! {
        result = run_receive(source, rx_state) => result,
        result = run_transmit(sink, read, control_rx, ack_rx, nonce) => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        pin::Pin,
        sync::Mutex,
        task::{Context, Poll},
    };
    struct Silent {
        received: mpsc::Receiver<io::Result<Frame>>,
        sent: Arc<Mutex<Vec<Frame>>>,
    }
    impl Stream for Silent {
        type Item = io::Result<Frame>;
        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            self.received.poll_recv(cx)
        }
    }
    impl Sink<Frame> for Silent {
        type Error = io::Error;
        fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn start_send(self: Pin<&mut Self>, frame: Frame) -> io::Result<()> {
            self.sent.lock().unwrap().push(frame);
            Ok(())
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    #[tokio::test(start_paused = true)]
    async fn missing_matching_pong_terminates_a_stalled_connection() {
        let (tx, rx) = mpsc::channel(4);
        let sent = Arc::new(Mutex::new(Vec::new()));
        let (_peer, pipe) = tokio::io::duplex(PIPE_BUFFER);
        let task = tokio::spawn(bridge(
            Silent {
                received: rx,
                sent: sent.clone(),
            },
            pipe,
        ));
        tokio::task::yield_now().await;
        assert!(sent
            .lock()
            .unwrap()
            .iter()
            .any(|f| matches!(f, Frame::Ping(_))));
        // Unsolicited/stale acknowledgements do not keep a dead peer alive.
        tx.send(Ok(Frame::Pong(Bytes::copy_from_slice(&0u64.to_be_bytes()))))
            .await
            .unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(41)).await;
        assert_eq!(
            task.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    /// # Panics
    /// Panics when binary, ping, pong, or close frames are not handled properly.
    #[tokio::test]
    async fn bridge_forwards_binary_ping_pong_and_closes_cleanly() {
        let (tx, rx) = mpsc::channel(8);
        let sent = Arc::new(Mutex::new(Vec::new()));
        let (mut peer, pipe) = tokio::io::duplex(PIPE_BUFFER);
        let task = tokio::spawn(bridge(
            Silent {
                received: rx,
                sent: Arc::clone(&sent),
            },
            pipe,
        ));
        tx.send(Ok(Frame::Binary(Bytes::from_static(b"hi"))))
            .await
            .expect("send binary");
        tx.send(Ok(Frame::Ping(Bytes::from_static(b"p"))))
            .await
            .expect("send ping");
        tx.send(Ok(Frame::Pong(Bytes::copy_from_slice(&1u64.to_be_bytes()))))
            .await
            .expect("send pong");
        let mut buf = [0u8; 2];
        peer.read_exact(&mut buf).await.expect("read peer");
        assert_eq!(&buf, b"hi", "binary payload reached pipe");
        peer.write_all(b"ok").await.expect("write peer");
        tokio::task::yield_now().await;
        tx.send(Ok(Frame::Close)).await.expect("send close");
        assert!(task.await.expect("join").is_ok(), "close ends cleanly");
        let guard = sent.lock().expect("sent lock");
        assert!(
            guard
                .iter()
                .any(|f| matches!(f, Frame::Pong(b) if b.as_ref() == b"p")),
            "ping replied with pong"
        );
        assert!(
            guard
                .iter()
                .any(|f| matches!(f, Frame::Binary(b) if b.as_ref() == b"ok")),
            "pipe bytes sent as binary frame"
        );
    }

    /// # Panics
    /// Panics when oversized frames or pings are not rejected with InvalidData.
    #[tokio::test]
    async fn bridge_rejects_oversized_binary_and_ping_and_handles_eof() {
        let (tx, rx) = mpsc::channel(4);
        let (_peer, pipe) = tokio::io::duplex(PIPE_BUFFER);
        let sent = Arc::new(Mutex::new(Vec::new()));
        let task = tokio::spawn(bridge(Silent { received: rx, sent }, pipe));
        tx.send(Ok(Frame::Binary(Bytes::from(vec![0u8; MAX_FRAME + 1]))))
            .await
            .expect("send oversized");
        assert_eq!(
            task.await.expect("join").expect_err("oversized").kind(),
            io::ErrorKind::InvalidData,
            "oversized binary rejected"
        );

        let (tx, rx) = mpsc::channel(4);
        let (_peer, pipe) = tokio::io::duplex(PIPE_BUFFER);
        let sent = Arc::new(Mutex::new(Vec::new()));
        let task = tokio::spawn(bridge(Silent { received: rx, sent }, pipe));
        tx.send(Ok(Frame::Ping(Bytes::from(vec![0u8; 126]))))
            .await
            .expect("send oversized ping");
        assert_eq!(
            task.await.expect("join").expect_err("bad ping").kind(),
            io::ErrorKind::InvalidData,
            "oversized ping rejected"
        );

        let (tx, rx) = mpsc::channel(4);
        let (peer, pipe) = tokio::io::duplex(PIPE_BUFFER);
        let sent = Arc::new(Mutex::new(Vec::new()));
        let task = tokio::spawn(bridge(Silent { received: rx, sent }, pipe));
        drop(tx);
        drop(peer);
        assert!(task.await.expect("join").is_ok(), "eof ends cleanly");
    }

    /// # Panics
    /// Panics when matching pong does not refresh liveness or pipe EOF fails.
    #[tokio::test(start_paused = true)]
    async fn matching_pong_refreshes_liveness_and_pipe_eof_stops_bridge() {
        let (ack_tx, ack_rx) = watch::channel(Instant::now());
        let nonce = AtomicU64::new(1);
        tokio::time::advance(Duration::from_secs(20)).await;
        record_pong_ack(&ack_tx, &nonce, &1u64.to_be_bytes());
        assert!(
            ack_rx.borrow().elapsed() < Duration::from_secs(1),
            "matching pong refreshed instant"
        );
        let (_tx, rx) = mpsc::channel(4);
        let (peer, pipe) = tokio::io::duplex(PIPE_BUFFER);
        let sent = Arc::new(Mutex::new(Vec::new()));
        drop(peer);
        let res = bridge(Silent { received: rx, sent }, pipe).await;
        assert!(res.is_ok(), "pipe eof terminates bridge cleanly");
    }

    /// # Panics
    /// Panics when exact frame, ping, or liveness boundary limits reject valid input.
    #[tokio::test(start_paused = true)]
    async fn frame_ping_and_liveness_accept_exact_limits() {
        let (mut peer, pipe) = tokio::io::duplex(MAX_FRAME * 2);
        let (mut _read, mut write) = tokio::io::split(pipe);
        let payload = vec![7u8; MAX_FRAME];
        let drain = tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_FRAME];
            peer.read_exact(&mut buf).await
        });
        assert!(
            write_binary_frame(&mut write, &payload).await.is_ok(),
            "exact MAX_FRAME accepted"
        );
        assert_eq!(
            drain.await.expect("join").expect("read"),
            MAX_FRAME,
            "full frame read"
        );

        let (ctrl_tx, mut ctrl_rx) = mpsc::channel(1);
        assert!(
            reply_ping_frame(&ctrl_tx, Bytes::from(vec![1u8; 125]))
                .await
                .is_ok(),
            "exact 125-byte ping accepted"
        );
        assert!(ctrl_rx.try_recv().is_ok(), "pong queued");

        let (_ack_tx, ack_rx) = watch::channel(Instant::now());
        let nonce = AtomicU64::new(0);
        tokio::time::advance(Duration::from_secs(30)).await;
        assert!(
            next_ping_frame(&ack_rx, &nonce).is_ok(),
            "exact 30s allowed"
        );
        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(
            next_ping_frame(&ack_rx, &nonce)
                .expect_err("past 30s")
                .kind(),
            io::ErrorKind::TimedOut,
            "over 30s times out"
        );
    }
}
