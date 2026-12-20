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

/// The production agent always selects 127.0.0.1:10250. A non-loopback target is
/// rejected even when this library is called directly. No CRI socket forwarding.
pub async fn run_worker(
    url: &str,
    tls: Arc<rustls::ClientConfig>,
    target: SocketAddr,
) -> io::Result<()> {
    if !target.ip().is_loopback() || !url.starts_with("wss://") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "supervisor requires WSS and loopback destination",
        ));
    }
    let mut request = url.into_client_request().map_err(|_| transport_error())?;
    if request
        .uri()
        .authority()
        .is_none_or(|a| a.as_str().contains('@'))
        || request.uri().path_and_query().map(|p| p.as_str()) != Some("/v1-h3s/connect")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "supervisor requires a server authority and the fixed connect path",
        ));
    }
    request.headers_mut().insert(
        "sec-websocket-protocol",
        PROTOCOL.parse().expect("fixed protocol"),
    );
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_FRAME))
        .max_frame_size(Some(MAX_FRAME))
        .write_buffer_size(16 * 1024)
        .max_write_buffer_size(128 * 1024);
    let (socket, response) = tokio::time::timeout(
        Duration::from_secs(10),
        connect_async_tls_with_config(request, Some(config), true, Some(Connector::Rustls(tls))),
    )
    .await
    .map_err(|_| transport_error())?
    .map_err(|_| transport_error())?;
    if response
        .headers()
        .get("sec-websocket-protocol")
        .and_then(|v| v.to_str().ok())
        != Some(PROTOCOL)
    {
        return Err(transport_error());
    }
    let socket = socket
        .map(|m| match m.map_err(|_| transport_error())? {
            Message::Binary(b) => Ok(Frame::Binary(b)),
            Message::Ping(b) => Ok(Frame::Ping(b)),
            Message::Pong(b) => Ok(Frame::Pong(b)),
            Message::Close(_) => Ok(Frame::Close),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected WebSocket message",
            )),
        })
        .sink_map_err(|_| transport_error())
        .with(|m: Frame| {
            ready(Ok::<_, io::Error>(match m {
                Frame::Binary(b) => Message::Binary(b),
                Frame::Ping(b) => Message::Ping(b),
                Frame::Pong(b) => Message::Pong(b),
                Frame::Close => Message::Close(None),
            }))
        });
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
async fn forward(stream: yamux::Stream, target: SocketAddr) -> io::Result<()> {
    let mut stream = stream.compat();
    let requested = tokio::time::timeout(Duration::from_secs(3), stream.read_u8())
        .await
        .map_err(|_| transport_error())??;
    if requested != KUBELET {
        stream.write_u8(0).await?;
        stream.shutdown().await?;
        return Ok(());
    }
    let connected = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(target)).await;
    let mut socket = match connected {
        Ok(Ok(socket)) => socket,
        _ => {
            stream.write_u8(0).await?;
            stream.shutdown().await?;
            return Ok(());
        }
    };
    stream.write_u8(1).await?;
    stream.flush().await?;
    tokio::io::copy_bidirectional(&mut stream, &mut socket).await?;
    Ok(())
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
}
