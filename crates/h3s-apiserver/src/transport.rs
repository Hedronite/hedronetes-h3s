use axum::{Extension, Router};
use h3s_auth::User;
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
    service::TowerToHyperService,
};
use std::{future::Future, io, sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
pub(crate) struct Peer(pub Option<User>);

#[derive(Clone)]
pub(crate) struct ConnectionContext {
    pub shutdown: CancellationToken,
    _permit: Arc<OwnedSemaphorePermit>,
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// Identity is derived from the completed rustls handshake, never from headers.
/// Bound accepted connections and TLS handshake time; shutdown drops all peers.
pub async fn serve(
    listener: TcpListener,
    mut tls: rustls::ServerConfig,
    router: Router,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    // Bound this server's TLS records. A handshake carries the whole
    // certificate chain in one flight, and over an overlay a record larger
    // than the Pod's path MTU is dropped without an ICMP that the tunnel
    // carries back, so the client never completes the handshake and this side
    // sees only a timeout. One kilobyte fits every plausible path here.
    tls.max_fragment_size = Some(1024);
    let lifecycle = CancellationToken::new();
    let _cancel_on_drop = lifecycle.clone().drop_guard();
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let permits = Arc::new(Semaphore::new(256));
    let mut tasks = JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _=&mut shutdown=>break,
            Some(_)=tasks.join_next(),if !tasks.is_empty()=>{},
            accepted=listener.accept()=>{
                let (stream,peer_address)=accepted?;
                // A rejected or abandoned connection is logged with its peer:
                // a client that is dropped here sees an empty TLS record and a
                // reset, which is indistinguishable from a broken path.
                // Wait briefly for a slot instead of dropping the socket. A
                // dropped socket is a reset in the client's TLS handshake,
                // which is indistinguishable from a broken datapath.
                let Some(permit) = acquire_permit(&permits, peer_address, Duration::from_secs(5)).await else {
                    drop(stream);
                    continue;
                };
                let acceptor=acceptor.clone();let router=router.clone();
                let context=ConnectionContext {shutdown:lifecycle.clone(),_permit:Arc::new(permit)};
                tasks.spawn(async move {
                    let Some(stream) = accept_tls(&acceptor, stream, peer_address, Duration::from_secs(30)).await else {
                        return;
                    };
                    let user=match stream.get_ref().1.peer_certificates().and_then(|c|c.first()) {
                        Some(cert)=>match User::from_verified_certificate(cert.as_ref()){Ok(user)=>Some(user),Err(_)=>return},None=>None,
                    };
                    let service=TowerToHyperService::new(router.layer(Extension(Peer(user))).layer(Extension(context)));
                    let _=auto::Builder::new(TokioExecutor::new()).serve_connection_with_upgrades(TokioIo::new(stream),service).await;
                });
            }
        }
    }
    lifecycle.cancel();
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

async fn acquire_permit(
    permits: &Arc<Semaphore>,
    peer_address: std::net::SocketAddr,
    limit: Duration,
) -> Option<tokio::sync::OwnedSemaphorePermit> {
    match tokio::time::timeout(limit, Arc::clone(permits).acquire_owned()).await {
        Ok(Ok(permit)) => Some(permit),
        Ok(Err(_)) => None,
        Err(_) => {
            eprintln!("h3s apiserver: connection capacity reached, refusing {peer_address}");
            None
        }
    }
}

async fn accept_tls(
    acceptor: &TlsAcceptor,
    stream: tokio::net::TcpStream,
    peer_address: std::net::SocketAddr,
    limit: Duration,
) -> Option<tokio_rustls::server::TlsStream<tokio::net::TcpStream>> {
    let started = std::time::Instant::now();
    match tokio::time::timeout(limit, acceptor.accept(stream)).await {
        Ok(Ok(stream)) => Some(stream),
        Ok(Err(error)) => {
            eprintln!(
                "h3s apiserver: TLS handshake with {peer_address} failed after {}ms: {error}",
                started.elapsed().as_millis()
            );
            None
        }
        Err(_) => {
            eprintln!(
                "h3s apiserver: TLS handshake with {peer_address} timed out after {}ms",
                started.elapsed().as_millis()
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics if permit acquisition, TLS handshake failure/timeout, or shutdown differ.
    #[tokio::test]
    async fn transport_handles_permit_limits_tls_errors_and_shutdown() {
        let dir = tempfile::tempdir();
        assert!(dir.is_ok(), "tempdir");
        let Ok(dir) = dir else { return };
        let tls_dir = dir.path().join("pki");
        assert!(h3s_certs::private::directory(&tls_dir).is_ok(), "priv dir");
        let pki = h3s_certs::ClusterPki::open_or_create(
            &tls_dir,
            &["localhost".into(), "127.0.0.1".into()],
        );
        assert!(pki.is_ok(), "pki");
        let Ok(pki) = pki else { return };
        let tls = pki.server_config();
        assert!(tls.is_ok(), "tls");
        let Ok(tls) = tls else { return };

        let listener = TcpListener::bind("127.0.0.1:0").await;
        assert!(listener.is_ok(), "bind");
        let Ok(listener) = listener else { return };
        let addr = listener.local_addr();
        assert!(addr.is_ok(), "local addr");
        let Ok(addr) = addr else { return };

        let closed = Arc::new(Semaphore::new(1));
        closed.close();
        assert!(
            acquire_permit(&closed, addr, Duration::from_millis(20))
                .await
                .is_none(),
            "closed"
        );

        let full = Arc::new(Semaphore::new(0));
        assert!(
            acquire_permit(&full, addr, Duration::from_millis(10))
                .await
                .is_none(),
            "timeout"
        );

        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(serve(listener, tls, Router::new(), async {
            drop(rx.await);
        }));
        if let Ok(mut sock) = tokio::net::TcpStream::connect(addr).await {
            use tokio::io::AsyncWriteExt;
            drop(sock.write_all(b"not-tls").await);
            drop(sock.flush().await);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(tx.send(()).is_ok(), "send shutdown");
        assert!(matches!(server.await, Ok(Ok(()))), "graceful shutdown");
    }

    /// # Panics
    /// Panics if TLS handshake timeout does not return None.
    #[tokio::test]
    async fn accept_tls_times_out_on_silent_peer() {
        let dir = tempfile::tempdir();
        assert!(dir.is_ok(), "tempdir");
        let Ok(dir) = dir else { return };
        let tls_dir = dir.path().join("pki");
        assert!(h3s_certs::private::directory(&tls_dir).is_ok(), "priv dir");
        let pki = h3s_certs::ClusterPki::open_or_create(&tls_dir, &["127.0.0.1".into()]);
        assert!(pki.is_ok(), "pki");
        let Ok(pki) = pki else { return };
        let tls = pki.server_config();
        assert!(tls.is_ok(), "tls");
        let Ok(tls) = tls else { return };
        let listener = TcpListener::bind("127.0.0.1:0").await;
        assert!(listener.is_ok(), "bind");
        let Ok(listener) = listener else { return };
        let addr = listener.local_addr();
        assert!(addr.is_ok(), "addr");
        let Ok(addr) = addr else { return };
        let client = tokio::spawn(tokio::net::TcpStream::connect(addr));
        let accepted = listener.accept().await;
        assert!(accepted.is_ok(), "accept");
        let Ok((stream, peer)) = accepted else { return };
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        assert!(
            accept_tls(&acceptor, stream, peer, Duration::from_millis(15))
                .await
                .is_none(),
            "timed out"
        );
        drop(client);
    }

    fn test_pki(root: &std::path::Path) -> Option<h3s_certs::ClusterPki> {
        let tls_dir = root.join("pki");
        h3s_certs::private::directory(&tls_dir).ok()?;
        h3s_certs::ClusterPki::open_or_create(&tls_dir, &["localhost".into(), "127.0.0.1".into()])
            .ok()
    }

    fn spawn_tls_client(
        addr: std::net::SocketAddr,
        ccfg: rustls::ClientConfig,
    ) -> tokio::task::JoinHandle<bool> {
        let connector = tokio_rustls::TlsConnector::from(Arc::new(ccfg));
        tokio::spawn(async move {
            let Ok(tcp) = tokio::net::TcpStream::connect(addr).await else {
                return false;
            };
            let Some(name) = rustls::pki_types::ServerName::try_from("localhost").ok() else {
                return false;
            };
            connector.connect(name, tcp).await.is_ok()
        })
    }

    /// # Panics
    /// Panics if permit acquisition or a valid TLS handshake fails.
    #[tokio::test]
    async fn acquire_permit_and_accept_tls_succeed_on_valid_input() {
        let listener = TcpListener::bind("127.0.0.1:0").await;
        assert!(listener.is_ok(), "bind");
        let Ok(listener) = listener else { return };
        let addr = listener.local_addr();
        assert!(addr.is_ok(), "addr");
        let Ok(addr) = addr else { return };
        let open = Arc::new(Semaphore::new(1));
        assert!(
            acquire_permit(&open, addr, Duration::from_millis(20))
                .await
                .is_some(),
            "permit ok"
        );
        let dir = tempfile::tempdir();
        assert!(dir.is_ok(), "tempdir");
        let Ok(dir) = dir else { return };
        let pki = test_pki(dir.path());
        assert!(pki.is_some(), "pki");
        let Some(pki) = pki else { return };
        let (tls, ccfg) = (pki.server_config(), pki.client_config(None));
        assert!(tls.is_ok() && ccfg.is_ok(), "tls");
        let (Ok(tls), Ok(ccfg)) = (tls, ccfg) else {
            return;
        };
        let client = spawn_tls_client(addr, ccfg);
        let accepted = listener.accept().await;
        assert!(accepted.is_ok(), "accept");
        let Ok((stream, peer)) = accepted else { return };
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        assert!(
            accept_tls(&acceptor, stream, peer, Duration::from_secs(2))
                .await
                .is_some(),
            "handshake ok"
        );
        assert!(matches!(client.await, Ok(true)), "client connected");
    }
}
