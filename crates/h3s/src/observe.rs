//! Loopback observability listener (`/livez`, `/readyz`, `/metrics`).

use std::sync::atomic::Ordering;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{input_error, RunResult, SUPERVISOR_RESTARTS};

fn metric_text(snapshot: h3s_apiserver::Snapshot) -> String {
    format!(
        concat!(
            "# TYPE h3s_apiserver_requests_total counter\n",
            "h3s_apiserver_requests_total {}\n",
            "# TYPE h3s_store_revision gauge\n",
            "h3s_store_revision {}\n",
            "# TYPE h3s_watchers gauge\n",
            "h3s_watchers {}\n",
            "# TYPE h3s_scheduler_binds_total counter\n",
            "h3s_scheduler_binds_total {}\n",
            "# TYPE h3s_proxy_apply_total counter\n",
            "h3s_proxy_apply_total {}\n",
            "# TYPE h3s_supervisor_restarts_total counter\n",
            "h3s_supervisor_restarts_total {}\n"
        ),
        snapshot.requests,
        snapshot.store_revision,
        snapshot.watches,
        h3s_scheduler::binds(),
        h3s_proxy::applies(),
        SUPERVISOR_RESTARTS.load(Ordering::Relaxed),
    )
}

fn append_and_check_end(request: &mut Vec<u8>, chunk: &[u8]) -> bool {
    request.extend_from_slice(chunk);
    request.windows(4).any(|window| window == b"\r\n\r\n")
}

/// # Errors
fn check_header_limit(len: usize) -> RunResult {
    if len >= 8192 {
        return Err(input_error("observability request headers exceed 8 KiB").into());
    }
    Ok(())
}

/// # Errors
async fn read_http_head(
    stream: &mut tokio::net::TcpStream,
) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>> {
    let mut request = Vec::with_capacity(1024);
    loop {
        check_header_limit(request.len())?;
        let mut chunk = [0_u8; 1024];
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Ok(None);
        }
        if append_and_check_end(&mut request, chunk.get(..read).unwrap_or(&[])) {
            return Ok(Some(request));
        }
    }
}

fn metrics_response<E: std::fmt::Display>(
    snapshot: Result<h3s_apiserver::Snapshot, E>,
) -> (&'static str, &'static str, String) {
    match snapshot {
        Ok(snapshot) => (
            "200 OK",
            "text/plain; version=0.0.4; charset=utf-8",
            metric_text(snapshot),
        ),
        Err(error) => (
            "503 Service Unavailable",
            "text/plain; charset=utf-8",
            format!("metrics unavailable: {error}\n"),
        ),
    }
}

async fn route_observation(
    line: &str,
    api: &h3s_apiserver::Api,
) -> (&'static str, &'static str, String) {
    match line {
        "GET /livez HTTP/1.1" | "GET /readyz HTTP/1.1" => {
            ("200 OK", "text/plain; charset=utf-8", "ok\n".to_owned())
        }
        "GET /metrics HTTP/1.1" => metrics_response(api.snapshot().await),
        _ => (
            "404 Not Found",
            "text/plain; charset=utf-8",
            "not found\n".to_owned(),
        ),
    }
}

/// # Errors
async fn write_http_response(
    stream: &mut tokio::net::TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
) -> RunResult {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.shutdown().await?;
    Ok(())
}

/// Serve a single observability HTTP request on `stream`.
///
/// # Errors
/// Returns I/O, header-limit, or UTF-8 errors.
pub(crate) async fn observe_connection(
    mut stream: tokio::net::TcpStream,
    api: h3s_apiserver::Api,
) -> RunResult {
    let Some(request) = read_http_head(&mut stream).await? else {
        return Ok(());
    };
    let line = std::str::from_utf8(&request)?
        .lines()
        .next()
        .ok_or_else(|| input_error("empty observability request"))?;
    let (status, content_type, body) = route_observation(line, &api).await;
    write_http_response(&mut stream, status, content_type, &body).await
}

/// Accept observability connections forever and dispatch each request in a task.
///
/// # Errors
/// Returns listener accept errors.
pub(crate) async fn serve_observability(
    listener: tokio::net::TcpListener,
    api: h3s_apiserver::Api,
) -> RunResult {
    loop {
        let (stream, _) = listener.accept().await?;
        let api = api.clone();
        tokio::spawn(async move {
            if let Err(error) = observe_connection(stream, api).await {
                tracing::warn!(%error, "observability request failed");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics when metric formatting or response rendering differs.
    #[test]
    fn metric_text_and_metrics_response_cover_ok_and_err() {
        let ok = metrics_response::<&str>(Ok(h3s_apiserver::Snapshot {
            requests: 7,
            store_revision: 11,
            watches: 3,
        }));
        assert_eq!(ok.0, "200 OK");
        assert!(ok.2.contains("h3s_apiserver_requests_total 7"));
        assert!(ok.2.contains("h3s_store_revision 11"));
        assert!(ok.2.contains("h3s_watchers 3"));
        let err = metrics_response(Err("boom"));
        assert_eq!(err.0, "503 Service Unavailable");
        assert!(err.2.contains("boom"));
    }

    /// # Panics
    /// Panics when loopback HTTP head reading or response writing fails.
    #[tokio::test]
    async fn read_http_head_and_write_response_handle_normal_request() {
        let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:0").await else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        let client = tokio::spawn(async move {
            let Ok(mut s) = tokio::net::TcpStream::connect(addr).await else {
                return String::new();
            };
            assert!(s
                .write_all(b"GET /livez HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .is_ok());
            let mut buf = Vec::new();
            assert!(s.read_to_end(&mut buf).await.is_ok());
            String::from_utf8_lossy(&buf).into_owned()
        });
        let Ok((mut server, _)) = listener.accept().await else {
            return;
        };
        assert!(read_http_head(&mut server).await.ok().flatten().is_some());
        assert!(
            write_http_response(&mut server, "200 OK", "text/plain", "ok\n")
                .await
                .is_ok()
        );
        assert!(client
            .await
            .is_ok_and(|s| s.contains("200 OK") && s.ends_with("ok\n")));
    }

    /// # Panics
    /// Panics when EOF or oversized observability header handling differs.
    #[tokio::test]
    async fn read_http_head_handles_eof_and_oversize_headers() {
        let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:0").await else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        let client_eof = tokio::spawn(async move {
            assert!(tokio::net::TcpStream::connect(addr).await.is_ok());
        });
        let Ok((mut server_eof, _)) = listener.accept().await else {
            return;
        };
        assert!(read_http_head(&mut server_eof)
            .await
            .is_ok_and(|v| v.is_none()));
        assert!(client_eof.await.is_ok());

        let client_big = tokio::spawn(async move {
            let Ok(mut s) = tokio::net::TcpStream::connect(addr).await else {
                return;
            };
            drop(s.write_all(&vec![b'a'; 9000]).await);
        });
        let Ok((mut server_big, _)) = listener.accept().await else {
            return;
        };
        assert!(read_http_head(&mut server_big).await.is_err());
        assert!(client_big.await.is_ok());
    }

    /// # Panics
    /// Panics when live loopback observability routes return unexpected responses.
    #[tokio::test]
    async fn serve_observability_serves_livez_metrics_and_not_found() {
        let store = h3s_storage::SqliteStore::open_backend("memory", "").await;
        assert!(store.is_ok());
        let Ok(store) = store else {
            return;
        };
        let api = h3s_apiserver::Api::new(std::sync::Arc::new(store)).await;
        assert!(api.is_ok());
        let Ok(api) = api else {
            return;
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await;
        assert!(listener.is_ok());
        let Ok(listener) = listener else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        let task = tokio::spawn(serve_observability(listener, api));
        for (path, want_status, want_body) in [
            ("/livez", "200 OK", "ok\n"),
            ("/readyz", "200 OK", "ok\n"),
            ("/metrics", "200 OK", "h3s_apiserver_requests_total"),
            ("/missing", "404 Not Found", "not found\n"),
        ] {
            let Ok(mut s) = tokio::net::TcpStream::connect(addr).await else {
                return;
            };
            let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
            assert!(s.write_all(req.as_bytes()).await.is_ok(), "{path}");
            let mut buf = Vec::new();
            assert!(s.read_to_end(&mut buf).await.is_ok(), "{path}");
            let resp = String::from_utf8_lossy(&buf);
            assert!(resp.contains(want_status), "{path}: {resp}");
            assert!(resp.contains(want_body), "{path}: {resp}");
        }
        task.abort();
    }
}
