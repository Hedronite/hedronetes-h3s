//! Ordered API endpoint pool with sticky failover for Service reconciliation.
use crate::{api, api::Snapshot, Error, Result};
use h3s_api::endpoint::{retryable_status, EndpointSelector};
use reqwest::{Client, Url};
use std::sync::Mutex;

/// Ordered HTTPS endpoint pool used by the Service proxy.
#[derive(Debug)]
pub struct Endpoints {
    first: Url,
    urls: Vec<Url>,
    selector: Mutex<EndpointSelector>,
}

impl Endpoints {
    /// Validate and build a non-empty endpoint pool.
    ///
    /// # Errors
    /// Returns `Error::Invalid` when the list is empty or contains a non-origin URL.
    pub fn new(urls: Vec<Url>) -> Result<Self> {
        let Some(first) = urls.first().cloned() else {
            return Err(Error::Invalid(
                "service proxy requires at least one API endpoint",
            ));
        };
        for url in &urls {
            api::origin(url, "api/v1/services")?;
        }
        let selector = Mutex::new(EndpointSelector::new(urls.len()));
        Ok(Self {
            first,
            urls,
            selector,
        })
    }
    fn order(&self) -> Vec<usize> {
        match self.selector.lock() {
            Ok(selector) => selector.order(),
            Err(_) => (0..self.urls.len()).collect(),
        }
    }
    fn success(&self, index: usize) {
        if let Ok(mut selector) = self.selector.lock() {
            selector.success(index);
        }
    }
    fn failure(&self, index: usize) {
        if let Ok(mut selector) = self.selector.lock() {
            selector.failure(index);
        }
    }
    fn current(&self) -> (usize, Url) {
        let active = self
            .selector
            .lock()
            .map(|selector| selector.active())
            .unwrap_or(0);
        match self.urls.get(active) {
            Some(url) => (active, url.clone()),
            None => (0, self.first.clone()),
        }
    }
    fn record<T>(&self, index: usize, result: &Result<T>) -> bool {
        match result {
            Ok(_) => {
                self.success(index);
                true
            }
            Err(error) if retryable_error(error) => {
                self.failure(index);
                false
            }
            Err(_) => true,
        }
    }

    /// Try endpoints in selector order until one returns a non-retryable result.
    ///
    /// # Errors
    /// Returns the last retryable error or the first non-retryable error.
    pub(crate) async fn failover<T, F, Fut>(&self, mut attempt: F) -> Result<T>
    where
        F: FnMut(Url) -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
    {
        let mut last: Option<Error> = None;
        for index in self.order() {
            let Some(url) = self.urls.get(index).cloned() else {
                continue;
            };
            let result = attempt(url).await;
            if self.record(index, &result) {
                return result;
            }
            last = result.err();
        }
        match last {
            Some(error) => Err(error),
            None => Err(Error::Invalid("no API endpoints configured")),
        }
    }
    /// Fetch the sanitized `/v1-h3s/netpol` snapshot using sticky failover.
    ///
    /// # Errors
    /// Returns the last retryable error or the first non-retryable API error.
    pub(crate) async fn netpol_snapshot(
        &self,
        client: &Client,
    ) -> Result<crate::netpol::NetpolSnapshot> {
        self.failover(|url| async move { crate::netpol_api::fetch_netpol(client, &url).await })
            .await
    }
    /// Fetch a consistent snapshot through the active endpoint with failover.
    ///
    /// # Errors
    /// Returns snapshot transport, status, decoding or validation errors.
    pub(crate) async fn snapshot(&self, client: &Client) -> Result<Snapshot> {
        let client = client.clone();
        self.failover(move |url| {
            let client = client.clone();
            async move { api::snapshot(&client, &url).await }
        })
        .await
    }
    pub(crate) fn current_url(&self) -> Url {
        self.current().1
    }
}

fn retryable_error(error: &Error) -> bool {
    match error {
        Error::Transport(_) => true,
        Error::Status(code) => retryable_status(*code),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics only when the fallback test URL is invalid.
    fn url(raw: &str) -> Url {
        match Url::parse(raw) {
            Ok(url) => url,
            Err(_) => Url::parse("https://invalid.example/").expect("fallback URL"),
        }
    }

    /// # Panics
    /// Panics when a fixture or assertion fails.
    fn client() -> Client {
        Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_default()
    }

    /// # Panics
    /// Panics when endpoint pool validation accepts bad origins or rejects valid ones.
    #[test]
    /// # Panics
    /// Panics when a fixture or assertion fails.
    fn endpoint_pool_validates_nonempty_https_origins() {
        assert!(Endpoints::new(Vec::new()).is_err(), "empty pool rejected");
        assert!(
            Endpoints::new(vec![url("http://localhost:6443/")]).is_err(),
            "http pool rejected"
        );
        let mut pool = Endpoints::new(vec![
            url("https://a.example:6443/"),
            url("https://b.example:6443/"),
        ]);
        assert!(
            pool.is_ok(),
            "valid pool accepted: {:?}",
            pool.as_ref().err()
        );
        let Ok(pool) = pool.as_mut() else {
            return;
        };
        pool.selector = Mutex::new(EndpointSelector::new(0));
        assert_eq!(
            pool.current().1.host_str(),
            Some("a.example"),
            "out-of-range selector falls back to first endpoint"
        );
    }

    /// # Panics
    /// Panics when direct success/failure recording does not move the active endpoint.
    #[test]
    /// # Panics
    /// Panics when a fixture or assertion fails.
    fn endpoint_pool_success_and_failure_move_active_endpoint() {
        let pool = Endpoints::new(vec![
            url("https://a.example:6443/"),
            url("https://b.example:6443/"),
        ]);
        assert!(pool.is_ok(), "fixture pool: {:?}", pool.as_ref().err());
        let Ok(pool) = pool else {
            return;
        };
        assert_eq!(
            pool.current().1.host_str(),
            Some("a.example"),
            "initial active"
        );
        pool.failure(0);
        assert_eq!(
            pool.current().1.host_str(),
            Some("b.example"),
            "failure advances"
        );
        pool.success(0);
        assert_eq!(
            pool.current().1.host_str(),
            Some("a.example"),
            "success selects"
        );
    }

    /// # Panics
    /// Panics when failover does not stick on success or retry transient failures.
    #[tokio::test]
    /// # Panics
    /// Panics when a fixture or assertion fails.
    async fn failover_retries_5xx_and_sticks_to_successful_endpoint() {
        let pool = Endpoints::new(vec![
            url("https://a.example:6443/"),
            url("https://b.example:6443/"),
        ]);
        assert!(pool.is_ok(), "fixture pool: {:?}", pool.as_ref().err());
        let Ok(pool) = pool else {
            return;
        };
        let result = pool
            .failover(|candidate| async move {
                if candidate.host_str() == Some("a.example") {
                    Err(Error::Status(503))
                } else {
                    Ok(candidate.host_str().map(str::to_owned))
                }
            })
            .await;
        assert_eq!(
            result.ok(),
            Some(Some("b.example".to_owned())),
            "5xx advances to standby"
        );
        assert_eq!(
            pool.current().1.host_str(),
            Some("b.example"),
            "standby becomes sticky"
        );
        let sticky = pool
            .failover(|candidate| async move { Ok(candidate.host_str().map(str::to_owned)) })
            .await;
        assert_eq!(
            sticky.ok(),
            Some(Some("b.example".to_owned())),
            "active stays sticky"
        );
    }

    /// # Panics
    /// Panics when failover treats client errors as retryable or mishandles an empty pool.
    #[tokio::test]
    /// # Panics
    /// Panics when a fixture or assertion fails.
    async fn failover_stops_on_client_error_and_reports_empty_pool() {
        let pool = Endpoints::new(vec![
            url("https://a.example:6443/"),
            url("https://b.example:6443/"),
        ]);
        assert!(pool.is_ok(), "fixture pool: {:?}", pool.as_ref().err());
        let Ok(pool) = pool else {
            return;
        };
        let mut refused_calls = 0;
        let refused = pool
            .failover(|_| {
                refused_calls += 1;
                async move { Err::<(), _>(Error::Status(403)) }
            })
            .await;
        assert!(
            matches!(refused, Err(Error::Status(403))),
            "4xx stops failover"
        );
        assert_eq!(refused_calls, 1, "4xx does not retry");
        let mut down_calls = 0;
        let all_down = pool
            .failover(|_| {
                down_calls += 1;
                async move { Err::<(), _>(Error::Status(500)) }
            })
            .await;
        assert!(
            matches!(all_down, Err(Error::Status(500))),
            "all endpoints down"
        );
        assert_eq!(down_calls, 2, "all endpoints attempted");
    }

    /// # Panics
    /// Panics when failover does not report an empty endpoint pool cleanly.
    #[tokio::test]
    /// # Panics
    /// Panics when a fixture or assertion fails.
    async fn failover_reports_empty_endpoint_pool() {
        let mut empty = Endpoints::new(vec![url("https://a.example:6443/")]);
        assert!(empty.is_ok(), "empty fixture: {:?}", empty.as_ref().err());
        let Ok(empty) = empty.as_mut() else {
            return;
        };
        empty.urls.clear();
        empty.selector = Mutex::new(EndpointSelector::new(1));
        let result = empty.failover(|_| async move { Ok::<(), Error>(()) }).await;
        assert!(result.is_err(), "empty pool fails cleanly");
    }

    /// # Panics
    /// Panics when retry classification mislabels transport or status errors.
    #[tokio::test]
    /// # Panics
    /// Panics when a fixture or assertion fails.
    async fn retryable_error_classifies_transport_and_status_errors() {
        assert!(
            !retryable_error(&Error::Invalid("x")),
            "invalid not retryable"
        );
        assert!(!retryable_error(&Error::Status(404)), "404 not retryable");
        assert!(retryable_error(&Error::Status(502)), "502 retryable");
        let transport = client().get("http://127.0.0.1:1/").send().await;
        assert!(transport.is_err(), "closed port produces transport error");
        let Err(transport) = transport else {
            return;
        };
        assert!(
            retryable_error(&Error::Transport(transport)),
            "transport error retryable"
        );
    }

    /// # Panics
    /// Panics when snapshot or watch wrappers do not fail cleanly on an unavailable endpoint.
    #[tokio::test]
    /// # Panics
    /// Panics when a fixture or assertion fails.
    async fn snapshot_and_changed_surface_unavailable_endpoint_errors() {
        let pool = Endpoints::new(vec![url("https://127.0.0.1:1/")]);
        assert!(pool.is_ok(), "fixture pool: {:?}", pool.as_ref().err());
        let Ok(pool) = pool else {
            return;
        };
        let client = client();
        let snapshot = pool.snapshot(&client).await;
        assert!(
            snapshot.is_err(),
            "unavailable snapshot fails: {:?}",
            snapshot.as_ref().err().map(ToString::to_string)
        );
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let changed = api::watch(
            &client,
            &pool.current_url(),
            "api/v1/services",
            "1".to_owned(),
            tx,
        )
        .await;
        assert!(changed.is_err(), "unavailable watch fails: {changed:?}");
        assert_eq!(
            pool.current_url().host_str(),
            Some("127.0.0.1"),
            "active URL remains available"
        );
    }
    /// # Panics
    /// Panics when proxy run returns immediately instead of staying active.
    #[tokio::test]
    /// # Panics
    /// Panics when a fixture or assertion fails.
    async fn proxy_run_stays_active_while_endpoint_is_unavailable() {
        let dir = tempfile::tempdir();
        assert!(dir.is_ok(), "tempdir: {:?}", dir.as_ref().err());
        let Ok(dir) = dir else {
            return;
        };
        let nft = dir.path().join("nft");
        let write = std::fs::write(&nft, b"#!/bin/sh\n");
        assert!(write.is_ok(), "nft fixture: {write:?}");
        let pool = Endpoints::new(vec![url("https://127.0.0.1:1/")]);
        assert!(pool.is_ok(), "pool fixture: {:?}", pool.as_ref().err());
        let Ok(pool) = pool else {
            return;
        };
        let config = crate::Config {
            nft_binary: nft,
            state_dir: dir.path().join("state"),
            node_name: "worker".into(),
            owner: "a".repeat(64),
        };
        let ready = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let client = client();
        let task = tokio::spawn(async move { crate::run(config, client, &pool, ready).await });
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        assert!(!task.is_finished(), "run must keep reconciling");
        task.abort();
        let joined = task.await;
        assert!(joined.is_err(), "aborted run stops");
    }
}
