//! Ordered multi-server endpoint parsing and request failover.
use crate::{endpoint, invalid, Result};
use h3s_api::endpoint::{retryable_status, EndpointSelector};
use reqwest::Url;
use serde_json::Value;
use std::future::Future;
use std::sync::Mutex;

pub(crate) struct Endpoints {
    primary: Url,
    urls: Vec<Url>,
}

impl Endpoints {
    /// Parse and deduplicate ordered HTTPS origins, keeping the first as primary.
    ///
    /// # Errors
    /// Returns `Error::Configuration` for invalid origins or an empty list.
    pub(crate) fn parse(servers: &[String]) -> Result<Self> {
        let urls = parse_urls(servers)?;
        let Some(primary) = urls.first().cloned() else {
            return Err(invalid("at least one server endpoint is required"));
        };
        Ok(Self { primary, urls })
    }
    pub(crate) fn primary(&self) -> &Url {
        &self.primary
    }
    pub(crate) fn urls(&self) -> &[Url] {
        &self.urls
    }
    /// Convert every configured origin into its fixed WSS tunnel URL.
    ///
    /// # Errors
    /// Returns `Error::Configuration` when a tunnel URL cannot be derived.
    pub(crate) fn tunnel_urls(&self) -> Result<Vec<String>> {
        let mut urls = Vec::with_capacity(self.urls.len());
        for endpoint in &self.urls {
            let Ok(mut tunnel) = endpoint.join("v1-h3s/connect") else {
                return Err(invalid("invalid tunnel path"));
            };
            if tunnel.set_scheme("wss").is_err() {
                return Err(invalid("tunnel URL scheme"));
            }
            urls.push(tunnel.to_string());
        }
        Ok(urls)
    }
}

/// # Errors
/// Returns `Error::Configuration` for invalid origins or an empty list.
fn parse_urls(servers: &[String]) -> Result<Vec<Url>> {
    let mut urls: Vec<Url> = Vec::new();
    for raw in servers {
        let url = endpoint(raw)?;
        if !urls.contains(&url) {
            urls.push(url);
        }
    }
    if urls.is_empty() {
        return Err(invalid("at least one server endpoint is required"));
    }
    Ok(urls)
}

/// Validate and normalize an ordered, deduplicated list of HTTPS server origins.
///
/// # Errors
/// Returns `Error::Configuration` for invalid origins or an empty endpoint list.
pub fn normalize_servers(servers: &[String]) -> Result<Vec<String>> {
    parse_urls(servers).map(|urls| urls.into_iter().map(|url| url.to_string()).collect())
}

/// # Errors
/// Returns `Error::Configuration` when the selector lock is unavailable.
fn selector_order(selector: &Mutex<EndpointSelector>) -> Result<Vec<usize>> {
    match selector.lock() {
        Ok(selector) => Ok(selector.order()),
        Err(_) => Err(invalid("endpoint selector unavailable")),
    }
}

fn retryable_result(result: &Result<(u16, Value)>) -> bool {
    match result {
        Ok((code, _)) => retryable_status(*code),
        Err(_) => true,
    }
}

pub(crate) fn retryable_method(method: &reqwest::Method) -> bool {
    matches!(method.as_str(), "GET" | "PUT")
}

/// # Errors
/// Returns request failures, including the last retryable failure after all candidates.
pub(crate) async fn failover_request<F, Fut>(
    selector: &Mutex<EndpointSelector>,
    retry: bool,
    mut send: F,
) -> Result<(u16, Value)>
where
    F: FnMut(usize) -> Fut,
    Fut: Future<Output = Result<(u16, Value)>>,
{
    let order = selector_order(selector)?;
    let attempts = if retry { order.len() } else { 1 };
    for (attempt, index) in order.into_iter().take(attempts).enumerate() {
        let result = send(index).await;
        let retryable = retryable_result(&result);
        record(selector, index, !retryable);
        if !retryable || attempt + 1 == attempts {
            return result;
        }
    }
    Err(invalid("no server endpoints configured"))
}

fn record(selector: &Mutex<EndpointSelector>, index: usize, success: bool) {
    if let Ok(mut selector) = selector.lock() {
        if success {
            selector.success(index);
        } else {
            selector.failure(index);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;
    use serde_json::json;

    /// # Panics
    /// Panics when server normalization does not preserve order and deduplicate origins.
    #[test]
    fn servers_normalize_deduplicate_origins() {
        let servers = vec![
            "https://a.example:6443".to_owned(),
            "https://b.example:6443/".to_owned(),
            "https://a.example:6443/".to_owned(),
        ];
        let normalized = normalize_servers(&servers);
        assert!(normalized.is_ok(), "servers normalize: {normalized:?}");
        assert_eq!(
            normalized.ok(),
            Some(vec![
                "https://a.example:6443/".to_owned(),
                "https://b.example:6443/".to_owned()
            ]),
            "ordered deduplicated origins"
        );
        assert!(
            normalize_servers(&[]).is_err(),
            "empty server list rejected"
        );
        for bad in [
            "http://a.example:6443",
            "https://user:pass@a.example:6443",
            "https://a.example:6443/path",
        ] {
            assert!(
                normalize_servers(&[bad.to_owned()]).is_err(),
                "invalid origin rejected: {bad}"
            );
        }
    }

    /// # Panics
    /// Panics when endpoint parsing or tunnel URL derivation differs from contract.
    #[test]
    fn endpoints_parse_primary_and_build_tunnel_urls() {
        let servers = vec![
            "https://a.example:6443".to_owned(),
            "https://b.example:6443/".to_owned(),
        ];
        let endpoints = Endpoints::parse(&servers);
        assert!(endpoints.is_ok(), "endpoints parse: {:?}", endpoints.err());
        let Ok(endpoints) = endpoints else {
            return;
        };
        assert_eq!(
            endpoints.primary().host_str(),
            Some("a.example"),
            "primary endpoint"
        );
        assert_eq!(
            endpoints.urls().get(1).and_then(|url| url.host_str()),
            Some("b.example"),
            "ordered endpoint list"
        );
        let tunnels = endpoints.tunnel_urls();
        assert_eq!(
            tunnels.ok(),
            Some(vec![
                "wss://a.example:6443/v1-h3s/connect".to_owned(),
                "wss://b.example:6443/v1-h3s/connect".to_owned()
            ]),
            "tunnel urls"
        );
    }

    fn selector(len: usize) -> Mutex<EndpointSelector> {
        Mutex::new(EndpointSelector::new(len))
    }

    /// # Panics
    /// Panics when failover retry and sticky selection differ from contract.
    #[tokio::test]
    async fn failover_retries_5xx_and_transport_but_not_post() {
        let pool = selector(2);
        let mut calls = 0;
        let result = failover_request(&pool, true, |index| {
            calls += 1;
            async move {
                if index == 0 {
                    Err(Error::Status(503))
                } else {
                    Ok((200, json!({"server": index})))
                }
            }
        })
        .await;
        assert_eq!(
            result.ok(),
            Some((200, json!({"server": 1}))),
            "5xx fails over"
        );
        assert_eq!(calls, 2, "both endpoints attempted");
        assert_eq!(
            pool.lock().map(|s| s.active()).ok(),
            Some(1),
            "standby sticky"
        );
        let mut post_calls = 0;
        let post = failover_request(&pool, false, |_| {
            post_calls += 1;
            async move { Err::<(u16, Value), Error>(Error::Io(std::io::Error::other("down"))) }
        })
        .await;
        assert!(
            matches!(post, Err(Error::Io(_))),
            "transport failure returned for POST"
        );
        assert_eq!(post_calls, 1, "non-idempotent request not retried");
        assert_eq!(
            pool.lock().map(|s| s.active()).ok(),
            Some(0),
            "failure advances active"
        );
    }

    /// # Panics
    /// Panics when terminal responses or empty endpoints are handled incorrectly.
    #[tokio::test]
    async fn failover_stops_on_client_error_and_reports_empty_pool() {
        let pool = selector(2);
        let mut calls = 0;
        let result = failover_request(&pool, true, |_| {
            calls += 1;
            async move { Ok::<(u16, Value), Error>((404, json!({"kind": "Status"}))) }
        })
        .await;
        assert_eq!(
            result.ok(),
            Some((404, json!({"kind": "Status"}))),
            "404 returned"
        );
        assert_eq!(calls, 1, "client error does not fail over");
        let empty = selector(0);
        let result = failover_request(&empty, true, |_| async move {
            Ok::<(u16, Value), Error>((200, json!({})))
        })
        .await;
        assert!(result.is_err(), "empty endpoint pool fails");
    }
    /// # Panics
    /// Panics when all-endpoint 5xx does not return the last response or method classification changes.
    #[tokio::test]
    async fn failover_returns_last_server_error_and_classifies_methods() {
        let pool = selector(2);
        let mut calls = 0;
        let result = failover_request(&pool, true, |index| {
            calls += 1;
            async move { Ok::<(u16, Value), Error>((503, json!({"server": index}))) }
        })
        .await;
        assert_eq!(
            result.ok(),
            Some((503, json!({"server": 1}))),
            "last 5xx returned"
        );
        assert_eq!(calls, 2, "all endpoints attempted");
        assert!(retryable_method(&reqwest::Method::GET), "GET retryable");
        assert!(retryable_method(&reqwest::Method::PUT), "PUT retryable");
        assert!(
            !retryable_method(&reqwest::Method::POST),
            "POST not retryable"
        );
        assert!(
            !retryable_method(&reqwest::Method::PATCH),
            "PATCH not retryable"
        );
    }
}
