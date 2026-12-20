//! Ordered endpoint attempts for agent bootstrap helpers.
use std::future::Future;

/// Try endpoints in order, returning the first success or the last error.
///
/// # Errors
/// Returns the last endpoint error when every attempt fails.
pub(crate) async fn try_servers<T, E, F, Fut>(
    servers: &[String],
    mut attempt: F,
) -> Result<Option<T>, E>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<T, E>>,
{
    let mut last = None;
    for server in servers {
        match attempt(server.clone()).await {
            Ok(value) => return Ok(Some(value)),
            Err(error) => last = Some(error),
        }
    }
    match last {
        Some(error) => Err(error),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics when ordered endpoint attempts do not try in order and stop at first success.
    #[tokio::test]
    async fn tries_endpoints_in_order_and_returns_first_success() {
        let servers = vec![
            "https://a.example:6443/".to_owned(),
            "https://b.example:6443/".to_owned(),
            "https://c.example:6443/".to_owned(),
        ];
        let mut seen = Vec::new();
        let result = try_servers(&servers, |server| {
            seen.push(server.clone());
            async move {
                if server.contains("a.example") {
                    Err("down")
                } else {
                    Ok(server)
                }
            }
        })
        .await;
        assert_eq!(
            result.ok(),
            Some(Some("https://b.example:6443/".to_owned())),
            "first success returned"
        );
        assert_eq!(
            seen,
            vec![
                "https://a.example:6443/".to_owned(),
                "https://b.example:6443/".to_owned()
            ],
            "stops after success"
        );
        let failed = try_servers(&servers, |_| async { Err::<String, &str>("down") }).await;
        assert!(
            matches!(failed, Err("down")),
            "all failures return last error"
        );
        let empty = try_servers(&[], |server| async move { Ok::<String, &str>(server) }).await;
        assert!(
            matches!(empty, Ok(None)),
            "empty endpoint list returns none"
        );
    }
}
