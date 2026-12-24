//! Peer identity. A trusted client certificate or a bound ServiceAccount token
//! is the only credential; impersonation is rejected rather than ignored.
use crate::{transport::Peer, Api, Failure, Result};
use axum::{body::Body, http::Request};
use h3s_auth::User;

/// # Errors
/// Returns an error when the operation or validation fails.
pub(crate) fn forbid_impersonation(request: &Request<Body>) -> Result<()> {
    if request
        .headers()
        .keys()
        .any(|h| h.as_str().starts_with("impersonate-"))
    {
        return Err(Failure::new(
            403,
            "Forbidden",
            "impersonation is not enabled",
        ));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// The bearer credential a request presents, if any. Extracted before any await
/// so the (not `Sync`) request body is never held across one.
pub(crate) fn credential(request: &Request<Body>) -> Result<Option<String>> {
    let mut headers = request.headers().get_all("authorization").iter();
    let Some(header) = headers.next() else {
        return Ok(None);
    };
    let value = header
        .to_str()
        .map_err(|_| Failure::new(401, "Unauthorized", "invalid bound token"))?;
    let token = value
        .strip_prefix("Bearer ")
        .ok_or_else(|| Failure::new(401, "Unauthorized", "credentials must use Bearer"))?;
    if headers.next().is_some() {
        return Err(Failure::new(
            401,
            "Unauthorized",
            "exactly one credential is accepted",
        ));
    }
    if token.len() < 32 {
        return Err(Failure::new(401, "Unauthorized", "invalid bound token"));
    }
    Ok(Some(token.to_owned()))
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// A presented token is the identity; a certificate is not consulted then.
pub(crate) async fn authenticate(
    api: &Api,
    peer: Peer,
    credential: Option<String>,
) -> Result<User> {
    match credential {
        Some(token) => crate::token::authenticate(api, &token).await,
        None => peer.0.ok_or_else(|| {
            Failure::new(
                401,
                "Unauthorized",
                "a trusted client certificate or bound token is required",
            )
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics when a precondition or fixture check fails.
    fn request(headers: &[(&str, &str)]) -> Request<Body> {
        let mut builder = Request::builder().uri("/");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(Body::empty()).unwrap()
    }

    /// # Panics
    /// Panics when credential extraction accepts malformed authorization headers.
    #[test]
    fn impersonation_and_credential_headers_cover_errors_and_success() {
        assert!(forbid_impersonation(&request(&[])).is_ok());
        assert_eq!(
            forbid_impersonation(&request(&[("impersonate-user", "admin")]))
                .unwrap_err()
                .code,
            403
        );
        assert!(credential(&request(&[])).unwrap().is_none());
        assert_eq!(
            credential(&request(&[("authorization", "Basic abc")]))
                .unwrap_err()
                .code,
            401
        );
        let token = "a".repeat(32);
        let bearer = format!("Bearer {token}");
        assert_eq!(
            credential(&request(&[("authorization", &bearer)])).unwrap(),
            Some(token)
        );
        assert_eq!(
            credential(&request(&[
                ("authorization", &bearer),
                ("authorization", &bearer)
            ]))
            .unwrap_err()
            .code,
            401
        );
        assert_eq!(
            credential(&request(&[("authorization", "Bearer short")]))
                .unwrap_err()
                .code,
            401
        );
    }
}
