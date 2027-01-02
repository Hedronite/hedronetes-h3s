//! Resource requests: resolve the target and verb, authorize, then serve a
//! read, Pod I/O, or hand the mutation to the write pipeline.
use crate::{
    authz, bad, http::Query, pod_io, read, resources::Target, selectors::Selection, table, write,
    Api, Failure, Result,
};
use axum::{body::Body, http::Request, response::Response};
use h3s_auth::User;

/// # Errors
/// Returns an error when the operation or validation fails.
/// Parses a resource target path or returns 404 NotFound.
///
/// # Errors
/// Returns `NotFound` when the path does not match a shipped resource.
fn parse_target(path: &str) -> Result<Target> {
    Target::parse(path).ok_or_else(|| {
        Failure::new(
            404,
            "NotFound",
            "resource or subresource is not implemented",
        )
    })
}

/// Validates query/scope constraints that depend on the resolved verb.
///
/// # Errors
/// Returns `BadRequest` for invalid `sendInitialEvents` or missing namespace.
fn requires_namespace(target: &Target, verb: &str) -> bool {
    target.resource.namespaced
        && target.namespace.is_none()
        && (target.name.is_some() || !matches!(verb, "list" | "watch"))
}

/// Validates query and namespace scope rules.
///
/// # Errors
/// Returns `BadRequest` on invalid query or missing namespace.
fn validate_request_scope(target: &Target, verb: &str, query: &Query) -> Result<()> {
    if query.has("sendInitialEvents") && verb != "watch" {
        return Err(bad("sendInitialEvents requires watch=true"));
    }
    if requires_namespace(target, verb) {
        return Err(bad("namespaced writes and named reads require a namespace"));
    }
    Ok(())
}

/// Parses label/field selectors and binds any path object name.
///
/// # Errors
/// Returns `BadRequest` when selector syntax is invalid.
fn parse_selection(target: &Target, query: &Query) -> Result<Selection> {
    Ok(Selection::parse(
        query.get("labelSelector").unwrap_or(""),
        query.get("fieldSelector").unwrap_or(""),
        target.resource.kind,
    )?
    .with_name(target.name.as_deref()))
}

struct DispatchContext<'a> {
    target: &'a Target,
    verb: &'static str,
    query: &'a Query,
    grant: authz::Grant,
    table_req: Option<table::TableRequest>,
}

/// Dispatches an authorized resource request to pod I/O, reads, or writes.
///
/// # Errors
/// Propagates handler errors from the selected operation.
async fn dispatch_operation(
    api: &Api,
    user: &User,
    ctx: DispatchContext<'_>,
    request: Request<Body>,
) -> Result<Response> {
    match (ctx.target.subresource, ctx.verb) {
        (Some("log"), _) => pod_io::logs(api, ctx.target, &ctx.query.params, request).await,
        (Some("exec"), _) => {
            pod_io::exec(
                api,
                ctx.target,
                &ctx.query.params,
                &ctx.query.commands,
                request,
            )
            .await
        }
        (_, "watch" | "list" | "get") => dispatch_read(api, ctx).await,
        _ => write::execute(api, user, ctx.target, ctx.verb, ctx.query, request).await,
    }
}

/// Dispatches `watch`, `list`, and `get` reads, honoring optional `Table` negotiation.
///
/// # Errors
/// Propagates storage, validation, or rendering errors.
async fn dispatch_read(api: &Api, ctx: DispatchContext<'_>) -> Result<Response> {
    match ctx.verb {
        "watch" => {
            read::watch(
                api,
                ctx.target,
                &ctx.query.params,
                ctx.grant.selection,
                ctx.grant.read_guard,
            )
            .await
        }
        "list" => {
            read::list(
                api,
                ctx.target,
                &ctx.query.params,
                ctx.grant.selection,
                ctx.grant.read_guard,
                ctx.table_req,
            )
            .await
        }
        _ => read::get(api, ctx.target, ctx.table_req).await,
    }
}

/// Authorizes and dispatches a non-token resource request.
///
/// # Errors
/// Returns validation, authz, or handler errors.
async fn execute_resource(
    api: &Api,
    user: &User,
    target: &Target,
    query: &Query,
    request: Request<Body>,
) -> Result<Response> {
    let watch = query.get("watch").is_some_and(|v| v == "true" || v == "1");
    let verb = verb(request.method().as_str(), target, watch)?;
    let table_req = table::negotiate(
        request.headers().get(axum::http::header::ACCEPT),
        &query.params,
    )?;
    let selection = parse_selection(target, query)?;
    let grant = authz::resource(api, user, target, verb, selection).await?;
    validate_request_scope(target, verb, query)?;
    let ctx = DispatchContext {
        target,
        verb,
        query,
        grant,
        table_req,
    };
    dispatch_operation(api, user, ctx, request).await
}

/// # Errors
/// Returns an error when the operation or validation fails.
pub(crate) async fn execute(
    api: &Api,
    user: &User,
    path: &str,
    query: Query,
    request: Request<Body>,
) -> Result<Response> {
    if path == crate::token::TOKEN_REVIEW_PATH {
        return crate::token::review(api, user, request).await;
    }
    if [crate::authz::SAR_PATH, crate::authz::SSAR_PATH].contains(&path) {
        return crate::authz::review(api, user, path, request).await;
    }
    if crate::authz::is_local_review_path(path) {
        let namespace = path.split('/').nth(5).unwrap_or("");
        return crate::authz::local_review(api, user, namespace, request).await;
    }
    let target = parse_target(path)?;
    // `kubectl create token` and the kubelet's projected mount both reach this
    // subresource; the API is the only issuer and verifier of bound tokens.
    if target.subresource == Some("token") {
        return crate::token::create(api, user, &target, &query, request).await;
    }
    execute_resource(api, user, &target, &query, request).await
}

fn is_exec_upgrade(method: &str, target: &Target, watch: bool) -> bool {
    target.subresource == Some("exec")
        && matches!(method, "GET" | "POST")
        && target.name.is_some()
        && !watch
}

fn match_get_verb(named: bool, watch: bool) -> &'static str {
    if watch {
        "watch"
    } else if named {
        "get"
    } else {
        "list"
    }
}

fn named_write_verb(method: &str, named: bool) -> Option<&'static str> {
    named
        .then(|| NAMED_WRITE_VERBS.iter().find(|(m, _)| *m == method))
        .flatten()
        .map(|(_, verb)| *verb)
}

/// Maps non-GET HTTP methods onto Kubernetes verbs.
///
/// # Errors
/// Returns `MethodNotAllowed` for unsupported method/target combinations.
const NAMED_WRITE_VERBS: &[(&str, &str)] =
    &[("PUT", "update"), ("PATCH", "patch"), ("DELETE", "delete")];

/// Maps non-GET HTTP methods onto Kubernetes verbs.
///
/// # Errors
/// Returns `MethodNotAllowed` for unsupported method/target combinations.
fn match_write_verb(method: &str, named: bool, subresource: Option<&str>) -> Result<&'static str> {
    match (method, named, subresource) {
        ("POST", false, None) | ("POST", _, Some("binding" | "eviction")) => Ok("create"),
        ("DELETE", false, None) => Ok("deletecollection"),
        _ => named_write_verb(method, named).ok_or_else(|| {
            Failure::new(
                405,
                "MethodNotAllowed",
                "verb is not implemented for this resource",
            )
        }),
    }
}

/// Validates that `verb` is permitted on the requested `subresource`.
///
/// # Errors
/// Returns `MethodNotAllowed` when the subresource rejects the verb.
const SUBRESOURCE_VERBS: &[(&str, &[&str], &str)] = &[
    (
        "status",
        &["get", "update", "patch"],
        "status supports get, update and patch",
    ),
    (
        "approval",
        &["get", "update", "patch"],
        "approval supports get, update and patch",
    ),
    (
        "scale",
        &["get", "update", "patch"],
        "scale supports get, update and patch",
    ),
    ("finalize", &["update"], "finalize supports update"),
    ("binding", &["create"], "binding supports create"),
    ("eviction", &["create"], "eviction supports create"),
    ("log", &["get"], "log supports get"),
    ("exec", &["create"], "exec supports create"),
];

/// Validates that `verb` is permitted on `subresource`.
///
/// # Errors
/// Returns `MethodNotAllowed` when rejected.
fn check_subresource_verb(subresource: Option<&str>, verb: &str) -> Result<()> {
    let Some(sub) = subresource else {
        return Ok(());
    };
    if let Some((_, allowed, message)) = SUBRESOURCE_VERBS.iter().find(|(s, _, _)| *s == sub) {
        if !allowed.contains(&verb) {
            return Err(Failure::new(405, "MethodNotAllowed", *message));
        }
    }
    Ok(())
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// The Kubernetes verb for a method and target, checked against what each
/// subresource supports.
fn verb(method: &str, target: &Target, watch: bool) -> Result<&'static str> {
    let resolved = if is_exec_upgrade(method, target, watch) {
        "create"
    } else if method == "GET" {
        match_get_verb(target.name.is_some(), watch)
    } else {
        match_write_verb(method, target.name.is_some(), target.subresource)?
    };
    check_subresource_verb(target.subresource, resolved)?;
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics when write verb mapping accepts invalid methods or rejects valid ones.
    #[test]
    fn match_write_verb_covers_create_named_and_rejected() {
        assert_eq!(
            match_write_verb("POST", false, None).ok(),
            Some("create"),
            "collection post"
        );
        assert_eq!(
            match_write_verb("POST", true, Some("binding")).ok(),
            Some("create"),
            "binding post"
        );
        assert_eq!(
            match_write_verb("PUT", true, None).ok(),
            Some("update"),
            "named put"
        );
        assert_eq!(
            match_write_verb("PATCH", true, None).ok(),
            Some("patch"),
            "named patch"
        );
        assert_eq!(
            match_write_verb("DELETE", true, None).ok(),
            Some("delete"),
            "named delete"
        );
        assert!(
            match_write_verb("POST", true, None).is_err(),
            "named post rejected"
        );
        assert!(
            match_write_verb("PUT", false, None).is_err(),
            "collection put rejected"
        );
    }
    /// # Panics
    /// Panics when eviction subresource verb mapping drifts.
    #[test]
    fn eviction_maps_only_post_create() {
        assert_eq!(
            match_write_verb("POST", true, Some("eviction")).ok(),
            Some("create"),
            "eviction post"
        );
        assert!(
            check_subresource_verb(Some("eviction"), "get").is_err(),
            "eviction only supports create"
        );
    }
    /// # Panics
    /// Panics when collection delete verb mapping drifts.
    #[test]
    fn deletecollection_maps_only_collection_delete_without_subresource() {
        assert_eq!(
            match_write_verb("DELETE", false, None).ok(),
            Some("deletecollection"),
            "collection delete"
        );
        assert!(
            match_write_verb("DELETE", false, Some("status")).is_err(),
            "collection delete with subresource rejected"
        );
        assert!(
            match_write_verb("DELETE", true, None).is_ok(),
            "named delete remains delete"
        );
    }
}
