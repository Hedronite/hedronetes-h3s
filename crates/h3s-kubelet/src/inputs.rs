//! Resolve only references in an assigned Pod through its node identity.
use crate::downward::{self, FieldContext};
use crate::{invalid, pod, Agent, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use h3s_cri::v1::KeyValue;
use reqwest::Method;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
#[derive(Clone, Copy)]
pub(super) struct InputScope<'a> {
    pub(super) key: &'a str,
    pub(super) pod_uid: &'a str,
}
impl<'a> InputScope<'a> {
    pub(super) fn new(key: &'a str, pod_uid: &'a str) -> Self {
        Self { key, pod_uid }
    }
}
trait ValueAt {
    fn at(&self, key: &str) -> &Value;
}
impl ValueAt for Value {
    fn at(&self, key: &str) -> &Value {
        self.get(key).unwrap_or(&Value::Null)
    }
}
pub(super) struct DataSpec<'a> {
    pub(super) namespace: &'a str,
    pub(super) kind: &'a str,
    pub(super) name: &'a str,
    pub(super) scope: InputScope<'a>,
    pub(super) optional: bool,
    pub(super) binary: bool,
}
fn cached_path(agent: &Agent, key: &str) -> Option<String> {
    let cached = agent.cached_input(key, crate::INPUT_CACHE_TTL)?;
    cached
        .get("path")
        .and_then(|value| std::str::from_utf8(value).ok())
        .map(str::to_owned)
}
fn store_path(agent: &Agent, scope: InputScope<'_>, key: String, path: &str) {
    agent.store_input(
        scope.pod_uid,
        key,
        BTreeMap::from([("path".to_owned(), path.as_bytes().to_vec())]),
    );
}
/// # Errors
pub(crate) fn input_scope(p: &Value) -> Result<String> {
    let uid = pod::text(p.at("metadata"), "uid")?;
    let fingerprint = format!("{:x}", Sha256::digest(p.at("spec").to_string().as_bytes()));
    Ok(format!("{uid}:{fingerprint}"))
}
/// # Errors
fn validate_data_spec(spec: &DataSpec<'_>) -> Result<()> {
    if pod::safe_component(spec.name) {
        Ok(())
    } else {
        Err(invalid("invalid referenced object name"))
    }
}
fn data_key(spec: &DataSpec<'_>) -> String {
    format!(
        "{}:{}:{}:{}:{}:{}",
        spec.scope.key, spec.namespace, spec.kind, spec.name, spec.optional, spec.binary
    )
}
fn optional_missing(code: u16, optional: bool) -> Option<BTreeMap<String, Vec<u8>>> {
    (code == 404 && optional).then(BTreeMap::new)
}
/// # Errors
fn ensure_data_success(code: u16) -> Result<()> {
    if code == 200 {
        Ok(())
    } else {
        Err(crate::Error::Status(code))
    }
}
/// # Errors
async fn fetch_data(
    agent: &Agent,
    spec: &DataSpec<'_>,
    key: String,
) -> Result<BTreeMap<String, Vec<u8>>> {
    let path = format!(
        "api/v1/namespaces/{}/{}/{}",
        spec.namespace, spec.kind, spec.name
    );
    let (code, v) = agent.request(Method::GET, &path, None).await?;
    if let Some(empty) = optional_missing(code, spec.optional) {
        return Ok(empty);
    }
    ensure_data_success(code)?;
    let decoded = decode_data(&v, spec.kind == "secrets", spec.binary)?;
    agent.store_input(spec.scope.pod_uid, key, decoded.clone());
    Ok(decoded)
}
/// # Errors
pub(super) async fn data(agent: &Agent, spec: DataSpec<'_>) -> Result<BTreeMap<String, Vec<u8>>> {
    validate_data_spec(&spec)?;
    let key = data_key(&spec);
    if let Some(cached) = agent.cached_input(&key, crate::INPUT_CACHE_TTL) {
        return Ok(cached);
    }
    fetch_data(agent, &spec, key).await
}
/// # Errors
fn ensure_claim_ref(ns: &str, claim: &str) -> Result<()> {
    if pod::safe_component(ns) && pod::safe_component(claim) {
        Ok(())
    } else {
        Err(invalid("invalid claim reference"))
    }
}
/// # Errors
fn ensure_claim_success(code: u16) -> Result<()> {
    if code == 200 {
        Ok(())
    } else {
        Err(crate::Error::Status(code))
    }
}
/// # Errors
fn volume_binding(v: &Value) -> Result<String> {
    v.at("spec")
        .at("volumeName")
        .as_str()
        .filter(|v| pod::safe_component(v))
        .map(str::to_owned)
        .ok_or_else(|| invalid("the claim is not bound to a volume"))
}
/// # Errors
fn ensure_local_volume(volume: &Value) -> Result<()> {
    if volume.at("spec").at("local").is_null() {
        Err(invalid(
            "only local volumes are mounted by the native kubelet",
        ))
    } else {
        Ok(())
    }
}
/// # Errors
fn local_volume_path(volume: &Value) -> Result<String> {
    volume
        .at("spec")
        .at("local")
        .at("path")
        .as_str()
        .filter(|p| p.starts_with('/') && p.len() <= 4096 && !p.contains(".."))
        .map(str::to_owned)
        .ok_or_else(|| invalid("invalid local volume path"))
}
/// # Errors
async fn bound_volume(agent: &Agent, ns: &str, claim: &str) -> Result<String> {
    let claim_path = format!("api/v1/namespaces/{ns}/persistentvolumeclaims/{claim}");
    let (code, v) = agent.request(Method::GET, &claim_path, None).await?;
    ensure_claim_success(code)?;
    volume_binding(&v)
}
/// # Errors
async fn local_volume(agent: &Agent, volume_name: &str) -> Result<Value> {
    let path = format!("api/v1/persistentvolumes/{volume_name}");
    let (code, volume) = agent.request(Method::GET, &path, None).await?;
    ensure_claim_success(code)?;
    ensure_local_volume(&volume)?;
    Ok(volume)
}
/// # Errors
async fn fetch_claim_path(
    agent: &Agent,
    ns: &str,
    claim: &str,
    key: &str,
    scope: InputScope<'_>,
) -> Result<String> {
    let volume_name = bound_volume(agent, ns, claim).await?;
    let volume = local_volume(agent, &volume_name).await?;
    let path = local_volume_path(&volume)?;
    store_path(agent, scope, key.to_owned(), &path);
    Ok(path)
}
/// The local directory a bound claim's volume publishes. Only the API's own
/// local-path provisioner publishes one, so an unbound claim fails here.
/// # Errors
pub(super) async fn claim(
    agent: &Agent,
    ns: &str,
    claim: &str,
    scope: InputScope<'_>,
) -> Result<String> {
    ensure_claim_ref(ns, claim)?;
    let key = format!("{}:claim:{ns}:{claim}", scope.key);
    if let Some(path) = cached_path(agent, &key) {
        return Ok(path);
    }
    fetch_claim_path(agent, ns, claim, &key, scope).await
}

const TOKEN_DEFAULT_EXPIRATION: i64 = 3607;
const TOKEN_MIN_EXPIRATION: i64 = 600;
const TOKEN_MAX_EXPIRATION: i64 = 1_000_000_000;

/// A bound ServiceAccount token request subject and optional overrides.
pub(super) struct TokenRequest<'a> {
    pub(super) ns: &'a str,
    pub(super) account: &'a str,
    pub(super) pod_name: &'a str,
    pub(super) uid: &'a str,
    pub(super) audience: Option<&'a str>,
    pub(super) expiration_seconds: Option<i64>,
}

fn effective_audience<'a>(agent: &'a Agent, request: &TokenRequest<'a>) -> Option<&'a str> {
    request.audience.or(agent.token_audience.as_deref())
}

fn effective_expiration(expiration: Option<i64>) -> i64 {
    expiration
        .unwrap_or(TOKEN_DEFAULT_EXPIRATION)
        .clamp(TOKEN_MIN_EXPIRATION, TOKEN_MAX_EXPIRATION)
}

/// Build a TokenRequest body; omitted audiences let Kubernetes/GKE use its
/// cluster default issuer audience.
fn token_request_body(agent: &Agent, request: &TokenRequest<'_>) -> Value {
    let bound = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "name": request.pod_name,
        "uid": request.uid,
    });
    let expiration = effective_expiration(request.expiration_seconds);
    let spec = match effective_audience(agent, request) {
        Some(audience) => serde_json::json!({
            "audiences": [audience],
            "expirationSeconds": expiration,
            "boundObjectRef": bound,
        }),
        None => serde_json::json!({
            "expirationSeconds": expiration,
            "boundObjectRef": bound,
        }),
    };
    serde_json::json!({
        "apiVersion": "authentication.k8s.io/v1",
        "kind": "TokenRequest",
        "spec": spec,
    })
}

/// # Errors
/// Returns an error when the subject namespace, account, Pod name, or UID is invalid.
fn validate_token_subject(request: &TokenRequest<'_>) -> Result<()> {
    if [request.ns, request.account, request.pod_name]
        .iter()
        .any(|v| !pod::safe_component(v))
        || request.uid.is_empty()
    {
        Err(invalid("invalid token subject"))
    } else {
        Ok(())
    }
}

fn token_cache_key(agent: &Agent, request: &TokenRequest<'_>) -> String {
    format!(
        "{}:{}:{}:{}:{:?}:{:?}:{}",
        request.ns,
        request.account,
        request.pod_name,
        request.uid,
        agent.token_audience,
        request.audience,
        effective_expiration(request.expiration_seconds)
    )
}

/// # Errors
/// Returns an error when the API token response status is not successful.
fn ensure_token_success(code: u16) -> Result<()> {
    if matches!(code, 200 | 201) {
        Ok(())
    } else {
        Err(crate::Error::Status(code))
    }
}

/// # Errors
/// Returns an error when the API response omits a non-empty token.
fn token_from_response(v: &Value) -> Result<String> {
    v.at("status")
        .at("token")
        .as_str()
        .filter(|token| !token.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| invalid("the API returned no token"))
}

/// # Errors
/// Returns an error when token minting fails or returns no token.
async fn request_token(agent: &Agent, request: &TokenRequest<'_>) -> Result<String> {
    let body = token_request_body(agent, request);
    let (code, v) = agent
        .request(
            Method::POST,
            &format!(
                "api/v1/namespaces/{}/serviceaccounts/{}/token",
                request.ns, request.account
            ),
            Some(body),
        )
        .await?;
    ensure_token_success(code)?;
    token_from_response(&v)
}

/// A bound token for this Pod, minted through the API as the node identity.
/// # Errors
pub(super) async fn token(
    agent: &Agent,
    ns: &str,
    account: &str,
    pod_name: &str,
    uid: &str,
) -> Result<String> {
    token_with_options(
        agent,
        TokenRequest {
            ns,
            account,
            pod_name,
            uid,
            audience: None,
            expiration_seconds: None,
        },
    )
    .await
}

/// A bound token honoring an optional projected audience and expiration.
/// # Errors
pub(super) async fn token_with_options(agent: &Agent, request: TokenRequest<'_>) -> Result<String> {
    validate_token_subject(&request)?;
    let key = token_cache_key(agent, &request);
    if let Some(token) = agent.cached_token(&key, crate::TOKEN_CACHE_TTL) {
        return Ok(token);
    }
    let token = request_token(agent, &request).await?;
    agent.store_token(request.uid, key, token.clone());
    Ok(token)
}
/// # Errors
fn decode_data_value(value: &Value, secret: bool) -> Result<Vec<u8>> {
    let text = value
        .as_str()
        .ok_or_else(|| invalid("invalid referenced data"))?;
    if secret {
        STANDARD.decode(text).map_err(|error| {
            crate::Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, error))
        })
    } else {
        Ok(text.as_bytes().to_vec())
    }
}
/// # Errors
fn decode_binary_entry(value: &Value) -> Result<Vec<u8>> {
    let text = value
        .as_str()
        .ok_or_else(|| invalid("invalid binary data"))?;
    STANDARD.decode(text).map_err(|error| {
        crate::Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, error))
    })
}
/// # Errors
fn insert_binary_data(v: &Value, out: &mut BTreeMap<String, Vec<u8>>) -> Result<()> {
    for (key, value) in v.at("binaryData").as_object().into_iter().flatten() {
        if out
            .insert(key.clone(), decode_binary_entry(value)?)
            .is_some()
        {
            return Err(invalid("duplicate ConfigMap data key"));
        }
    }
    Ok(())
}
/// # Errors
fn maybe_insert_binary_data(
    v: &Value,
    secret: bool,
    binary: bool,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    if binary && !secret {
        return insert_binary_data(v, out);
    }
    Ok(())
}
/// # Errors
fn decode_data(v: &Value, secret: bool, binary: bool) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut out = BTreeMap::new();
    for (key, value) in v.at("data").as_object().into_iter().flatten() {
        out.insert(key.clone(), decode_data_value(value, secret)?);
    }
    maybe_insert_binary_data(v, secret, binary, &mut out)?;
    Ok(out)
}
fn env_name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !s.as_bytes()[0].is_ascii_digit()
}
/// # Errors
fn env_value(bytes: Vec<u8>) -> Result<String> {
    String::from_utf8(bytes)
        .ok()
        .filter(|s| !s.contains('\0'))
        .ok_or_else(|| invalid("environment data must be UTF-8 without NUL"))
}
/// # Errors
fn ref_kind(source: &Value) -> Result<(&'static str, &'static str)> {
    let secret = !source.at("secretRef").is_null();
    let config = !source.at("configMapRef").is_null();
    if secret && config {
        return Err(invalid("ambiguous environment reference"));
    }
    if secret {
        Ok(("secretRef", "secrets"))
    } else {
        Ok(("configMapRef", "configmaps"))
    }
}
/// # Errors
fn env_ref(source: &Value) -> Result<(&'static str, &'static str)> {
    pod::fields(source, &["prefix", "configMapRef", "secretRef"])?;
    let (key, kind) = ref_kind(source)?;
    pod::fields(&source[key], &["name", "optional"])?;
    Ok((key, kind))
}
/// # Errors
async fn env_data(
    agent: &Agent,
    context: (&str, InputScope<'_>),
    source: &Value,
    key: &str,
    kind: &str,
) -> Result<BTreeMap<String, Vec<u8>>> {
    let (ns, scope) = context;
    let name = pod::text(&source[key], "name")?;
    data(
        agent,
        DataSpec {
            namespace: ns,
            kind,
            name,
            scope,
            optional: source[key].at("optional") == true,
            binary: false,
        },
    )
    .await
}
/// # Errors
fn apply_env_values(
    source: &Value,
    values: BTreeMap<String, Vec<u8>>,
    vars: &mut BTreeMap<String, String>,
) -> Result<()> {
    for (name, value) in values {
        let name = format!("{}{name}", source.at("prefix").as_str().unwrap_or(""));
        if env_name(&name) {
            vars.insert(name, env_value(value)?);
        }
    }
    Ok(())
}
/// # Errors
async fn env_source(
    agent: &Agent,
    context: (&str, InputScope<'_>),
    source: &Value,
    vars: &mut BTreeMap<String, String>,
) -> Result<()> {
    let (key, kind) = env_ref(source)?;
    let values = env_data(agent, context, source, key, kind).await?;
    apply_env_values(source, values, vars)
}
/// # Errors
fn downward_value(pod: &Value, fields: &FieldContext<'_>, source: &Value) -> Result<String> {
    let field = downward::field_path(source)?;
    downward::field_value(field, pod, fields)
}
fn key_ref_kind(source: &Value) -> (&Value, &'static str) {
    if source.at("secretKeyRef").is_null() {
        (source.at("configMapKeyRef"), "configmaps")
    } else {
        (source.at("secretKeyRef"), "secrets")
    }
}
/// # Errors
fn key_ref(source: &Value) -> Result<(&Value, &'static str)> {
    let (item, kind) = key_ref_kind(source);
    pod::fields(item, &["name", "key", "optional"])?;
    Ok((item, kind))
}
fn optional_key(source: &Value) -> bool {
    source.at("optional") == true
}
/// # Errors
fn missing_key(source: &Value) -> Result<Option<String>> {
    if optional_key(source) {
        Ok(None)
    } else {
        Err(invalid("referenced environment key is missing"))
    }
}
/// # Errors
fn key_value(source: &Value, mut values: BTreeMap<String, Vec<u8>>) -> Result<Option<String>> {
    let key = pod::text(source, "key")?;
    match values.remove(key) {
        Some(v) => Ok(Some(env_value(v)?)),
        None => missing_key(source),
    }
}
/// # Errors
async fn key_ref_value(
    agent: &Agent,
    context: (&str, InputScope<'_>),
    source: &Value,
) -> Result<Option<String>> {
    let (item, kind) = key_ref(source)?;
    let (ns, scope) = context;
    let name = pod::text(item, "name")?;
    let values = data(
        agent,
        DataSpec {
            namespace: ns,
            kind,
            name,
            scope,
            optional: optional_key(item),
            binary: false,
        },
    )
    .await?;
    key_value(item, values)
}
/// # Errors
async fn value_source(
    agent: &Agent,
    pod: &Value,
    context: (&str, InputScope<'_>),
    fields: &FieldContext<'_>,
    source: &Value,
) -> Result<Option<String>> {
    pod::fields(source, &["configMapKeyRef", "secretKeyRef", "fieldRef"])?;
    if ["configMapKeyRef", "secretKeyRef", "fieldRef"]
        .iter()
        .filter(|k| source.get(*k).is_some_and(|v| !v.is_null()))
        .count()
        != 1
    {
        return Err(invalid("invalid environment value source"));
    }
    if source.at("fieldRef").is_null() {
        key_ref_value(agent, context, source).await
    } else {
        downward_value(pod, fields, source).map(Some)
    }
}
fn ambiguous_env_value(e: &Value) -> bool {
    !e.at("valueFrom").is_null() && e.at("value").as_str().is_some_and(|s| !s.is_empty())
}
/// # Errors
fn env_entry_name(e: &Value) -> Result<String> {
    let name = pod::text(e, "name")?;
    if !env_name(name) {
        return Err(invalid("unsupported environment name"));
    }
    if ambiguous_env_value(e) {
        return Err(invalid("ambiguous environment value"));
    }
    Ok(name.into())
}
/// # Errors
fn check_env_nul(value: String) -> Result<String> {
    if value.contains('\0') {
        Err(invalid("environment value contains NUL"))
    } else {
        Ok(value)
    }
}
/// # Errors
async fn entry_value(
    agent: &Agent,
    pod: &Value,
    context: (&str, InputScope<'_>),
    fields: &FieldContext<'_>,
    vars: &BTreeMap<String, String>,
    e: &Value,
) -> Result<Option<String>> {
    if e.at("valueFrom").is_null() {
        return Ok(Some(expand(e.at("value").as_str().unwrap_or(""), vars)));
    }
    value_source(agent, pod, context, fields, e.at("valueFrom")).await
}
/// # Errors
async fn env_entry(
    agent: &Agent,
    pod: &Value,
    context: (&str, InputScope<'_>),
    fields: &FieldContext<'_>,
    vars: &BTreeMap<String, String>,
    e: &Value,
) -> Result<Option<(String, String)>> {
    let name = env_entry_name(e)?;
    let Some(value) = entry_value(agent, pod, context, fields, vars, e).await? else {
        return Ok(None);
    };
    let value = check_env_nul(value)?;
    Ok(Some((name, value)))
}
const KUBERNETES_SERVICE_ENV: [(&str, &str); 3] = [
    ("KUBERNETES_SERVICE_HOST", "10.43.0.1"),
    ("KUBERNETES_SERVICE_PORT", "443"),
    ("KUBERNETES_SERVICE_PORT_HTTPS", "443"),
];
fn inject_kubernetes_service_env(p: &Value, vars: &mut BTreeMap<String, String>) {
    if p.at("spec").at("automountServiceAccountToken").as_bool() != Some(true) {
        return;
    }
    for (name, value) in KUBERNETES_SERVICE_ENV {
        vars.entry(name.into()).or_insert_with(|| value.into());
    }
}
/// # Errors
fn env_context<'a>(p: &'a Value, scope_key: &'a str) -> Result<(&'a str, InputScope<'a>)> {
    let ns = pod::text(p.at("metadata"), "namespace")?;
    let pod_uid = pod::text(p.at("metadata"), "uid")?;
    Ok((
        ns,
        InputScope {
            key: scope_key,
            pod_uid,
        },
    ))
}
/// # Errors
async fn env_from_sources(
    agent: &Agent,
    context: (&str, InputScope<'_>),
    sources: &Value,
    vars: &mut BTreeMap<String, String>,
) -> Result<()> {
    for source in sources.as_array().into_iter().flatten() {
        env_source(agent, context, source, vars).await?;
    }
    Ok(())
}
/// # Errors
async fn env_entries(
    agent: &Agent,
    pod: &Value,
    context: (&str, InputScope<'_>),
    fields: &FieldContext<'_>,
    entries: &Value,
    vars: &mut BTreeMap<String, String>,
) -> Result<()> {
    for e in entries.as_array().into_iter().flatten() {
        if let Some((name, value)) = env_entry(agent, pod, context, fields, vars, e).await? {
            vars.insert(name, value);
        }
    }
    Ok(())
}
/// # Errors
pub(super) async fn env(
    agent: &Agent,
    p: &Value,
    c: &Value,
    pod_ip: &str,
    host_ip: &str,
) -> Result<Vec<KeyValue>> {
    let scope_key = input_scope(p)?;
    let context = env_context(p, &scope_key)?;
    let fields = FieldContext::new(context.0, &agent.name, pod_ip, host_ip);
    let mut vars = BTreeMap::new();
    env_from_sources(agent, context, c.at("envFrom"), &mut vars).await?;
    env_entries(agent, p, context, &fields, c.at("env"), &mut vars).await?;
    inject_kubernetes_service_env(p, &mut vars);
    Ok(vars
        .into_iter()
        .map(|(key, value)| KeyValue { key, value })
        .collect())
}
fn read_var_name(chars: &mut std::iter::Peekable<impl Iterator<Item = char>>) -> (String, bool) {
    let mut name = String::new();
    for c in chars.by_ref() {
        if c == ')' {
            return (name, true);
        }
        name.push(c);
    }
    (name, false)
}
fn format_expanded_var(name: &str, closed: bool, vars: &BTreeMap<String, String>) -> String {
    if !closed {
        return format!("$({name}");
    }
    vars.get(name)
        .cloned()
        .unwrap_or_else(|| format!("$({name})"))
}
fn expand_dollar(
    chars: &mut std::iter::Peekable<impl Iterator<Item = char>>,
    vars: &BTreeMap<String, String>,
) -> String {
    match chars.peek() {
        Some('$') => {
            chars.next();
            "$".into()
        }
        Some('(') => {
            chars.next();
            let (name, closed) = read_var_name(chars);
            format_expanded_var(&name, closed, vars)
        }
        _ => "$".into(),
    }
}
pub fn expand(value: &str, vars: &BTreeMap<String, String>) -> String {
    let mut out = String::new();
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '$' {
            out.push_str(&expand_dollar(&mut chars, vars));
        } else {
            out.push(c);
        }
    }
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn config_binary_data_is_for_files_and_secret_data_is_decoded() {
        let v = serde_json::json!({"data":{"text":"value"},"binaryData":{"bytes":"AP8="}});
        let env = decode_data(&v, false, false).unwrap();
        assert_eq!(env.len(), 1);
        let files = decode_data(&v, false, true).unwrap();
        assert_eq!(files.get("bytes"), Some(&vec![0, 255]));
        let v = serde_json::json!({"data":{"bytes":"AP8="}});
        assert_eq!(
            decode_data(&v, true, true).unwrap().get("bytes"),
            Some(&vec![0, 255])
        );
        assert!(decode_data(
            &serde_json::json!({"data":{"bytes":"invalid base64"}}),
            true,
            true
        )
        .is_err());
        assert!(decode_data(
            &serde_json::json!({"data":{"same":"text"},"binaryData":{"same":"AP8="}}),
            false,
            true
        )
        .is_err());
    }
    #[test]
    fn environment_expansion_preserves_unknown_and_escaped_values() {
        let vars = BTreeMap::from([
            ("NAME".into(), "value".into()),
            ("NESTED".into(), "$(NAME)".into()),
        ]);
        assert_eq!(
            expand("$(NAME):$$(NAME):$(MISSING):$(NESTED):$HOME:$", &vars),
            "value:$(NAME):$(MISSING):$(NAME):$HOME:$"
        );
        assert_eq!(expand("$(unclosed", &vars), "$(unclosed");
        assert!(!env_name("bad=name"));
        assert!(env_value(b"secret\0value".to_vec()).is_err());
    }
    /// # Panics
    /// Panics when TokenRequest body audience omission or override is wrong.
    #[test]
    fn token_request_body_omits_or_sets_audience() {
        let dir = tempfile::tempdir().unwrap();
        let client = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let mut agent = crate::test_agent(dir.path(), None, client).unwrap();
        let request = TokenRequest {
            ns: "default",
            account: "default",
            pod_name: "pod-a",
            uid: "uid-1",
            audience: None,
            expiration_seconds: None,
        };
        let body = token_request_body(&agent, &request);
        assert!(
            body.pointer("/spec/audiences").is_none(),
            "omitted default audience: {body}"
        );
        assert_eq!(
            body.pointer("/spec/boundObjectRef/name")
                .and_then(Value::as_str),
            Some("pod-a")
        );
        assert_eq!(
            body.pointer("/spec/boundObjectRef/apiVersion")
                .and_then(Value::as_str),
            Some("v1")
        );
        agent.token_audience = Some("https://issuer.example/cluster".into());
        let body = token_request_body(&agent, &request);
        assert_eq!(
            body.pointer("/spec/audiences"),
            Some(&serde_json::json!(["https://issuer.example/cluster"]))
        );
    }
    /// # Panics
    /// Panics when token subject validation accepts invalid namespaces or UIDs.
    #[test]
    fn token_subject_validation_checks_all_parts() {
        let good = TokenRequest {
            ns: "default",
            account: "default",
            pod_name: "pod-a",
            uid: "uid-1",
            audience: None,
            expiration_seconds: None,
        };
        assert!(validate_token_subject(&good).is_ok());
        let bad_ns = TokenRequest {
            ns: "bad/ns",
            ..good
        };
        assert!(validate_token_subject(&bad_ns).is_err());
        let empty_uid = TokenRequest {
            ns: "default",
            account: "default",
            pod_name: "pod-a",
            uid: "",
            audience: None,
            expiration_seconds: None,
        };
        assert!(validate_token_subject(&empty_uid).is_err());
    }

    /// # Panics
    /// Panics when token cache keys ignore audience or clamped expiration.
    #[test]
    fn token_cache_key_includes_audience_and_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let client = reqwest::Client::builder().build().unwrap();
        let mut agent = crate::test_agent(dir.path(), None, client).unwrap();
        let good = TokenRequest {
            ns: "default",
            account: "default",
            pod_name: "pod-a",
            uid: "uid-1",
            audience: None,
            expiration_seconds: None,
        };
        assert_eq!(
            token_cache_key(&agent, &good),
            "default:default:pod-a:uid-1:None:None:3607"
        );
        agent.token_audience = Some("cluster".into());
        let custom = TokenRequest {
            audience: Some("custom"),
            expiration_seconds: Some(10),
            ..good
        };
        assert_ne!(
            token_cache_key(&agent, &good),
            token_cache_key(&agent, &custom)
        );
        assert!(token_cache_key(&agent, &custom).contains("Some(\"custom\"):600"));
    }

    /// # Panics
    /// Panics when projected token audience overrides or expiration clamps drift.
    #[test]
    fn token_request_body_honors_projected_overrides_and_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let client = reqwest::Client::builder().build().unwrap();
        let agent = crate::test_agent(dir.path(), None, client).unwrap();
        let request = TokenRequest {
            ns: "default",
            account: "default",
            pod_name: "pod-a",
            uid: "uid-1",
            audience: Some("custom-aud"),
            expiration_seconds: Some(10),
        };
        let body = token_request_body(&agent, &request);
        assert_eq!(
            body.pointer("/spec/audiences"),
            Some(&serde_json::json!(["custom-aud"]))
        );
        assert_eq!(
            body.pointer("/spec/expirationSeconds"),
            Some(&serde_json::json!(600))
        );
        let request = TokenRequest {
            expiration_seconds: Some(2_000_000_000),
            ..request
        };
        let body = token_request_body(&agent, &request);
        assert_eq!(
            body.pointer("/spec/expirationSeconds"),
            Some(&serde_json::json!(1_000_000_000))
        );
    }

    #[test]
    /// # Panics
    fn cache_and_validation_helpers_cover_success_and_failure() {
        let dir = tempfile::tempdir().unwrap();
        let client = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let agent = crate::test_agent(dir.path(), None, client).unwrap();
        let spec = DataSpec {
            namespace: "default",
            kind: "configmaps",
            name: "good",
            scope: InputScope::new("scope", "uid"),
            optional: false,
            binary: false,
        };
        assert!(validate_data_spec(&spec).is_ok());
        let bad = DataSpec {
            name: "bad/name",
            ..spec
        };
        assert!(validate_data_spec(&bad).is_err());
        assert!(data_key(&spec).contains(":configmaps:good:"));
        assert!(optional_missing(404, true).is_some());
        assert!(optional_missing(404, false).is_none());
        assert!(ensure_data_success(200).is_ok());
        assert!(ensure_data_success(500).is_err());
        store_path(
            &agent,
            InputScope::new("scope", "uid"),
            "k".into(),
            "/tmp/path",
        );
        assert_eq!(cached_path(&agent, "k").as_deref(), Some("/tmp/path"));
        assert!(cached_path(&agent, "missing").is_none());
        assert!(ensure_claim_ref("default", "claim").is_ok());
        assert!(ensure_claim_ref("bad/ns", "claim").is_err());
        assert!(ensure_claim_success(200).is_ok());
        assert!(ensure_claim_success(404).is_err());
        assert_eq!(
            volume_binding(&serde_json::json!({"spec":{"volumeName":"pv-1"}})).unwrap(),
            "pv-1"
        );
        assert!(volume_binding(&serde_json::json!({"spec":{"volumeName":"bad/name"}})).is_err());
        assert!(ensure_local_volume(&serde_json::json!({"spec":{"local":{}}})).is_ok());
        assert!(ensure_local_volume(&serde_json::json!({"spec":{}})).is_err());
        assert_eq!(
            local_volume_path(&serde_json::json!({"spec":{"local":{"path":"/data"}}})).unwrap(),
            "/data"
        );
        assert!(local_volume_path(&serde_json::json!({"spec":{"local":{"path":"rel"}}})).is_err());
        assert!(env_name("A_B"));
        assert!(!env_name("1A"));
    }

    /// # Panics
    /// Panics when the test agent fixture cannot be created.
    fn env_agent() -> (tempfile::TempDir, crate::Agent) {
        let dir = tempfile::tempdir().unwrap();
        let client = reqwest::Client::builder().build().unwrap();
        let agent = crate::test_agent(dir.path(), None, client).unwrap();
        (dir, agent)
    }
    /// # Panics
    /// Panics when resolving the container environment fails.
    fn env_map(agent: &crate::Agent, pod: &Value, container: &Value) -> BTreeMap<String, String> {
        let vars = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(env(agent, pod, container, "10.42.0.10", "192.0.2.2"))
            .unwrap();
        vars.into_iter().map(|kv| (kv.key, kv.value)).collect()
    }
    fn env_pod(automount: Option<bool>) -> Value {
        let spec = match automount {
            Some(value) => serde_json::json!({"automountServiceAccountToken": value}),
            None => serde_json::json!({}),
        };
        serde_json::json!({"metadata":{"namespace":"default","name":"p","uid":"uid-1"},"spec":spec})
    }
    /// # Panics
    /// Panics when an expected environment value differs.
    fn assert_env(vars: &BTreeMap<String, String>, name: &str, expected: &str) {
        assert_eq!(vars.get(name).map(String::as_str), Some(expected), "{name}");
    }
    /// # Panics
    /// Panics when the automount gate injects or omits service discovery env.
    #[test]
    fn kubernetes_service_env_injection_gates_on_automount() {
        let (_dir, agent) = env_agent();
        let empty = serde_json::json!({"env":[]});
        let vars = env_map(&agent, &env_pod(Some(true)), &empty);
        assert_env(&vars, "KUBERNETES_SERVICE_HOST", "10.43.0.1");
        assert_env(&vars, "KUBERNETES_SERVICE_PORT", "443");
        assert_env(&vars, "KUBERNETES_SERVICE_PORT_HTTPS", "443");
        for automount in [Some(false), None] {
            let vars = env_map(&agent, &env_pod(automount), &empty);
            assert!(!vars
                .keys()
                .any(|key| key.starts_with("KUBERNETES_SERVICE_")));
        }
    }
    /// # Panics
    /// Panics when explicit container env values are overwritten.
    #[test]
    fn kubernetes_service_env_injection_preserves_explicit_env() {
        let (_dir, agent) = env_agent();
        let pod = env_pod(Some(true));
        let explicit = serde_json::json!({"env":[
            {"name":"KUBERNETES_SERVICE_HOST","value":"10.0.0.1"},
            {"name":"KUBERNETES_SERVICE_PORT","value":"8443"},
            {"name":"KUBERNETES_SERVICE_PORT_HTTPS","value":"8443"}
        ]});
        let vars = env_map(&agent, &pod, &explicit);
        assert_env(&vars, "KUBERNETES_SERVICE_HOST", "10.0.0.1");
        assert_env(&vars, "KUBERNETES_SERVICE_PORT", "8443");
        assert_env(&vars, "KUBERNETES_SERVICE_PORT_HTTPS", "8443");
        let partial =
            serde_json::json!({"env":[{"name":"KUBERNETES_SERVICE_PORT","value":"9443"}]});
        let vars = env_map(&agent, &pod, &partial);
        assert_env(&vars, "KUBERNETES_SERVICE_HOST", "10.43.0.1");
        assert_env(&vars, "KUBERNETES_SERVICE_PORT", "9443");
    }

    /// # Panics
    /// Panics when fieldRef labels, annotations, or runtime IPs resolve wrongly.
    #[test]
    fn environment_field_refs_cover_labels_annotations_and_runtime_ips() {
        let (_dir, agent) = env_agent();
        let pod = serde_json::json!({
            "metadata": {
                "namespace": "default", "name": "p", "uid": "uid-1",
                "labels": {"app": "web"}, "annotations": {"k": "note"}
            },
            "spec": {"serviceAccountName": "runner"}
        });
        let container = serde_json::json!({"env": [
            {"name":"SA","valueFrom":{"fieldRef":{"fieldPath":"spec.serviceAccountName"}}},
            {"name":"LABEL","valueFrom":{"fieldRef":{"fieldPath":"metadata.labels['app']"}}},
            {"name":"MISSING_LABEL","valueFrom":{"fieldRef":{"fieldPath":"metadata.labels['missing']"}}},
            {"name":"ANNOTATION","valueFrom":{"fieldRef":{"fieldPath":"metadata.annotations['k']"}}},
            {"name":"POD_IP","valueFrom":{"fieldRef":{"fieldPath":"status.podIP"}}},
            {"name":"POD_IPS","valueFrom":{"fieldRef":{"fieldPath":"status.podIPs"}}},
            {"name":"HOST_IP","valueFrom":{"fieldRef":{"fieldPath":"status.hostIP"}}},
            {"name":"HOST_IPS","valueFrom":{"fieldRef":{"fieldPath":"status.hostIPs"}}}
        ]});
        let vars = env_map(&agent, &pod, &container);
        assert_env(&vars, "SA", "runner");
        assert_env(&vars, "LABEL", "web");
        assert_env(&vars, "MISSING_LABEL", "");
        assert_env(&vars, "ANNOTATION", "note");
        assert_env(&vars, "POD_IP", "10.42.0.10");
        assert_env(&vars, "POD_IPS", "10.42.0.10");
        assert_env(&vars, "HOST_IP", "192.0.2.2");
        assert_env(&vars, "HOST_IPS", "192.0.2.2");
        let malformed = serde_json::json!({"env": [
            {"name":"BAD","valueFrom":{"fieldRef":{"fieldPath":"metadata.labels[app]"}}}
        ]});
        assert!(tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(env(&agent, &pod, &malformed, "", ""))
            .is_err());
    }

    #[test]
    /// # Panics
    fn input_scope_binds_uid_and_spec_fingerprint() {
        let a = serde_json::json!({"metadata":{"uid":"u1"},"spec":{"containers":[]}});
        let b = serde_json::json!({"metadata":{"uid":"u1"},"spec":{"containers":[{"name":"web"}]}});
        let scope = input_scope(&a).unwrap();
        assert!(scope.starts_with("u1:"));
        assert_ne!(scope, input_scope(&b).unwrap());
    }
}
