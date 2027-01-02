#![expect(
    clippy::expect_used,
    reason = "kubelet state is validated by the pod/volume lifecycle before this module unwraps it"
)]
//! ConfigMap/Secret directory projections. Only the root-owned agent writes here;
//! containers receive read-only bind mounts. Payloads never enter errors or logs.
//! Which volumes and mounts are legal is decided by the runtime profile before
//! any of this runs; here the admitted spec is only parsed and projected.
use crate::downward::{self, FieldContext};
use crate::emptydir::{self, EmptyDir};
use crate::{inputs, invalid, pod, Agent, Result};
use h3s_certs::private;
use h3s_cri::v1::Mount;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    os::unix::fs::{symlink, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

const LIMIT: usize = 1024 * 1024;
const TREE_BUDGET: usize = 1_114_112; // LIMIT (1 MiB) + 64 KiB metadata margin
const GENERATION: &str = "..h3s-";
/// The ServiceAccount directory every container with automount reaches.
const SERVICE_ACCOUNT_VOLUME: &str = "kube-api-access";
const SERVICE_ACCOUNT_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
/// Bound tokens are reminted well before the API stops accepting them.
const TOKEN_REFRESH: std::time::Duration = std::time::Duration::from_secs(2400);

#[derive(PartialEq, Eq)]
struct File {
    bytes: Vec<u8>,
    mode: u32,
}
type Payload = BTreeMap<String, File>;
struct Source<'a> {
    name: &'a str,
    object: &'a str,
    kind: &'static str,
    spec: &'a Value,
    optional: bool,
    mode: u32,
}
struct ClaimVolume {
    name: String,
    claim: String,
    sub_path: Option<String>,
}
struct ItemRef {
    name: String,
    files: Payload,
}
struct PrepareSpec<'a> {
    sources: Vec<Source<'a>>,
    claims: Vec<ClaimVolume>,
    empty_dirs: Vec<EmptyDir>,
    projections: bool,
    automount: bool,
}
struct PreparedPod {
    prepared: Vec<ItemRef>,
    account: Option<Payload>,
    claim_paths: Vec<PathBuf>,
    empty_dirs: Vec<EmptyDir>,
}

fn array(v: &Value) -> Result<&[Value]> {
    if v.is_null() {
        Ok(&[])
    } else {
        v.as_array()
            .map(Vec::as_slice)
            .ok_or_else(|| invalid("volume field must be an array"))
    }
}
fn mode(v: &Value, default: u32) -> Result<u32> {
    if v.is_null() {
        Ok(default)
    } else {
        v.as_u64()
            .filter(|n| *n <= 0o777)
            .map(|n| n as u32)
            .ok_or_else(|| invalid("volume file mode must be within 0000-0777"))
    }
}
fn relative(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 4096
        && !path.contains('\0')
        && path.split('/').count() <= 32
        && path
            .split('/')
            .all(|s| !s.is_empty() && s.len() <= 255 && s != "." && s != "..")
        && !path.starts_with("..")
        && !path.starts_with('/')
}
fn paths<'a>(paths: impl Iterator<Item = &'a str>) -> Result<()> {
    let mut seen = BTreeSet::new();
    for path in paths {
        if !relative(path) || !seen.insert(path) {
            return Err(invalid("invalid or duplicate projected file path"));
        }
    }
    for path in &seen {
        let mut prefix = *path;
        while let Some((parent, _)) = prefix.rsplit_once('/') {
            if seen.contains(parent) {
                return Err(invalid("projected file conflicts with a directory"));
            }
            prefix = parent;
        }
    }
    Ok(())
}
/// Volume sources as the runtime profile already admitted them. A claim is a
/// node-local directory, not a projection, and is mounted from its own path.
fn sources(p: &Value) -> Result<Vec<Source<'_>>> {
    let mut out = vec![];
    let volumes = p.pointer("/spec/volumes").unwrap_or(&Value::Null);
    for volume in array(volumes)? {
        if let Some(source) = source_from_volume(volume)? {
            out.push(source);
        }
    }
    Ok(out)
}

fn skip_source_volume(volume: &Value) -> bool {
    [
        "persistentVolumeClaim",
        "projected",
        "downwardAPI",
        "emptyDir",
    ]
    .iter()
    .any(|key| volume.get(*key).is_some_and(|value| !value.is_null()))
}

/// # Errors
/// Returns an error when a ConfigMap or Secret source is incomplete.
fn source_from_volume(volume: &Value) -> Result<Option<Source<'_>>> {
    if skip_source_volume(volume) {
        return Ok(None);
    }
    let (spec, kind, field) = source_target(volume);
    Ok(Some(source_entry(volume, spec, kind, field)?))
}

fn source_target(volume: &Value) -> (&Value, &'static str, &'static str) {
    if volume["configMap"].is_null() {
        (&volume["secret"], "secrets", "secretName")
    } else {
        (&volume["configMap"], "configmaps", "name")
    }
}

/// # Errors
/// Returns an error when source name, object, or file mode is invalid.
fn source_entry<'a>(
    volume: &'a Value,
    spec: &'a Value,
    kind: &'static str,
    field: &'static str,
) -> Result<Source<'a>> {
    Ok(Source {
        name: pod::text(volume, "name")?,
        object: pod::text(spec, field)?,
        kind,
        spec,
        optional: spec["optional"] == true,
        mode: mode(&spec["defaultMode"], 0o644)?,
    })
}
fn insert_all_keys(data: BTreeMap<String, Vec<u8>>, default_mode: u32, out: &mut Payload) {
    for (name, bytes) in data {
        out.insert(
            name,
            File {
                bytes,
                mode: default_mode,
            },
        );
    }
}
/// # Errors
///
/// Returns an error if the item path or file mode is invalid.
fn build_selected_file(item: &Value, bytes: &[u8], default_mode: u32) -> Result<(String, File)> {
    let path = pod::text(item, "path")?.into();
    let file_mode = mode(item.get("mode").unwrap_or(&Value::Null), default_mode)?;
    Ok((
        path,
        File {
            bytes: bytes.to_vec(),
            mode: file_mode,
        },
    ))
}
/// # Errors
///
/// Returns an error if an item is missing required fields, a non-optional key
/// is absent, or a mode is invalid.
fn missing_key_result(optional: bool) -> Result<()> {
    if optional {
        Ok(())
    } else {
        Err(invalid("required projected key is missing"))
    }
}
/// # Errors
fn insert_selected_item(
    item: &Value,
    source: &Source<'_>,
    data: &BTreeMap<String, Vec<u8>>,
    out: &mut Payload,
) -> Result<()> {
    // A key may intentionally be projected at more than one path.
    let key = pod::text(item, "key")?;
    let Some(bytes) = data.get(key) else {
        return missing_key_result(source.optional);
    };
    let (path, file) = build_selected_file(item, bytes, source.mode)?;
    out.insert(path, file);
    Ok(())
}
/// # Errors
///
/// Returns an error if paths conflict or the payload exceeds file or byte limits.
fn validate_payload(out: &Payload) -> Result<()> {
    paths(out.keys().map(String::as_str))?;
    let total = out
        .values()
        .try_fold(0usize, |n, f| n.checked_add(f.bytes.len()));
    if out.len() > 1024 || total.is_none_or(|n| n > LIMIT) {
        return Err(invalid("projected volume exceeds size or file limit"));
    }
    Ok(())
}
/// # Errors
fn payload(source: &Source<'_>, data: BTreeMap<String, Vec<u8>>) -> Result<Payload> {
    let mut out = Payload::new();
    let items = array(source.spec.get("items").unwrap_or(&Value::Null))?;
    if items.is_empty() {
        insert_all_keys(data, source.mode, &mut out);
    } else {
        for item in items {
            insert_selected_item(item, source, &data, &mut out)?;
        }
    }
    validate_payload(&out)?;
    Ok(out)
}
fn optional_field(v: &Value) -> bool {
    v.get("optional") == Some(&Value::Bool(true))
}
/// # Errors
/// Returns an error when two sources project the same path.
fn merge_payload(out: &mut Payload, files: Payload) -> Result<()> {
    for (path, file) in files {
        if out.insert(path, file).is_some() {
            return Err(invalid("duplicate projected path"));
        }
    }
    Ok(())
}

/// # Errors
/// Returns an error when token audience or expiration fields are malformed.
fn optional_audience(token: &Value) -> Result<Option<&str>> {
    match token.get("audience") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(audience)) if !audience.is_empty() => Ok(Some(audience)),
        Some(_) => Err(invalid("invalid service account token audience")),
    }
}

/// # Errors
/// Returns an error when expirationSeconds is not an integer.
fn optional_expiration(token: &Value) -> Result<Option<i64>> {
    match token.get("expirationSeconds") {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_i64()
            .map(Some)
            .ok_or_else(|| invalid("invalid service account token expiration")),
    }
}

fn token_account(p: &Value) -> &str {
    p.pointer("/spec/serviceAccountName")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .unwrap_or("default")
}

/// # Errors
/// Returns an error when Pod metadata lacks a name or UID.
fn token_subject(p: &Value) -> Result<(&str, &str)> {
    let metadata = p.get("metadata").unwrap_or(&Value::Null);
    Ok((pod::text(metadata, "name")?, pod::text(metadata, "uid")?))
}

/// # Errors
/// Returns an error when token audience or expiration fields are malformed.
fn token_options(token: &Value) -> Result<(Option<&str>, Option<i64>)> {
    Ok((optional_audience(token)?, optional_expiration(token)?))
}

/// # Errors
/// Returns an error when token fields, subject, or issuance are invalid.
async fn issue_projected_token(
    agent: &Agent,
    p: &Value,
    ns: &str,
    token: &Value,
) -> Result<String> {
    pod::fields(token, &["path", "audience", "expirationSeconds"])?;
    let (pod_name, uid) = token_subject(p)?;
    let (audience, expiration_seconds) = token_options(token)?;
    let issued = inputs::token_with_options(
        agent,
        inputs::TokenRequest {
            ns,
            account: token_account(p),
            pod_name,
            uid,
            audience,
            expiration_seconds,
        },
    )
    .await?;
    Ok(issued)
}

/// # Errors
/// Returns an error when token issuance fails or the token path is missing.
async fn projected_token(
    agent: &Agent,
    p: &Value,
    ns: &str,
    token: &Value,
    default_mode: u32,
) -> Result<(String, File)> {
    let issued = issue_projected_token(agent, p, ns, token).await?;
    Ok((
        pod::text(token, "path")?.to_owned(),
        File {
            bytes: issued.into_bytes(),
            mode: default_mode,
        },
    ))
}

/// # Errors
/// Returns an error if ConfigMap or Secret source loading or validation fails.
async fn projected_object(
    agent: &Agent,
    ns: &str,
    kind: &'static str,
    config: &Value,
    scope: inputs::InputScope<'_>,
    default_mode: u32,
) -> Result<Payload> {
    pod::fields(config, &["name", "items", "optional"])?;
    let name = pod::text(config, "name")?;
    let optional = optional_field(config);
    let data = inputs::data(
        agent,
        inputs::DataSpec {
            namespace: ns,
            kind,
            name,
            scope,
            optional,
            binary: true,
        },
    )
    .await?;
    let projected = Source {
        name: "",
        object: name,
        kind,
        spec: config,
        optional,
        mode: default_mode,
    };
    payload(&projected, data)
}

/// # Errors
/// Returns an error when a downward API item is malformed or unsupported.
fn validate_downward_item(item: &Value) -> Result<()> {
    pod::fields(item, &["path", "fieldRef", "resourceFieldRef", "mode"])?;
    if item
        .get("resourceFieldRef")
        .is_some_and(|value| !value.is_null())
    {
        return Err(invalid("resourceFieldRef is unsupported"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when a downward API field or mode is invalid.
fn downward_file(
    item: &Value,
    pod: &Value,
    fields: &FieldContext<'_>,
    default_mode: u32,
) -> Result<File> {
    let field = downward::field_path(item)?;
    let value = downward::field_value(field, pod, fields)?;
    let file_mode = mode(item.get("mode").unwrap_or(&Value::Null), default_mode)?;
    Ok(File {
        bytes: value.into_bytes(),
        mode: file_mode,
    })
}

/// # Errors
/// Returns an error when a downward API item path, field, or mode is invalid.
fn downward_item(
    item: &Value,
    pod: &Value,
    fields: &FieldContext<'_>,
    default_mode: u32,
) -> Result<(String, File)> {
    validate_downward_item(item)?;
    let file = downward_file(item, pod, fields, default_mode)?;
    Ok((pod::text(item, "path")?.to_owned(), file))
}

/// # Errors
/// Returns an error when a downward API item projects a duplicate path.
fn insert_downward_file(out: &mut Payload, path: String, file: File) -> Result<()> {
    if out.insert(path, file).is_some() {
        return Err(invalid("duplicate downward API item path"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when projected paths or total size exceed limits.
fn finish_payload(files: Payload) -> Result<Payload> {
    validate_payload(&files)?;
    Ok(files)
}

/// # Errors
/// Returns an error when downward API item fields or paths are invalid.
fn downward_payload(
    pod: &Value,
    items: &Value,
    fields: &FieldContext<'_>,
    default_mode: u32,
) -> Result<Payload> {
    let mut out = Payload::new();
    for item in array(items)? {
        let (path, file) = downward_item(item, pod, fields, default_mode)?;
        insert_downward_file(&mut out, path, file)?;
    }
    finish_payload(out)
}

/// # Errors
/// Returns an error when downward API items or selectors are invalid.
fn projected_downward(
    pod: &Value,
    source: &Value,
    fields: &FieldContext<'_>,
    default_mode: u32,
) -> Result<Payload> {
    pod::fields(source, &["items"])?;
    let items = source.get("items").unwrap_or(&Value::Null);
    downward_payload(pod, items, fields, default_mode)
}

enum ProjectedSource<'a> {
    Config(&'a Value),
    Secret(&'a Value),
    Downward(&'a Value),
    Token(&'a Value),
}

/// # Errors
/// Returns an error when a projected source contains unsupported fields.
fn validate_projected_source(source: &Value) -> Result<()> {
    pod::fields(
        source,
        &["configMap", "secret", "downwardAPI", "serviceAccountToken"],
    )?;
    Ok(())
}

/// # Errors
/// Returns an error when no projected source was selected.
fn select_projected_source<'a>(
    config: Option<&'a Value>,
    secret: Option<&'a Value>,
    downward: Option<&'a Value>,
    token: Option<&'a Value>,
) -> Result<ProjectedSource<'a>> {
    if let Some(value) = config {
        return Ok(ProjectedSource::Config(value));
    }
    if let Some(value) = secret {
        return Ok(ProjectedSource::Secret(value));
    }
    if let Some(value) = downward {
        return Ok(ProjectedSource::Downward(value));
    }
    token
        .map(ProjectedSource::Token)
        .ok_or_else(|| invalid("projected source must have exactly one type"))
}

/// # Errors
/// Returns an error when a projected source has zero or multiple source kinds.
fn projected_source_kind(source: &Value) -> Result<ProjectedSource<'_>> {
    let config = source.get("configMap").filter(|value| !value.is_null());
    let secret = source.get("secret").filter(|value| !value.is_null());
    let downward = source.get("downwardAPI").filter(|value| !value.is_null());
    let token = source
        .get("serviceAccountToken")
        .filter(|value| !value.is_null());
    if [config, secret, downward, token].iter().flatten().count() != 1 {
        return Err(invalid("projected source must have exactly one type"));
    }
    select_projected_source(config, secret, downward, token)
}
/// # Errors
/// Returns an error when the projected source is invalid or fails to load.
async fn projected_source(
    agent: &Agent,
    p: &Value,
    source: &Value,
    scope: inputs::InputScope<'_>,
    fields: &FieldContext<'_>,
    default_mode: u32,
) -> Result<Payload> {
    validate_projected_source(source)?;
    let kind = projected_source_kind(source)?;
    render_projected_source(kind, agent, p, scope, fields, default_mode).await
}

/// # Errors
/// Returns an error when projected token issuance fails.
async fn projected_token_payload(
    agent: &Agent,
    p: &Value,
    ns: &str,
    token: &Value,
    default_mode: u32,
) -> Result<Payload> {
    let (path, file) = projected_token(agent, p, ns, token, default_mode).await?;
    Ok(Payload::from([(path, file)]))
}

/// # Errors
/// Returns an error when the selected projected source fails to load.
async fn render_projected_source(
    kind: ProjectedSource<'_>,
    agent: &Agent,
    p: &Value,
    scope: inputs::InputScope<'_>,
    fields: &FieldContext<'_>,
    default_mode: u32,
) -> Result<Payload> {
    match kind {
        ProjectedSource::Config(config) => {
            projected_object(
                agent,
                fields.namespace(),
                "configmaps",
                config,
                scope,
                default_mode,
            )
            .await
        }
        ProjectedSource::Secret(secret) => {
            projected_object(
                agent,
                fields.namespace(),
                "secrets",
                secret,
                scope,
                default_mode,
            )
            .await
        }
        ProjectedSource::Downward(downward) => {
            projected_downward(p, downward, fields, default_mode)
        }
        ProjectedSource::Token(token) => {
            projected_token_payload(agent, p, fields.namespace(), token, default_mode).await
        }
    }
}

/// # Errors
/// Returns an error when projected volume metadata is invalid.
fn projected_default_mode(projected: &Value) -> Result<u32> {
    pod::fields(projected, &["defaultMode", "sources"])?;
    mode(projected.get("defaultMode").unwrap_or(&Value::Null), 0o644)
}

/// # Errors
/// Returns an error when any projected source fails to load or paths conflict.
async fn projected_sources(
    agent: &Agent,
    p: &Value,
    sources: &[Value],
    scope: inputs::InputScope<'_>,
    fields: &FieldContext<'_>,
    default_mode: u32,
) -> Result<Payload> {
    let mut files = Payload::new();
    for source in sources {
        let rendered = projected_source(agent, p, source, scope, fields, default_mode).await?;
        merge_payload(&mut files, rendered)?;
    }
    validate_payload(&files)?;
    Ok(files)
}

/// # Errors
/// Returns an error when any projected source fails to load or paths conflict.
async fn projected_files(
    agent: &Agent,
    p: &Value,
    volume: &Value,
    scope: inputs::InputScope<'_>,
    fields: &FieldContext<'_>,
) -> Result<Payload> {
    let projected = volume.get("projected").unwrap_or(&Value::Null);
    let default_mode = projected_default_mode(projected)?;
    let sources = array(projected.get("sources").unwrap_or(&Value::Null))?;
    projected_sources(agent, p, sources, scope, fields, default_mode).await
}

/// # Errors
/// Returns an error if fetching or validating any ConfigMap/Secret source fails.
async fn fetch_sources(
    agent: &Agent,
    sources: &[Source<'_>],
    ns: &str,
    scope: inputs::InputScope<'_>,
) -> Result<Vec<ItemRef>> {
    let mut out = vec![];
    for source in sources {
        let data = inputs::data(
            agent,
            inputs::DataSpec {
                namespace: ns,
                kind: source.kind,
                name: source.object,
                scope,
                optional: source.optional,
                binary: true,
            },
        )
        .await?;
        out.push(ItemRef {
            name: source.name.to_owned(),
            files: payload(source, data)?,
        });
    }
    Ok(out)
}

/// # Errors
/// Returns an error if the projected volume name or sources fail to resolve.
async fn fetch_projected_volume(
    agent: &Agent,
    p: &Value,
    volume: &Value,
    scope: inputs::InputScope<'_>,
    fields: &FieldContext<'_>,
) -> Result<ItemRef> {
    let files = projected_files(agent, p, volume, scope, fields).await?;
    Ok(ItemRef {
        name: pod::text(volume, "name")?.to_owned(),
        files,
    })
}

/// # Errors
/// Returns an error if the downwardAPI volume metadata or items are invalid.
fn fetch_downward_volume(
    p: &Value,
    volume: &Value,
    source: &Value,
    fields: &FieldContext<'_>,
) -> Result<ItemRef> {
    pod::fields(source, &["defaultMode", "items"])?;
    let default_mode = mode(source.get("defaultMode").unwrap_or(&Value::Null), 0o644)?;
    let items = source.get("items").unwrap_or(&Value::Null);
    let files = downward_payload(p, items, fields, default_mode)?;
    Ok(ItemRef {
        name: pod::text(volume, "name")?.to_owned(),
        files,
    })
}

/// # Errors
/// Returns an error if any projected or downwardAPI volume cannot be resolved.
async fn fetch_one_projection(
    agent: &Agent,
    p: &Value,
    volume: &Value,
    scope: inputs::InputScope<'_>,
    fields: &FieldContext<'_>,
) -> Result<Option<ItemRef>> {
    if volume
        .get("projected")
        .is_some_and(|value| !value.is_null())
    {
        return fetch_projected_volume(agent, p, volume, scope, fields)
            .await
            .map(Some);
    }
    let Some(source) = volume.get("downwardAPI").filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    fetch_downward_volume(p, volume, source, fields).map(Some)
}

/// # Errors
/// Returns an error if any projected or downwardAPI volume cannot be resolved.
async fn fetch_projections(
    agent: &Agent,
    p: &Value,
    scope: inputs::InputScope<'_>,
    fields: &FieldContext<'_>,
) -> Result<Vec<ItemRef>> {
    let mut out = vec![];
    for volume in array(p.pointer("/spec/volumes").unwrap_or(&Value::Null))? {
        if let Some(item) = fetch_one_projection(agent, p, volume, scope, fields).await? {
            out.push(item);
        }
    }
    Ok(out)
}

/// # Errors
///
/// Returns an error if any claim path cannot be resolved or escapes the local-path root.
async fn fetch_claims(
    agent: &Agent,
    claims: &[ClaimVolume],
    ns: &str,
    scope: inputs::InputScope<'_>,
) -> Result<Vec<PathBuf>> {
    let mut out = vec![];
    for item in claims {
        let path = inputs::claim(agent, ns, &item.claim, scope).await?;
        if path != claim_path(ns, &item.claim) {
            return Err(invalid(
                "only the local-path provisioner's own directory is mounted",
            ));
        }
        out.push(PathBuf::from(path));
    }
    Ok(out)
}
/// # Errors
///
/// Returns an error if creating or updating a projection directory fails.
fn write_projection(root: &Path, name: &str, files: &Payload) -> Result<()> {
    let dir = root.join(name);
    real_directory(&dir, 0o755)?;
    project(&dir, files)
}
/// # Errors
///
/// Returns an error if any prepared or ServiceAccount projection fails to write.
fn write_all_projections(
    root: &Path,
    prepared: &[ItemRef],
    account: Option<&Payload>,
) -> Result<()> {
    for item in prepared {
        write_projection(root, &item.name, &item.files)?;
    }
    if let Some(files) = account {
        write_projection(root, SERVICE_ACCOUNT_VOLUME, files)?;
    }
    Ok(())
}
/// # Errors
///
/// Returns an error if claim, emptyDir, tmpfs mounting, or projection staging fails.
fn materialize_volumes(pod_root: &Path, data: &PreparedPod) -> Result<()> {
    emptydir::stage(pod_root, &data.empty_dirs)?;
    if empty_dir_only(data) {
        return Ok(());
    }
    stage_claims(&data.claim_paths)?;
    stage_projections(pod_root, data)
}

/// # Errors
/// Returns an error when a claim directory cannot be prepared.
fn stage_claims(paths: &[PathBuf]) -> Result<()> {
    for path in paths {
        real_directory_private(path)?;
    }
    Ok(())
}

/// # Errors
/// Returns an error when projection tmpfs mount or writes fail.
fn stage_projections(pod_root: &Path, data: &PreparedPod) -> Result<()> {
    let root = pod_root.join("volumes");
    ram_mount(&root)?;
    write_all_projections(&root, &data.prepared, data.account.as_ref())
}
/// # Errors
///
/// Returns an error if resolving ServiceAccount files fails when automount is enabled.
async fn fetch_account(
    agent: &Agent,
    p: &Value,
    pod_root: &Path,
    ns: &str,
    automount: bool,
) -> Result<Option<Payload>> {
    if !automount {
        return Ok(None);
    }
    let name = pod::text(&p["metadata"], "name")?;
    let uid = pod::text(&p["metadata"], "uid")?;
    Ok(Some(
        account_files(agent, p, pod_root, ns, name, uid).await?,
    ))
}
/// # Errors
///
/// Returns an error if volume or claim specifications are malformed.
fn has_projection_volume(p: &Value) -> Result<bool> {
    for volume in array(p.pointer("/spec/volumes").unwrap_or(&Value::Null))? {
        if ["projected", "downwardAPI"]
            .iter()
            .any(|key| volume.get(*key).is_some_and(|value| !value.is_null()))
        {
            return Ok(true);
        }
    }
    Ok(false)
}
fn parse_prepare_spec(p: &Value) -> Result<PrepareSpec<'_>> {
    Ok(PrepareSpec {
        sources: sources(p)?,
        claims: claim_volumes(p)?,
        empty_dirs: emptydir::parse(p)?,
        projections: has_projection_volume(p)?,
        automount: p.pointer("/spec/automountServiceAccountToken") == Some(&Value::Bool(true)),
    })
}
fn spec_is_empty(spec: &PrepareSpec<'_>) -> bool {
    spec.sources.is_empty()
        && spec.claims.is_empty()
        && spec.empty_dirs.is_empty()
        && !spec.projections
        && !spec.automount
}
/// # Errors
///
/// Returns an error if any required Pod volume input fails to resolve.
/// # Errors
///
/// Returns an error if any ConfigMap, Secret, or projected volume fails to load.
async fn fetch_volume_items(
    agent: &Agent,
    p: &Value,
    sources: &[Source<'_>],
    ns: &str,
    scope: inputs::InputScope<'_>,
    fields: &FieldContext<'_>,
) -> Result<Vec<ItemRef>> {
    let mut prepared = fetch_sources(agent, sources, ns, scope).await?;
    prepared.extend(fetch_projections(agent, p, scope, fields).await?);
    Ok(prepared)
}
/// # Errors
///
/// Returns an error if the pod namespace or input scope cannot be determined.
fn pod_ns_and_scope(p: &Value) -> Result<(&str, String, String)> {
    let ns = pod::text(&p["metadata"], "namespace")?;
    let scope = inputs::input_scope(p)?;
    let pod_uid = pod::text(&p["metadata"], "uid")?.to_owned();
    Ok((ns, scope, pod_uid))
}
/// # Errors
async fn fetch_prepared(
    agent: &Agent,
    p: &Value,
    pod_root: &Path,
    spec: &PrepareSpec<'_>,
    fields: &FieldContext<'_>,
) -> Result<PreparedPod> {
    let (ns, scope_key, pod_uid) = pod_ns_and_scope(p)?;
    let scope = inputs::InputScope::new(&scope_key, &pod_uid);
    // Resolve all required inputs before mutating any mounted payload.
    let prepared = fetch_volume_items(agent, p, &spec.sources, ns, scope, fields).await?;
    let account = fetch_account(agent, p, pod_root, ns, spec.automount).await?;
    let claim_paths = fetch_claims(agent, &spec.claims, ns, scope).await?;
    Ok(PreparedPod {
        prepared,
        account,
        claim_paths,
        empty_dirs: spec.empty_dirs.clone(),
    })
}
/// # Errors
///
/// Returns an error if the blocking materialization task fails or panics.
async fn run_materialize(pod_root: PathBuf, data: PreparedPod) -> Result<()> {
    tokio::task::spawn_blocking(move || materialize_volumes(&pod_root, &data))
        .await
        .map_err(std::io::Error::other)?
}
/// # Errors
pub(crate) async fn prepare(
    agent: &Agent,
    p: &Value,
    pod_root: &Path,
    pod_ip: &str,
    host_ip: &str,
) -> Result<()> {
    let spec = parse_prepare_spec(p)?;
    if spec_is_empty(&spec) {
        return Ok(());
    }
    let ns = pod::text(p.get("metadata").unwrap_or(&Value::Null), "namespace")?;
    let fields = FieldContext::new(ns, &agent.name, pod_ip, host_ip);
    let data = fetch_prepared(agent, p, pod_root, &spec, &fields).await?;
    run_materialize(pod_root.to_owned(), data).await
}

/// Re-renders projected and downwardAPI volumes with fresh runtime IPs.
///
/// # Errors
/// Returns an error if projection inputs cannot be resolved or written.
pub(crate) async fn refresh(
    agent: &Agent,
    p: &Value,
    pod_root: &Path,
    pod_ip: &str,
    host_ip: &str,
) -> Result<()> {
    let (ns, scope_key, pod_uid) = pod_ns_and_scope(p)?;
    let scope = inputs::InputScope::new(&scope_key, &pod_uid);
    let fields = FieldContext::new(ns, &agent.name, pod_ip, host_ip);
    let items = fetch_projections(agent, p, scope, &fields).await?;
    if items.is_empty() {
        return Ok(());
    }
    let root = pod_root.join("volumes");
    tokio::task::spawn_blocking(move || -> Result<()> {
        private::directory(&root)?;
        write_all_projections(&root, &items, None)
    })
    .await
    .map_err(std::io::Error::other)?
}

fn empty_dir_only(data: &PreparedPod) -> bool {
    data.prepared.is_empty()
        && data.account.is_none()
        && data.claim_paths.is_empty()
        && !data.empty_dirs.is_empty()
}
/// The directory the API's local-path provisioner hands this claim. `prepare`
/// checks the bound volume publishes exactly this path before mounting it.
fn claim_path(namespace: &str, claim: &str) -> String {
    format!("/var/lib/hedronetes/local-path/{namespace}_{claim}")
}
/// Node-local claim volumes: name, claim name, optional subPath.
/// # Errors
///
/// Returns an error if a claim volume is missing its name or claim name.
fn parse_claim_volume(v: &Value) -> Result<Option<ClaimVolume>> {
    let Some(source) = v.get("persistentVolumeClaim").filter(|s| !s.is_null()) else {
        return Ok(None);
    };
    Ok(Some(ClaimVolume {
        name: pod::text(v, "name")?.to_owned(),
        claim: pod::text(source, "claimName")?.to_owned(),
        sub_path: source
            .get("subPath")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
    }))
}
/// # Errors
fn claim_volumes(p: &Value) -> Result<Vec<ClaimVolume>> {
    let mut out = vec![];
    for v in array(&p["spec"]["volumes"])? {
        if let Some(item) = parse_claim_volume(v)? {
            out.push(item);
        }
    }
    Ok(out)
}
fn is_expired(modified: std::time::SystemTime, max_age: std::time::Duration) -> bool {
    modified.elapsed().map_or(true, |age| age >= max_age)
}
fn stale(path: &Path) -> bool {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .map_or(true, |modified| is_expired(modified, TOKEN_REFRESH))
}
/// # Errors
///
/// Returns an error if reading the active generation link or token file fails.
fn read_fresh_token(dir: &Path) -> Result<Option<Vec<u8>>> {
    let Some(generation) = current(dir)? else {
        return Ok(None);
    };
    let path = generation.join("token");
    if stale(&path) {
        return Ok(None);
    }
    Ok(Some(fs::read(path)?))
}
fn build_account_payload(token: Vec<u8>, ca_pem: &str, ns: &str) -> Payload {
    let mut files = Payload::new();
    files.insert(
        "token".into(),
        File {
            bytes: token,
            mode: 0o644,
        },
    );
    files.insert(
        "ca.crt".into(),
        File {
            bytes: ca_pem.as_bytes().to_vec(),
            mode: 0o644,
        },
    );
    files.insert(
        "namespace".into(),
        File {
            bytes: ns.as_bytes().to_vec(),
            mode: 0o644,
        },
    );
    files
}
/// The projected ServiceAccount files: a bound token, the cluster CA and the
/// namespace. A live projection is reused until it needs reminting.
/// # Errors
/// # Errors
///
/// Returns an error if minting a fresh ServiceAccount token fails.
async fn mint_account_token(
    agent: &Agent,
    p: &Value,
    ns: &str,
    name: &str,
    uid: &str,
) -> Result<Vec<u8>> {
    let account = p
        .pointer("/spec/serviceAccountName")
        .and_then(Value::as_str)
        .unwrap_or("default");
    Ok(inputs::token(agent, ns, account, name, uid)
        .await?
        .into_bytes())
}
/// # Errors
async fn account_files(
    agent: &Agent,
    p: &Value,
    pod_root: &Path,
    ns: &str,
    name: &str,
    uid: &str,
) -> Result<Payload> {
    let dir = pod_root.join("volumes").join(SERVICE_ACCOUNT_VOLUME);
    let cached = tokio::task::spawn_blocking(move || read_fresh_token(&dir))
        .await
        .map_err(std::io::Error::other)??;
    let token = match cached {
        Some(bytes) => bytes,
        None => mint_account_token(agent, p, ns, name, uid).await?,
    };
    Ok(build_account_payload(token, &agent.ca_pem, ns))
}
/// # Errors
///
/// Returns an error if the path is not valid UTF-8.
fn path_to_str(path: &Path) -> Result<String> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| invalid("non UTF-8 volume path"))
}
fn claim_host_path(ns: &str, claim: &str, sub_path: Option<&str>) -> PathBuf {
    let mut host = PathBuf::from(claim_path(ns, claim));
    if let Some(sub_path) = sub_path {
        host.push(sub_path);
    }
    host
}
fn mount_readonly(m: &Value) -> bool {
    m.get("readOnly") == Some(&Value::Bool(true))
}
/// Returns the volume root, whether it is writable, and its CRI readonly flag.
fn volume_root(
    m: &Value,
    name: &str,
    claims: &[ClaimVolume],
    empty_dirs: &[EmptyDir],
    ns: &str,
    pod_root: &Path,
) -> (PathBuf, bool, bool) {
    if let Some(item) = claims.iter().find(|item| item.name == name) {
        return (
            claim_host_path(ns, &item.claim, item.sub_path.as_deref()),
            true,
            mount_readonly(m),
        );
    }
    if empty_dirs.iter().any(|item| item.name() == name) {
        return (emptydir::host_path(pod_root, name), true, mount_readonly(m));
    }
    (pod_root.join("volumes").join(name), false, true)
}
/// # Errors
/// Returns an error when a present subPath is invalid or unsafe.
fn mount_sub_path(m: &Value) -> Result<Option<&str>> {
    match m.get("subPath") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(path)) if relative(path) => Ok(Some(path)),
        Some(_) => Err(invalid("invalid volumeMount subPath")),
    }
}
/// # Errors
/// Returns an error when the volume root is not a real directory.
fn real_root(root: &Path) -> Result<PathBuf> {
    let meta = fs::symlink_metadata(root)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(invalid("volume root must be a real directory"));
    }
    Ok(fs::canonicalize(root)?)
}
/// # Errors
/// Returns an error when creating or validating the writable subPath fails.
fn writable_sub_path(root: &Path, sub_path: &str) -> Result<PathBuf> {
    let _ = real_root(root)?;
    let mut current = root.to_path_buf();
    let parts: Vec<_> = sub_path.split('/').collect();
    for (index, part) in parts.iter().enumerate() {
        current.push(part);
        ensure_writable_component(&current, index + 1 == parts.len())?;
    }
    Ok(current)
}
/// # Errors
/// Returns an error when a component cannot be inspected or created.
fn ensure_writable_component(path: &Path, last: bool) -> Result<()> {
    if path.try_exists()? {
        let meta = fs::symlink_metadata(path)?;
        existing_writable_component(&meta, last)
    } else {
        create_writable_dir(path)
    }
}
/// # Errors
/// Returns an error when the component is a symlink or a non-final non-directory.
fn existing_writable_component(meta: &fs::Metadata, last: bool) -> Result<()> {
    if meta.file_type().is_symlink() {
        return Err(invalid("subPath must not traverse symlinks"));
    }
    if last || meta.is_dir() {
        Ok(())
    } else {
        Err(invalid("subPath parent must be a directory"))
    }
}
/// # Errors
/// Returns an error when creating or chmodding the directory fails.
fn create_writable_dir(path: &Path) -> Result<()> {
    fs::create_dir(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o777))?;
    Ok(())
}
/// # Errors
/// Returns an error when the readonly target is missing or escapes the volume root.
fn readonly_sub_path(root: &Path, sub_path: &str) -> Result<PathBuf> {
    let root_canon = real_root(root)?;
    let mut probe = root.to_path_buf();
    for part in sub_path.split('/') {
        probe.push(part);
        let resolved = fs::canonicalize(&probe)?;
        if !resolved.starts_with(&root_canon) {
            return Err(invalid("subPath escapes volume root"));
        }
    }
    Ok(root.join(sub_path))
}
/// # Errors
/// Returns an error when the volume root or subPath cannot be resolved safely.
fn mount_host_path(m: &Value, root: PathBuf, writable: bool) -> Result<PathBuf> {
    let Some(sub_path) = mount_sub_path(m)? else {
        return Ok(root);
    };
    if writable {
        writable_sub_path(&root, sub_path)
    } else {
        readonly_sub_path(&root, sub_path)
    }
}
/// # Errors
fn build_mount(
    m: &Value,
    claims: &[ClaimVolume],
    empty_dirs: &[EmptyDir],
    ns: &str,
    pod_root: &Path,
) -> Result<Mount> {
    let name = pod::text(m, "name")?;
    let (root, writable, readonly) = volume_root(m, name, claims, empty_dirs, ns, pod_root);
    let host = mount_host_path(m, root, writable)?;
    Ok(Mount {
        container_path: pod::text(m, "mountPath")?.into(),
        host_path: path_to_str(&host)?,
        readonly,
        ..Default::default()
    })
}
/// # Errors
///
/// Returns an error if the synthesized ServiceAccount mount path is non-UTF-8.
fn maybe_add_service_account_mount(
    p: &Value,
    pod_root: &Path,
    mounts: &mut Vec<Mount>,
) -> Result<()> {
    let automount = p.pointer("/spec/automountServiceAccountToken") == Some(&Value::Bool(true));
    let already_mounted = mounts
        .iter()
        .any(|m| m.container_path == SERVICE_ACCOUNT_PATH);
    if automount && !already_mounted {
        mounts.push(Mount {
            container_path: SERVICE_ACCOUNT_PATH.into(),
            host_path: path_to_str(&pod_root.join("volumes").join(SERVICE_ACCOUNT_VOLUME))?,
            readonly: true,
            ..Default::default()
        });
    }
    Ok(())
}
pub fn mounts(p: &Value, c: &Value, pod_root: &Path) -> Result<Vec<Mount>> {
    let ns = pod::text(&p["metadata"], "namespace")?;
    let mut mounts = container_mounts(p, c, ns, pod_root)?;
    // Every container reaches the bound token, CA and namespace at the
    // documented path unless it already mounts something there.
    maybe_add_service_account_mount(p, pod_root, &mut mounts)?;
    Ok(mounts)
}

/// # Errors
/// Returns an error when volume specs or mount fields are invalid.
fn container_mounts(p: &Value, c: &Value, ns: &str, pod_root: &Path) -> Result<Vec<Mount>> {
    let claims = claim_volumes(p)?;
    let empty_dirs = emptydir::parse(p)?;
    array(c.get("volumeMounts").unwrap_or(&Value::Null))?
        .iter()
        .map(|m| build_mount(m, &claims, &empty_dirs, ns, pod_root))
        .collect()
}
/// # Errors
///
/// Returns an error if creating the missing directory fails.
fn create_dir_entry(path: &Path, create_all: bool) -> Result<()> {
    if create_all {
        fs::create_dir_all(path)?;
    } else {
        fs::create_dir(path)?;
    }
    Ok(())
}
/// # Errors
fn require_dir(meta: &fs::Metadata, err_msg: &'static str) -> Result<()> {
    if meta.is_dir() {
        Ok(())
    } else {
        Err(invalid(err_msg))
    }
}
/// # Errors
fn create_if_missing(path: &Path, err: std::io::Error, create_all: bool) -> Result<()> {
    if err.kind() == std::io::ErrorKind::NotFound {
        create_dir_entry(path, create_all)
    } else {
        Err(err.into())
    }
}
/// # Errors
fn ensure_dir_kind(path: &Path, create_all: bool, err_msg: &'static str) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => require_dir(&meta, err_msg),
        Err(err) => create_if_missing(path, err, create_all),
    }
}
/// A claim directory is shared by every Pod on the node: 0777 like the upstream
/// local-path helper, and never a symlink this process did not just create.
/// # Errors
fn real_directory_private(path: &Path) -> Result<()> {
    ensure_dir_kind(path, true, "claim directory is not a real directory")?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o777))?;
    Ok(())
}
/// # Errors
fn real_directory(path: &Path, permissions: u32) -> Result<()> {
    ensure_dir_kind(path, false, "projection directory is not a real directory")?;
    fs::set_permissions(path, fs::Permissions::from_mode(permissions))?;
    Ok(())
}
fn generation(name: &str) -> bool {
    name.strip_prefix(GENERATION)
        .is_some_and(|s| s.len() >= 6 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
}
fn current(dir: &Path) -> Result<Option<PathBuf>> {
    match fs::read_link(dir.join("..data")) {
        Ok(target) if target.to_str().is_some_and(generation) => {
            let path = dir.join(target);
            if !fs::symlink_metadata(&path)?.is_dir() {
                return Err(invalid("invalid projected generation"));
            }
            Ok(Some(path))
        }
        Ok(_) => Err(invalid("invalid projection link")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}
/// # Errors
///
/// Returns an error if opening, reading, or sizing a projected file fails.
/// # Errors
///
/// Returns an error if opening or reading the projected file exceeds the remaining budget.
/// # Errors
///
/// Returns an error if the file count or size exceeds the remaining budget.
fn check_file_budget(meta_len: u64, file_count: usize, remaining: usize) -> Result<()> {
    if meta_len > remaining as u64 || file_count >= 1024 {
        return Err(invalid("oversized projection tree"));
    }
    Ok(())
}
/// # Errors
///
/// Returns an error if reading exceeds the remaining byte budget.
fn read_bounded_bytes(file: &mut fs::File, remaining: &mut usize) -> Result<Vec<u8>> {
    let mut bytes = vec![];
    file.take(*remaining as u64 + 1).read_to_end(&mut bytes)?;
    *remaining = remaining
        .checked_sub(bytes.len())
        .ok_or_else(|| invalid("oversized projection tree"))?;
    Ok(bytes)
}
/// # Errors
fn open_projected_bytes(path: &Path, file_count: usize, remaining: &mut usize) -> Result<File> {
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let meta = file.metadata()?;
    check_file_budget(meta.len(), file_count, *remaining)?;
    let bytes = read_bounded_bytes(&mut file, remaining)?;
    Ok(File {
        bytes,
        mode: meta.permissions().mode() & 0o777,
    })
}
/// # Errors
fn read_projected_file(
    root: &Path,
    path: &Path,
    out: &mut Payload,
    remaining: &mut usize,
) -> Result<()> {
    let file = open_projected_bytes(path, out.len(), remaining)?;
    let name = path
        .strip_prefix(root)
        .ok()
        .and_then(Path::to_str)
        .ok_or_else(|| invalid("invalid projection tree path"))?;
    out.insert(name.into(), file);
    Ok(())
}
/// # Errors
///
/// Returns an error if an entry is unexpected or exceeds tree traversal budgets.
fn read_tree_entry(
    root: &Path,
    entry: &fs::DirEntry,
    out: &mut Payload,
    remaining: &mut usize,
) -> Result<()> {
    let kind = entry.file_type()?;
    let path = entry.path();
    if kind.is_dir() {
        // Every directory consumes budget too, preventing unbounded traversal.
        *remaining = remaining
            .checked_sub(1)
            .ok_or_else(|| invalid("oversized projection tree"))?;
        read_tree(root, &path, out, remaining)
    } else if kind.is_file() {
        read_projected_file(root, &path, out, remaining)
    } else {
        Err(invalid("unexpected object in projection generation"))
    }
}
fn read_tree(root: &Path, dir: &Path, out: &mut Payload, remaining: &mut usize) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        read_tree_entry(root, &entry?, out, remaining)?;
    }
    Ok(())
}
fn ensure_link(dir: &Path, name: &str, target: &Path) -> Result<()> {
    let path = dir.join(name);
    match fs::read_link(&path) {
        Ok(existing) if existing == target => Ok(()),
        Ok(_) => Err(invalid("unexpected projection link target")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            symlink(target, path)?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}
/// # Errors
///
/// Returns an error if the active generation cannot be read.
fn projection_changed(dir: &Path, files: &Payload) -> Result<bool> {
    let Some(old) = current(dir)? else {
        return Ok(true);
    };
    let mut previous = Payload::new();
    let mut budget = TREE_BUDGET;
    read_tree(&old, &old, &mut previous, &mut budget)?;
    Ok(previous != *files)
}
/// # Errors
///
/// Returns an error if any parent directory fails creation or is not a real directory.
///
/// # Panics
///
/// Panics if `path` is not located beneath `root`.
fn ensure_parent_dirs(root: &Path, path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| invalid("missing projection parent"))?;
    let mut next = root.to_path_buf();
    for part in parent
        .strip_prefix(root)
        .expect("local parent")
        .components()
    {
        next.push(part);
        real_directory(&next, 0o755)?;
    }
    Ok(())
}
/// # Errors
///
/// Returns an error if parent directories or the projected file cannot be written.
fn write_projected_file(root: &Path, name: &str, value: &File) -> Result<()> {
    let path = root.join(name);
    ensure_parent_dirs(root, &path)?;
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    file.write_all(&value.bytes)?;
    file.set_permissions(fs::Permissions::from_mode(value.mode))?;
    Ok(())
}
/// # Errors
///
/// Returns an error if creating the generation directory or writing files fails.
fn stage_generation(dir: &Path, files: &Payload) -> Result<PathBuf> {
    let temp = tempfile::Builder::new()
        .prefix(GENERATION)
        .tempdir_in(dir)?;
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o755))?;
    for (name, value) in files {
        write_projected_file(temp.path(), name, value)?;
    }
    // Payload is complete before publication. A crash before/after rename
    // leaves either the previous generation or the new one usable.
    Ok(temp.keep())
}
/// # Errors
///
/// Returns an error if `..data_tmp` exists as a non-symlink or cannot be removed.
fn remove_pending_link(dir: &Path) -> Result<()> {
    let pending = dir.join("..data_tmp");
    if fs::symlink_metadata(&pending).is_ok() {
        if !fs::symlink_metadata(&pending)?.file_type().is_symlink() {
            return Err(invalid("invalid pending projection link"));
        }
        fs::remove_file(pending)?;
    }
    Ok(())
}
/// # Errors
///
/// Returns an error if symlinking or atomically renaming `..data_tmp` fails.
///
/// # Panics
///
/// Panics if `next` has no terminal file name component.
fn publish_generation(dir: &Path, next: &Path) -> Result<()> {
    let target = Path::new(next.file_name().expect("temporary generation"));
    remove_pending_link(dir)?;
    let pending = dir.join("..data_tmp");
    symlink(target, &pending)?;
    fs::rename(&pending, dir.join("..data"))?;
    Ok(())
}
/// # Errors
///
/// Returns an error if any user-facing symlink cannot be verified or created.
///
/// # Panics
///
/// Panics if a projected key produces no leading path segment.
fn reconcile_links<'a>(dir: &Path, files: &'a Payload) -> Result<BTreeSet<&'a str>> {
    let top: BTreeSet<&'a str> = files
        .keys()
        .map(|p| p.split('/').next().expect("file path"))
        .collect();
    for name in &top {
        ensure_link(dir, name, &Path::new("..data").join(name))?;
    }
    Ok(top)
}
/// # Errors
///
/// Returns an error if the stale generation entry is not a directory or removal fails.
fn prune_stale_generation(entry: &fs::DirEntry) -> Result<()> {
    if !entry.file_type()?.is_dir() {
        return Err(invalid("invalid stale generation"));
    }
    fs::remove_dir_all(entry.path())?;
    Ok(())
}
/// # Errors
///
/// Returns an error if the stale projection link is not a symlink or removal fails.
fn prune_stale_link(entry: &fs::DirEntry) -> Result<()> {
    if !entry.file_type()?.is_symlink() {
        return Err(invalid("invalid stale projection link"));
    }
    fs::remove_file(entry.path())?;
    Ok(())
}
/// # Errors
///
/// Returns an error if a stale generation or symlink has an unexpected file type.
/// # Errors
///
/// Returns an error if a stale generation or projection link has an unexpected type.
fn prune_named_entry(
    entry: &fs::DirEntry,
    name: &str,
    active: &Path,
    top: &BTreeSet<&str>,
) -> Result<()> {
    if generation(name) && entry.path() != active {
        return prune_stale_generation(entry);
    }
    if !name.starts_with("..") && !top.contains(name) {
        return prune_stale_link(entry);
    }
    Ok(())
}
/// # Errors
fn prune_one_entry(entry: &fs::DirEntry, active: &Path, top: &BTreeSet<&str>) -> Result<()> {
    let name = entry.file_name();
    let name = name
        .to_str()
        .ok_or_else(|| invalid("invalid projection entry"))?;
    prune_named_entry(entry, name, active, top)
}
/// # Errors
///
/// Returns an error if listing the directory or removing stale entries fails.
fn prune_stale_entries(dir: &Path, active: &Path, top: &BTreeSet<&str>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        prune_one_entry(&entry?, active, top)?;
    }
    Ok(())
}
/// # Errors
fn project(dir: &Path, files: &Payload) -> Result<()> {
    if projection_changed(dir, files)? {
        let next = stage_generation(dir, files)?;
        publish_generation(dir, &next)?;
    }
    let top = reconcile_links(dir, files)?;
    let active = current(dir)?.ok_or_else(|| invalid("missing projection generation"))?;
    remove_pending_link(dir)?;
    prune_stale_entries(dir, &active, &top)
}

#[cfg(any(target_os = "linux", test))]
fn escape_mount_path(target: &str) -> String {
    // mountinfo escapes spaces, tabs, newlines and backslashes in mount paths.
    target
        .replace('\\', "\\134")
        .replace(' ', "\\040")
        .replace('\t', "\\011")
        .replace('\n', "\\012")
}
#[cfg(any(target_os = "linux", test))]
fn has_mount_opt(opts: &str, flag: &str) -> bool {
    opts.split(',').any(|s| s == flag)
}
#[cfg(any(target_os = "linux", test))]
fn is_valid_projection_mount(before: &[&str], after: &str) -> bool {
    let mut tail = after.split_whitespace();
    let source = (tail.next(), tail.next());
    let fs_opts = tail.next().unwrap_or("");
    let mnt_opts = before.get(5).copied().unwrap_or("");
    source == (Some("tmpfs"), Some("h3s-projections"))
        && has_mount_opt(mnt_opts, "nosuid")
        && has_mount_opt(mnt_opts, "nodev")
        && has_mount_opt(fs_opts, "noswap")
}
#[cfg(any(target_os = "linux", test))]
/// # Errors
///
/// Returns an error if the target is mounted without private noswap tmpfs options.
fn parse_mountinfo_target(mountinfo: &str, target: &str) -> Result<bool> {
    let escaped = escape_mount_path(target);
    for line in mountinfo.lines() {
        let Some((before, after)) = line.split_once(" - ") else {
            continue;
        };
        let fields: Vec<_> = before.split_whitespace().collect();
        if fields.get(4) == Some(&escaped.as_str()) {
            return if is_valid_projection_mount(&fields, after) {
                Ok(true)
            } else {
                Err(invalid("projection root requires a private noswap tmpfs"))
            };
        }
    }
    Ok(false)
}
#[cfg(target_os = "linux")]
/// # Errors
///
/// Returns an error if the root path is non-UTF-8, mountinfo cannot be read, or
/// the existing mount lacks private noswap tmpfs options.
fn mounted(root: &Path) -> Result<bool> {
    let target = root
        .to_str()
        .ok_or_else(|| invalid("non UTF-8 volume root"))?;
    parse_mountinfo_target(&fs::read_to_string("/proc/self/mountinfo")?, target)
}
#[cfg(any(target_os = "linux", test))]
/// # Errors
///
/// Returns an error if the mount target cannot be read or already contains files.
fn check_mount_target_empty(root: &Path) -> Result<()> {
    if fs::read_dir(root)?.next().is_some() {
        return Err(invalid("refusing to mount over existing projection files"));
    }
    Ok(())
}
#[cfg(target_os = "linux")]
fn ensure_mount_root_ready(root: &Path) -> Result<bool> {
    private::directory(root)?;
    if mounted(root)? {
        return Ok(true);
    }
    check_mount_target_empty(root).map(|()| false)
}
#[cfg(target_os = "linux")]
fn verify_mounted(root: &Path) -> Result<()> {
    if !mounted(root)? {
        return Err(invalid("projection tmpfs verification failed"));
    }
    Ok(())
}
#[cfg(target_os = "linux")]
fn mount_tmpfs(root: &Path) -> Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let target = CString::new(root.as_os_str().as_bytes()).map_err(std::io::Error::other)?;
    // SAFETY: NUL-terminated strings remain live for mount; target is an
    // agent-owned real directory, not a Pod-controlled host path.
    let result = unsafe {
        libc::mount(
            c"h3s-projections".as_ptr(),
            target.as_ptr(),
            c"tmpfs".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            c"size=40m,nr_inodes=65536,mode=0700,noswap".as_ptr().cast(),
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}
#[cfg(target_os = "linux")]
fn ram_mount(root: &Path) -> Result<()> {
    if ensure_mount_root_ready(root)? {
        return Ok(());
    }
    mount_tmpfs(root)?;
    verify_mounted(root)
}
#[cfg(not(target_os = "linux"))]
fn ram_mount(_root: &Path) -> Result<()> {
    Err(invalid("runtime volume mounts require Linux"))
}
#[cfg(target_os = "linux")]
fn unmount_tmpfs(root: &Path) -> Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let target = CString::new(root.as_os_str().as_bytes()).map_err(std::io::Error::other)?;
    // SAFETY: verified agent-owned tmpfs, with a live NUL-terminated path.
    if unsafe { libc::umount2(target.as_ptr(), 0) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}
/// # Errors
fn cleanup_volumes_dir(root: &Path) -> Result<()> {
    private::directory(root)?;
    #[cfg(target_os = "linux")]
    if mounted(root)? {
        unmount_tmpfs(root)?;
    }
    Ok(())
}
/// Called only after the complete assigned-Pod snapshot and CRI cleanup prove
/// the UID no longer has an owned sandbox. Busy mounts fail; never lazy-unmount.
/// # Errors
pub fn cleanup(pod_root: &Path) -> Result<()> {
    emptydir::cleanup(pod_root)?;
    let root = pod_root.join("volumes");
    if !root.try_exists()? {
        return Ok(());
    }
    cleanup_volumes_dir(&root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn field_ctx(ns: &str) -> FieldContext<'_> {
        FieldContext::new(ns, "worker", "10.0.0.10", "192.0.2.2")
    }
    fn fixture() -> Value {
        json!({"metadata":{"name":"web","namespace":"team-a","uid":"3e17c2c0-49e2-4f2b-a917-89da3f986647"},"spec":{"volumes":[
            {"name":"config","configMap":{"name":"settings","defaultMode":292,"items":[{"key":"mode","path":"nested/mode","mode":256}]}},
            {"name":"secret","secret":{"secretName":"credentials"}}
        ],"containers":[{"volumeMounts":[{"name":"config","mountPath":"/etc/project/config"},{"name":"secret","mountPath":"/etc/project/secret","readOnly":false}]}]}})
    }
    fn files(values: &[(&str, &[u8], u32)]) -> Payload {
        values
            .iter()
            .map(|(name, bytes, mode)| {
                (
                    (*name).into(),
                    File {
                        bytes: bytes.to_vec(),
                        mode: *mode,
                    },
                )
            })
            .collect()
    }
    #[test]
    fn admitted_volumes_become_private_readonly_cri_mounts() {
        let p = fixture();
        let mounts = mounts(&p, &p["spec"]["containers"][0], Path::new("/private/uid")).unwrap();
        assert_eq!(mounts[0].host_path, "/private/uid/volumes/config");
        assert_eq!(mounts[0].container_path, "/etc/project/config");
        assert!(mounts.iter().all(|m| m.readonly));
        let parsed = sources(&p).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(
            (parsed[0].kind, parsed[0].object, parsed[0].mode),
            ("configmaps", "settings", 292)
        );
        assert_eq!(
            (parsed[1].kind, parsed[1].object, parsed[1].mode),
            ("secrets", "credentials", 0o644)
        );
    }
    /// KP-22: a bound claim mounts the node-local directory the API's
    /// provisioner published, read-write unless the Pod says otherwise.
    #[test]
    fn bound_claims_mount_the_provisioned_directory_not_a_projection() {
        let mut p = fixture();
        p["spec"]["volumes"] = json!([
            {"name":"data","persistentVolumeClaim":{"claimName":"web-data"}},
            {"name":"config","configMap":{"name":"settings"}}
        ]);
        p["spec"]["containers"][0]["volumeMounts"] = json!([
            {"name":"data","mountPath":"/var/data"},
            {"name":"data","mountPath":"/var/ro","readOnly":true},
            {"name":"config","mountPath":"/etc/project/config"}
        ]);
        assert_eq!(sources(&p).unwrap().len(), 1);
        let cri = mounts(&p, &p["spec"]["containers"][0], Path::new("/private/uid")).unwrap();
        assert_eq!(
            cri[0].host_path,
            "/var/lib/hedronetes/local-path/team-a_web-data"
        );
        assert!(!cri[0].readonly);
        assert!(cri[1].readonly);
        assert_eq!(cri[2].host_path, "/private/uid/volumes/config");
        p["spec"]["volumes"][0]["persistentVolumeClaim"]["subPath"] = json!("nested");
        assert_eq!(
            mounts(&p, &p["spec"]["containers"][0], Path::new("/private/uid")).unwrap()[0]
                .host_path,
            "/var/lib/hedronetes/local-path/team-a_web-data/nested"
        );
    }
    #[test]
    fn item_selection_optional_keys_binary_bytes_and_limits() {
        let mut p = fixture();
        let data = BTreeMap::from([
            ("mode".into(), vec![0, 255, 10]),
            ("unused".into(), b"omit".to_vec()),
        ]);
        let s = sources(&p).unwrap();
        let selected = payload(&s[0], data.clone()).unwrap();
        assert_eq!(selected.len(), 1);
        assert_eq!(selected["nested/mode"].bytes, [0, 255, 10]);
        assert_eq!(selected["nested/mode"].mode, 0o400);
        assert!(payload(&s[0], BTreeMap::new()).is_err());
        p["spec"]["volumes"][0]["configMap"]["optional"] = json!(true);
        assert!(payload(&sources(&p).unwrap()[0], BTreeMap::new())
            .unwrap()
            .is_empty());
        p["spec"]["volumes"][0]["configMap"]["items"] = json!([]);
        let all = payload(&sources(&p).unwrap()[0], data).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all["mode"].mode, 0o444);
        assert!(payload(
            &sources(&p).unwrap()[0],
            BTreeMap::from([("mode".into(), vec![0; LIMIT + 1])])
        )
        .is_err());
        assert!(payload(
            &sources(&p).unwrap()[0],
            BTreeMap::from([("../escape".into(), vec![])])
        )
        .is_err());
    }
    #[test]
    fn atomic_projection_updates_removes_and_recovers_without_restart_state() {
        let root = tempfile::tempdir().unwrap();
        let first = files(&[
            ("nested/value", b"first\0binary", 0o444),
            ("remove", b"old", 0o644),
        ]);
        project(root.path(), &first).unwrap();
        let old = current(root.path()).unwrap().unwrap();
        let mut held = fs::File::open(root.path().join("nested/value")).unwrap();
        assert_eq!(
            fs::metadata(root.path().join("nested/value"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o444
        );
        project(root.path(), &first).unwrap();
        assert_eq!(
            current(root.path()).unwrap().unwrap(),
            old,
            "unchanged restart must preserve generation"
        );
        let second = files(&[
            ("nested/value", b"second", 0o440),
            ("added/bytes", &[0, 255, 1], 0o444),
        ]);
        project(root.path(), &second).unwrap();
        assert_ne!(current(root.path()).unwrap().unwrap(), old);
        assert!(!old.exists());
        assert!(!root.path().join("remove").try_exists().unwrap());
        assert_eq!(
            fs::read(root.path().join("nested/value")).unwrap(),
            b"second"
        );
        assert_eq!(
            fs::read(root.path().join("added/bytes")).unwrap(),
            [0, 255, 1]
        );
        let mut bytes = vec![];
        held.read_to_end(&mut bytes).unwrap();
        assert_eq!(
            bytes, b"first\0binary",
            "already-open file retains old inode"
        );
        fs::remove_file(root.path().join("added")).unwrap();
        let stale = tempfile::Builder::new()
            .prefix(GENERATION)
            .tempdir_in(root.path())
            .unwrap()
            .keep();
        symlink(stale.file_name().unwrap(), root.path().join("..data_tmp")).unwrap();
        project(root.path(), &second).unwrap();
        assert_eq!(
            fs::read(root.path().join("added/bytes")).unwrap(),
            [0, 255, 1]
        );
        assert!(!stale.exists());
        assert!(fs::symlink_metadata(root.path().join("..data_tmp")).is_err());
        project(root.path(), &Payload::new()).unwrap();
        assert!(!root.path().join("nested").exists());
        assert!(!root.path().join("added").exists());
    }
    #[test]
    fn projection_never_follows_an_injected_host_symlink() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("keep");
        fs::write(&target, b"untouched").unwrap();
        symlink(outside.path(), root.path().join("..data")).unwrap();
        assert!(project(root.path(), &files(&[("keep", b"replace", 0o644)])).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"untouched");
        fs::remove_file(root.path().join("..data")).unwrap();
        project(root.path(), &files(&[("keep", b"local", 0o644)])).unwrap();
        let active = current(root.path()).unwrap().unwrap();
        fs::remove_file(active.join("keep")).unwrap();
        symlink(&target, active.join("keep")).unwrap();
        assert!(project(root.path(), &files(&[("keep", b"replace", 0o644)])).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"untouched");
    }
    #[test]
    /// # Panics
    fn optional_projection_flag_matches_only_true() {
        assert!(optional_field(&json!({"optional":true})));
        assert!(!optional_field(&json!({"optional":false})));
        assert!(!optional_field(&json!({})));
    }
    #[tokio::test]
    /// # Panics
    async fn prepare_and_projected_files_reject_invalid_sources() {
        let dir = tempfile::tempdir().unwrap();
        let client = reqwest::Client::builder().build().unwrap();
        let agent = crate::test_agent(dir.path(), None, client).unwrap();
        let pod = json!({"metadata":{"name":"p","namespace":"default","uid":"u"},"spec":{}});
        let volume = json!({"projected":{"sources":[{"unsupported":{}}]}});
        assert!(projected_files(
            &agent,
            &pod,
            &volume,
            inputs::InputScope::new("scope", "uid"),
            &field_ctx("default")
        )
        .await
        .is_err());
        let bad = json!({"metadata":{"name":"p","namespace":"default","uid":"u"},"spec":{"volumes":[{"name":"x","configMap":{}}]}});
        assert!(prepare(
            &agent,
            &bad,
            &dir.path().join("pod"),
            "10.0.0.10",
            "192.0.2.2"
        )
        .await
        .is_err());
        let empty = json!({"metadata":{"name":"p","namespace":"default","uid":"u"},"spec":{}});
        prepare(
            &agent,
            &empty,
            &dir.path().join("empty"),
            "10.0.0.10",
            "192.0.2.2",
        )
        .await
        .unwrap();
    }
    /// # Panics
    #[test]
    fn mountinfo_parser_validates_escaped_tmpfs_entries() {
        let escaped = escape_mount_path("/tmp/a b\tc\nd\\e");
        assert_eq!(escaped, "/tmp/a\\040b\\011c\\012d\\134e");
        let good = "1 2 0:3 / /tmp/a\\040b rw,nosuid,nodev - tmpfs h3s-projections rw,noswap";
        assert!(parse_mountinfo_target(good, "/tmp/a b").unwrap());
        assert!(!parse_mountinfo_target(good, "/tmp/other").unwrap());
        let bad_fs = "1 2 0:3 / /tmp/p rw,nosuid,nodev - ext4 /dev/sda1 rw";
        assert!(parse_mountinfo_target(bad_fs, "/tmp/p").is_err());
        let bad_opts = "1 2 0:3 / /tmp/p rw,nosuid - tmpfs h3s-projections rw,noswap";
        assert!(parse_mountinfo_target(bad_opts, "/tmp/p").is_err());
        let no_swap = "1 2 0:3 / /tmp/p rw,nosuid,nodev - tmpfs h3s-projections rw";
        assert!(parse_mountinfo_target(no_swap, "/tmp/p").is_err());
        assert!(!parse_mountinfo_target("malformed line", "/tmp/p").unwrap());
    }
    /// # Panics
    #[test]
    fn mount_target_empty_and_cleanup_handle_non_mounted_dirs() {
        let dir = tempfile::tempdir().unwrap();
        check_mount_target_empty(dir.path()).unwrap();
        fs::write(dir.path().join("stale"), b"x").unwrap();
        assert!(check_mount_target_empty(dir.path()).is_err());
        let pod = tempfile::tempdir().unwrap();
        cleanup(pod.path()).unwrap();
        let vols = pod.path().join("volumes");
        private::directory(&vols).unwrap();
        cleanup(pod.path()).unwrap();
        let bad_pod = tempfile::tempdir().unwrap();
        fs::write(bad_pod.path().join("volumes"), b"not-a-dir").unwrap();
        assert!(cleanup(bad_pod.path()).is_err());
        #[cfg(not(target_os = "linux"))]
        assert!(ram_mount(&vols).is_err());
    }
    /// # Panics
    #[test]
    fn stale_and_account_payload_helpers_cover_boundaries() {
        let dir = tempfile::tempdir().unwrap();
        assert!(stale(&dir.path().join("missing")));
        let tok = dir.path().join("token");
        fs::write(&tok, b"abc").unwrap();
        assert!(!stale(&tok));
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        assert!(is_expired(old, TOKEN_REFRESH));
        let future = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        assert!(is_expired(future, TOKEN_REFRESH));
        assert!(read_fresh_token(dir.path()).unwrap().is_none());
        let acct = build_account_payload(b"tok".to_vec(), "ca", "ns");
        assert_eq!(
            acct.get("token").map(|f| f.bytes.as_slice()),
            Some(b"tok".as_slice())
        );
        assert_eq!(
            acct.get("ca.crt").map(|f| f.bytes.as_slice()),
            Some(b"ca".as_slice())
        );
        assert_eq!(
            acct.get("namespace").map(|f| f.bytes.as_slice()),
            Some(b"ns".as_slice())
        );
    }
    /// # Panics
    #[test]
    fn real_directory_private_creates_and_rejects_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("a/b");
        real_directory_private(&nested).unwrap();
        assert_eq!(
            fs::metadata(&nested).unwrap().permissions().mode() & 0o777,
            0o777
        );
        let link = dir.path().join("sym");
        symlink(&nested, &link).unwrap();
        assert!(real_directory_private(&link).is_err());
        let file = dir.path().join("file");
        fs::write(&file, b"x").unwrap();
        assert!(real_directory(&file, 0o755).is_err());
    }
    /// # Panics
    #[test]
    fn write_projection_and_account_mount_helpers_work() {
        let dir = tempfile::tempdir().unwrap();
        let acct = files(&[("token", b"t", 0o644)]);
        let items = vec![ItemRef {
            name: "cfg".into(),
            files: files(&[("k", b"v", 0o644)]),
        }];
        write_all_projections(dir.path(), &items, Some(&acct)).unwrap();
        assert_eq!(fs::read(dir.path().join("cfg/k")).unwrap(), b"v");
        assert_eq!(
            fs::read(dir.path().join(SERVICE_ACCOUNT_VOLUME).join("token")).unwrap(),
            b"t"
        );
        let pod = json!({
            "metadata": {"name":"w","namespace":"ns","uid":"u"},
            "spec": {"automountServiceAccountToken": true, "volumes": [], "containers": [{"volumeMounts": []}]}
        });
        let c = pod.pointer("/spec/containers/0").unwrap();
        let ms = mounts(&pod, c, dir.path()).unwrap();
        let expected_host = dir.path().join("volumes").join(SERVICE_ACCOUNT_VOLUME);
        assert_eq!(
            ms.first()
                .map(|m| (m.container_path.as_str(), m.host_path.as_str(), m.readonly)),
            Some((SERVICE_ACCOUNT_PATH, expected_host.to_str().unwrap(), true))
        );
        let dup = json!({
            "metadata": {"name":"w","namespace":"ns","uid":"u"},
            "spec": {"automountServiceAccountToken": true, "volumes": [], "containers": [
                {"volumeMounts": [{"name":"custom","mountPath": SERVICE_ACCOUNT_PATH}]}
            ]}
        });
        let dup_c = dup.pointer("/spec/containers/0").unwrap();
        assert_eq!(mounts(&dup, dup_c, dir.path()).unwrap().len(), 1);
    }
    /// # Panics
    #[test]
    fn read_fresh_token_and_prune_errors_behave() {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
        let dir = tempfile::tempdir().unwrap();
        project(dir.path(), &files(&[("token", b"live", 0o644)])).unwrap();
        assert_eq!(
            read_fresh_token(dir.path()).unwrap(),
            Some(b"live".to_vec())
        );
        let bad = Path::new(OsStr::from_bytes(b"\xff"));
        assert!(path_to_str(bad).is_err());
        let bad_gen = dir.path().join(format!("{GENERATION}123456"));
        fs::write(&bad_gen, b"not-dir").unwrap();
        let bad_link = dir.path().join("stale_file");
        fs::write(&bad_link, b"not-link").unwrap();
        assert!(project(dir.path(), &files(&[("token", b"live", 0o644)])).is_err());
        fs::remove_file(&bad_gen).unwrap();
        assert!(project(dir.path(), &files(&[("token", b"live", 0o644)])).is_err());
    }
    async fn mock_api_reply(stream: &mut tokio::net::TcpStream) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).await.unwrap_or(0);
        let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
        let path = req.split_whitespace().nth(1).unwrap_or("");
        let (status, body) = if path.contains("/missing-") {
            (
                "404 Not Found",
                r#"{"apiVersion":"v1","kind":"Status","message":"not found"}"#,
            )
        } else {
            let body = match path {
                p if p.contains("/configmaps/") => r#"{"data":{"k":"v"}}"#,
                p if p.contains("/secrets/") => r#"{"data":{"s":"c2VjcmV0"}}"#,
                p if p.ends_with("/token") => r#"{"status":{"token":"tok-1"}}"#,
                p if p.contains("/persistentvolumeclaims/") => r#"{"spec":{"volumeName":"pv1"}}"#,
                p if p.contains("/persistentvolumes/pv1") => {
                    r#"{"spec":{"local":{"path":"/var/lib/hedronetes/local-path/ns_bad"}}}"#
                }
                _ => r#"{"data":{}}"#,
            };
            ("200 OK", body)
        };
        let resp = format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        drop(stream.write_all(resp.as_bytes()).await);
    }
    /// # Panics
    /// Panics when the mock API listener or test agent cannot start.
    async fn mock_agent() -> (tempfile::TempDir, Agent) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                mock_api_reply(&mut stream).await;
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let client = reqwest::Client::builder().build().unwrap();
        let url = format!("http://{addr}");
        let agent = crate::test_agent(dir.path(), Some(&url), client).unwrap();
        (dir, agent)
    }
    /// # Panics
    #[test]
    fn pod_ns_and_scope_extracts_namespace_scope_and_uid() {
        let pod = serde_json::json!({
            "metadata": {"name": "w", "namespace": "ns", "uid": "u1"},
            "spec": {}
        });
        let (ns, scope, uid) = pod_ns_and_scope(&pod).expect("scope");
        assert_eq!(ns, "ns");
        assert_eq!(uid, "u1");
        assert_eq!(scope, inputs::input_scope(&pod).expect("expected scope"));
    }

    /// # Panics
    #[tokio::test]
    async fn prepare_fetches_sources_projected_account_and_rejects_bad_claim() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                mock_api_reply(&mut s).await;
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let client = reqwest::Client::builder().build().unwrap();
        let url = format!("http://{addr}");
        let agent = crate::test_agent(dir.path(), Some(&url), client).unwrap();
        let pod = json!({
            "metadata": {"name":"w","namespace":"ns","uid":"u1"},
            "spec": {
                "automountServiceAccountToken": true,
                "volumes": [
                    {"name":"cm","configMap":{"name":"c1"}},
                    {"name":"proj","projected":{"sources":[
                        {"serviceAccountToken":{"path":"tok"}},
                        {"configMap":{"name":"c1"}},
                        {"downwardAPI":{}}
                    ]}},
                    {"name":"data","persistentVolumeClaim":{"claimName":"bad"}}
                ]
            }
        });
        let spec = parse_prepare_spec(&pod).unwrap();
        let err = fetch_prepared(
            &agent,
            &pod,
            &dir.path().join("pod"),
            &spec,
            &field_ctx("ns"),
        )
        .await;
        assert!(err.is_ok());
        let data = err.unwrap();
        assert_eq!(data.prepared.len(), 2);
        let proj = data.prepared.get(1).expect("proj");
        assert_eq!(
            proj.files.get("k").map(|f| f.bytes.as_slice()),
            Some(b"v".as_slice())
        );
        let acct = data.account.as_ref().expect("account");
        assert_eq!(
            acct.get("token").map(|f| f.bytes.as_slice()),
            Some(b"tok-1".as_slice())
        );
        assert_eq!(data.claim_paths.len(), 1);
        assert!(
            fetch_account(&agent, &pod, &dir.path().join("pod"), "ns", false)
                .await
                .unwrap()
                .is_none()
        );
        let mismatch = ClaimVolume {
            name: "data".into(),
            claim: "other".into(),
            sub_path: None,
        };
        assert!(fetch_claims(
            &agent,
            &[mismatch],
            "ns",
            inputs::InputScope::new("s", "uid")
        )
        .await
        .is_err());
        let blocked = dir.path().join("blocked");
        fs::write(&blocked, b"x").expect("blocked file");
        let bad_data = PreparedPod {
            prepared: vec![],
            account: None,
            claim_paths: vec![blocked.join("claim")],
            empty_dirs: vec![],
        };
        assert!(run_materialize(dir.path().join("pod"), bad_data)
            .await
            .is_err());
        let empty = PreparedPod {
            prepared: vec![],
            account: None,
            claim_paths: vec![],
            empty_dirs: vec![],
        };
        let outcome = materialize_volumes(dir.path(), &empty);
        assert!(
            outcome.is_err() || cfg!(target_os = "linux"),
            "projection mount or platform result"
        );
        assert!(prepare(&agent, &pod, &dir.path().join("pod2"), "", "")
            .await
            .is_err());
        srv.abort();
    }
    /// # Panics
    #[test]
    fn payload_and_file_count_boundaries_hold() {
        let exact: Payload = (0..1024)
            .map(|i| {
                (
                    format!("f{i}"),
                    File {
                        bytes: vec![],
                        mode: 0o644,
                    },
                )
            })
            .collect();
        validate_payload(&exact).unwrap();
        let mut too_many = exact;
        too_many.insert(
            "extra".into(),
            File {
                bytes: vec![],
                mode: 0o644,
            },
        );
        assert!(validate_payload(&too_many).is_err());
        validate_payload(&files(&[("big", &vec![0u8; LIMIT], 0o644)])).unwrap();
        assert!(validate_payload(&files(&[("big", &vec![0u8; LIMIT + 1], 0o644)])).is_err());
    }
    /// # Panics
    #[test]
    fn file_budget_and_spec_empty_boundaries_hold() {
        assert_eq!(TREE_BUDGET, 1_114_112);
        check_file_budget(10, 1023, 10).unwrap();
        assert!(check_file_budget(11, 0, 10).is_err());
        assert!(check_file_budget(0, 1024, 10).is_err());
        let dir = tempfile::tempdir().unwrap();
        let fpath = dir.path().join("two");
        fs::write(&fpath, b"ab").unwrap();
        let mut f = fs::File::open(&fpath).unwrap();
        assert!(read_bounded_bytes(&mut f, &mut 1).is_err());
        let only_auto = PrepareSpec {
            sources: vec![],
            claims: vec![],
            empty_dirs: vec![],
            projections: false,
            automount: true,
        };
        assert!(!spec_is_empty(&only_auto));
        let only_claim = PrepareSpec {
            sources: vec![],
            claims: vec![ClaimVolume {
                name: "d".into(),
                claim: "c".into(),
                sub_path: None,
            }],
            empty_dirs: vec![],
            projections: false,
            automount: false,
        };
        assert!(!spec_is_empty(&only_claim));
        let only_projection = PrepareSpec {
            sources: vec![],
            claims: vec![],
            empty_dirs: vec![],
            projections: true,
            automount: false,
        };
        assert!(!spec_is_empty(&only_projection));
    }
    #[cfg(target_os = "linux")]
    /// # Panics
    #[test]
    fn linux_mount_helpers_handle_unmounted_and_missing_paths() {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
        let dir = tempfile::tempdir().unwrap();
        assert!(!mounted(dir.path()).unwrap());
        let bad = Path::new(OsStr::from_bytes(b"\xff"));
        assert!(mounted(bad).is_err());
        let missing = dir.path().join("missing");
        assert!(mount_tmpfs(&missing).is_err());
        assert!(unmount_tmpfs(&missing).is_err());
        let nonempty = dir.path().join("nonempty");
        private::directory(&nonempty).unwrap();
        fs::write(nonempty.join("file"), b"x").unwrap();
        assert!(ram_mount(&nonempty).is_err());
        assert!(ensure_mount_root_ready(&nonempty).is_err());
        assert!(!ensure_mount_root_ready(&dir.path().join("empty")).unwrap());
        assert!(verify_mounted(dir.path()).is_err());
        assert!(cleanup_volumes_dir(&nonempty.join("file")).is_err());
    }

    /// # Panics
    /// Panics when emptyDir CRI mounts are readonly by default or fetchable.
    #[test]
    fn empty_dir_mounts_are_writable_unless_read_only() {
        let p = json!({
            "metadata": {"name": "web", "namespace": "team-a", "uid": "u"},
            "spec": {
                "volumes": [
                    {"name": "scratch", "emptyDir": {}},
                    {"name": "config", "configMap": {"name": "settings"}}
                ],
                "containers": [{"volumeMounts": [
                    {"name": "scratch", "mountPath": "/scratch", "readOnly": false},
                    {"name": "scratch", "mountPath": "/scratch-ro", "readOnly": true},
                    {"name": "config", "mountPath": "/etc/config"}
                ]}]
            }
        });
        let parsed = sources(&p).expect("sources");
        assert_eq!(parsed.len(), 1, "emptyDir skipped by fetcher");
        assert_eq!(parsed.first().map(|s| s.name), Some("config"));
        let container = p.pointer("/spec/containers/0").expect("container");
        let cri = mounts(&p, container, Path::new("/private/uid")).expect("mounts");
        let got: Vec<_> = cri
            .iter()
            .map(|m| (m.host_path.as_str(), m.readonly))
            .collect();
        assert_eq!(
            got,
            vec![
                ("/private/uid/emptydir/scratch", false),
                ("/private/uid/emptydir/scratch", true),
                ("/private/uid/volumes/config", true)
            ],
            "emptyDir writable unless readOnly, projections readonly"
        );
    }

    fn subpath_pod(volume: &Value, sub_path: &str, read_only: bool) -> Value {
        let name = volume.get("name").and_then(Value::as_str).unwrap_or("vol");
        json!({
            "metadata": {"name": "web", "namespace": "team-a", "uid": "u1"},
            "spec": {
                "volumes": [volume],
                "containers": [{"volumeMounts": [{
                    "name": name,
                    "mountPath": "/mnt",
                    "subPath": sub_path,
                    "readOnly": read_only
                }]}]
            }
        })
    }

    /// # Panics
    /// Panics when mount subPath syntax validation accepts unsafe paths.
    #[test]
    fn mount_sub_path_rejects_invalid_syntax() {
        assert!(mount_sub_path(&json!({"subPath": "/etc/passwd"})).is_err());
        assert!(mount_sub_path(&json!({"subPath": "../escape"})).is_err());
        assert!(mount_sub_path(&json!({"subPath": "a/./b"})).is_err());
        assert!(mount_sub_path(&json!({"subPath": ""})).is_err());
        assert!(mount_sub_path(&json!({"subPath": "a\0b"})).is_err());
        assert!(mount_sub_path(&json!({"subPath": 5})).is_err());
        assert!(mount_sub_path(&json!({})).unwrap().is_none());
        assert!(mount_sub_path(&json!({"subPath": null})).unwrap().is_none());
        assert_eq!(
            mount_sub_path(&json!({"subPath": "nested/file"})).unwrap(),
            Some("nested/file")
        );
    }

    /// # Panics
    /// Panics when invalid subPaths reach volume mount generation.
    #[test]
    fn volume_mounts_reject_invalid_sub_paths() {
        let dir = tempfile::tempdir().expect("tempdir");
        let volume = json!({"name": "config", "configMap": {"name": "settings"}});
        for bad in ["/etc/passwd", "../escape", "a/../b", "a/./b"] {
            let pod = subpath_pod(&volume, bad, false);
            let c = pod.pointer("/spec/containers/0").expect("container");
            assert!(mounts(&pod, c, dir.path()).is_err(), "{bad}");
        }
    }

    /// # Panics
    /// Panics when projected subPaths do not follow generation links or readonly.
    #[test]
    fn projected_sub_paths_follow_generations_and_stay_readonly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cm = dir.path().join("volumes").join("config");
        fs::create_dir_all(&cm).expect("cm root");
        project(&cm, &files(&[("nested/value", b"cm-data", 0o444)])).expect("project cm");
        let sec = dir.path().join("volumes").join("secret");
        fs::create_dir_all(&sec).expect("secret root");
        project(&sec, &files(&[("token", b"token-data", 0o400)])).expect("project secret");
        let pod = json!({
            "metadata": {"name": "web", "namespace": "team-a", "uid": "u1"},
            "spec": {
                "volumes": [
                    {"name": "config", "configMap": {"name": "settings"}},
                    {"name": "secret", "secret": {"secretName": "creds"}}
                ],
                "containers": [{"volumeMounts": [
                    {"name": "config", "mountPath": "/cfg", "subPath": "nested/value"},
                    {"name": "secret", "mountPath": "/sec", "subPath": "token"}
                ]}]
            }
        });
        let c = pod.pointer("/spec/containers/0").expect("container");
        let ms = mounts(&pod, c, dir.path()).expect("mounts");
        let first = ms.first().expect("config mount");
        assert_eq!(first.host_path, cm.join("nested/value").to_str().unwrap());
        assert_eq!(fs::read(&first.host_path).expect("read cm"), b"cm-data");
        assert!(first.readonly);
        let second = ms.get(1).expect("secret mount");
        assert_eq!(second.host_path, sec.join("token").to_str().unwrap());
        assert_eq!(
            fs::read(&second.host_path).expect("read token"),
            b"token-data"
        );
        assert!(second.readonly);
    }

    /// # Panics
    /// Panics when projected subPaths accept missing files or escaping symlinks.
    #[test]
    fn projected_sub_paths_reject_missing_files_and_escape_links() {
        let dir = tempfile::tempdir().expect("tempdir");
        let outside = tempfile::tempdir().expect("outside");
        let cm = dir.path().join("volumes").join("config");
        fs::create_dir_all(&cm).expect("cm root");
        project(&cm, &files(&[("nested/value", b"ok", 0o444)])).expect("project");
        fs::write(outside.path().join("secret"), b"outside").expect("outside file");
        symlink(outside.path(), cm.join("escape")).expect("symlink escape");
        let volume = json!({"name": "config", "configMap": {"name": "settings"}});
        for sub in ["missing", "escape/secret", "nested/missing"] {
            let pod = subpath_pod(&volume, sub, false);
            let c = pod.pointer("/spec/containers/0").expect("container");
            assert!(mounts(&pod, c, dir.path()).is_err(), "{sub}");
        }
    }

    /// # Panics
    /// Panics when emptyDir subPaths are not created writable or follow symlinks.
    #[test]
    fn empty_dir_sub_path_creates_writable_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let volume = json!({"name": "scratch", "emptyDir": {}});
        let pod = subpath_pod(&volume, "cache/data", false);
        let dirs = emptydir::parse(&pod).expect("parse emptyDir");
        emptydir::stage(dir.path(), &dirs).expect("stage");
        let c = pod.pointer("/spec/containers/0").expect("container");
        let ms = mounts(&pod, c, dir.path()).expect("mounts");
        let mount = ms.first().expect("mount");
        let target = emptydir::host_path(dir.path(), "scratch").join("cache/data");
        assert_eq!(mount.host_path, target.to_str().unwrap());
        assert!(!mount.readonly);
        assert_eq!(
            fs::metadata(&target).expect("dir").permissions().mode() & 0o777,
            0o777
        );
        assert_eq!(
            fs::metadata(target.parent().expect("parent"))
                .expect("parent")
                .permissions()
                .mode()
                & 0o777,
            0o777
        );
    }

    /// # Panics
    /// Panics when emptyDir subPaths follow symlinks outside the Pod root.
    #[test]
    fn empty_dir_sub_path_rejects_symlink_escape() {
        let dir = tempfile::tempdir().expect("tempdir");
        let outside = tempfile::tempdir().expect("outside");
        let volume = json!({"name": "scratch", "emptyDir": {}});
        let pod = subpath_pod(&volume, "escape/child", false);
        let dirs = emptydir::parse(&pod).expect("parse emptyDir");
        emptydir::stage(dir.path(), &dirs).expect("stage");
        let root = emptydir::host_path(dir.path(), "scratch");
        symlink(outside.path(), root.join("escape")).expect("symlink");
        let c = pod.pointer("/spec/containers/0").expect("container");
        assert!(mounts(&pod, c, dir.path()).is_err());
        assert!(!outside.path().join("child").exists());
        symlink(outside.path(), root.join("final")).expect("final link");
        let mut link_pod = pod.clone();
        if let Some(slot) = link_pod.pointer_mut("/spec/containers/0/volumeMounts/0/subPath") {
            *slot = json!("final");
        }
        let c = link_pod.pointer("/spec/containers/0").expect("container");
        assert!(mounts(&link_pod, c, dir.path()).is_err());
    }

    /// # Panics
    /// Panics when PVC subPath creation misses modes or traverses symlinks.
    #[test]
    fn pvc_sub_path_creation_and_symlink_refusal() {
        let root = tempfile::tempdir().expect("root");
        let outside = tempfile::tempdir().expect("outside");
        let created = writable_sub_path(root.path(), "data/nested").expect("create");
        assert!(created.is_dir());
        assert_eq!(
            fs::metadata(&created).expect("dir").permissions().mode() & 0o777,
            0o777
        );
        assert_eq!(
            fs::metadata(root.path().join("data"))
                .expect("dir")
                .permissions()
                .mode()
                & 0o777,
            0o777
        );
        let file = root.path().join("file");
        fs::write(&file, b"x").expect("file");
        assert!(real_root(&file).is_err());
        assert!(writable_sub_path(root.path(), "file").is_ok());
        assert!(writable_sub_path(root.path(), "file/child").is_err());
        symlink(outside.path(), root.path().join("escape")).expect("symlink");
        assert!(writable_sub_path(root.path(), "escape/child").is_err());
        assert!(!outside.path().join("child").exists());
        symlink(outside.path(), root.path().join("final")).expect("final symlink");
        assert!(writable_sub_path(root.path(), "final").is_err());
        let link_parent = tempfile::tempdir().expect("link parent");
        let link_root = link_parent.path().join("root-link");
        symlink(root.path(), &link_root).expect("root symlink");
        assert!(writable_sub_path(&link_root, "x").is_err());
    }

    /// # Panics
    /// Panics when emptyDir staging or cleanup fails to materialize/remove paths.
    #[tokio::test]
    async fn empty_dir_prepare_and_cleanup_round_trip() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let pod_root = dir.path().join("pod");
        fs::create_dir(&pod_root).expect("pod root");
        let client = reqwest::Client::builder().build().expect("client");
        let agent = crate::test_agent(dir.path(), None, client).expect("agent");
        let pod = json!({
            "metadata": {"name": "p", "namespace": "default", "uid": "uid-1"},
            "spec": {"volumes": [{"name": "scratch", "emptyDir": {}}]}
        });
        prepare(&agent, &pod, &pod_root, "10.0.0.10", "192.0.2.2")
            .await
            .expect("prepare");
        let volume = pod_root.join("emptydir").join("scratch");
        assert_eq!(
            fs::metadata(&volume).expect("volume").permissions().mode() & 0o777,
            0o777,
            "writable volume"
        );
        fs::write(volume.join("file"), b"data").expect("write");
        cleanup(&pod_root).expect("cleanup");
        assert!(!pod_root.join("emptydir").exists(), "emptydir removed");
        assert!(!volume.exists(), "volume dir removed");
    }

    /// # Panics
    /// Panics when projected token helper parsing drifts.
    #[test]
    fn projected_token_helpers_extract_identity_and_options() {
        let pod = json!({
            "metadata": {"name": "pod-a", "uid": "uid-1"},
            "spec": {"serviceAccountName": "runner"}
        });
        assert_eq!(token_account(&pod), "runner");
        assert_eq!(token_account(&json!({"spec": {}})), "default");
        assert_eq!(
            token_account(&json!({"spec": {"serviceAccountName": ""}})),
            "default"
        );
        assert_eq!(token_subject(&pod).unwrap(), ("pod-a", "uid-1"));
        assert!(token_subject(&json!({"metadata": {}})).is_err());
        let token = json!({"path": "t", "audience": "aud", "expirationSeconds": 120});
        assert_eq!(optional_audience(&token).unwrap(), Some("aud"));
        assert_eq!(optional_audience(&json!({})).unwrap(), None);
        assert!(optional_audience(&json!({"audience": ""})).is_err());
        assert!(optional_audience(&json!({"audience": 7})).is_err());
        assert_eq!(optional_expiration(&token).unwrap(), Some(120));
        assert_eq!(optional_expiration(&json!({})).unwrap(), None);
        assert!(optional_expiration(&json!({"expirationSeconds": "bad"})).is_err());
        assert_eq!(token_options(&token).unwrap(), (Some("aud"), Some(120)));
        assert_eq!(token_options(&json!({})).unwrap(), (None, None));
    }

    /// # Panics
    /// Panics when a projected file is missing or its bytes/mode differ.
    fn assert_projected_file(files: &Payload, path: &str, bytes: &[u8], mode: u32) {
        let file = files.get(path).expect("projected file");
        assert_eq!((file.bytes.as_slice(), file.mode), (bytes, mode), "{path}");
    }
    fn standalone_downward_pod() -> Value {
        json!({
            "metadata": {
                "name": "p", "namespace": "default", "uid": "u",
                "labels": {"z": "last", "a": "first"},
                "annotations": {"b": "two", "a": "one"}
            },
            "spec": {
                "volumes": [{"name": "down", "downwardAPI": {
                    "defaultMode": 416,
                    "items": [
                        {"path": "labels", "fieldRef": {"fieldPath": "metadata.labels"}},
                        {"path": "annotations", "fieldRef": {"fieldPath": "metadata.annotations"}, "mode": 256},
                        {"path": "ip", "fieldRef": {"fieldPath": "status.podIP"}}
                    ]
                }}],
                "containers": [{"volumeMounts": [{"name": "down", "mountPath": "/down"}]}]
            }
        })
    }
    fn projected_fixture() -> Value {
        json!({
            "metadata": {
                "name": "p", "namespace": "default", "uid": "u",
                "labels": {"z": "last", "a": "first"},
                "annotations": {"b": "two", "a": "one"}
            },
            "spec": {
                "serviceAccountName": "runner",
                "volumes": [{"name": "proj", "projected": {
                    "defaultMode": 416,
                    "sources": [
                        {"configMap": {"name": "cm", "items": [
                            {"key": "k", "path": "cm/file", "mode": 256}
                        ]}},
                        {"secret": {"name": "sec", "items": [
                            {"key": "s", "path": "sec/file"}
                        ]}},
                        {"configMap": {"name": "missing-cm", "optional": true}},
                        {"secret": {"name": "missing-sec", "optional": true}},
                        {"downwardAPI": {"items": [
                            {"path": "down/labels", "fieldRef": {"fieldPath": "metadata.labels"}},
                            {"path": "down/annotations", "fieldRef": {"fieldPath": "metadata.annotations"}},
                            {"path": "down/name", "fieldRef": {"fieldPath": "metadata.name"}},
                            {"path": "down/ip", "fieldRef": {"fieldPath": "status.podIP"}, "mode": 384}
                        ]}},
                        {"serviceAccountToken": {"path": "token", "audience": "aud", "expirationSeconds": 120}}
                    ]
                }}],
                "containers": [{"volumeMounts": [{"name": "proj", "mountPath": "/proj"}]}]
            }
        })
    }

    /// # Panics
    /// Panics when projected sources merge incorrectly or lose modes/readonly.
    #[tokio::test]
    async fn projected_volume_merges_sources_modes_optional_and_readonly() {
        let (_dir, agent) = mock_agent().await;
        let pod = projected_fixture();
        let volume = pod.pointer("/spec/volumes/0").expect("volume");
        let files = projected_files(
            &agent,
            &pod,
            volume,
            inputs::InputScope::new("scope", "u"),
            &field_ctx("default"),
        )
        .await
        .expect("projected files");
        assert_eq!(files.len(), 7);
        assert_projected_file(&files, "cm/file", b"v", 0o400);
        assert_projected_file(&files, "sec/file", b"secret", 0o640);
        assert_projected_file(&files, "down/labels", b"a=\"first\"\nz=\"last\"\n", 0o640);
        assert_projected_file(&files, "down/annotations", b"a=\"one\"\nb=\"two\"\n", 0o640);
        assert_projected_file(&files, "down/name", b"p", 0o640);
        assert_projected_file(&files, "down/ip", b"10.0.0.10", 0o600);
        assert_projected_file(&files, "token", b"tok-1", 0o640);
        let c = pod.pointer("/spec/containers/0").expect("container");
        let ms = mounts(&pod, c, Path::new("/private/u")).expect("mounts");
        assert!(ms.first().expect("mount").readonly);
    }

    /// # Panics
    /// Panics when duplicate, conflicting, or traversal projected paths pass.
    #[tokio::test]
    async fn projected_rejects_duplicate_conflicts_and_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let client = reqwest::Client::builder().build().unwrap();
        let agent = crate::test_agent(dir.path(), None, client).unwrap();
        let pod = json!({"metadata":{"name":"p","namespace":"default","uid":"u"},"spec":{}});
        let scope = inputs::InputScope::new("scope", "u");
        let cases = [
            json!([
                {"downwardAPI":{"items":[{"path":"dup","fieldRef":{"fieldPath":"metadata.name"}}]}},
                {"downwardAPI":{"items":[{"path":"dup","fieldRef":{"fieldPath":"metadata.uid"}}]}}
            ]),
            json!([
                {"downwardAPI":{"items":[{"path":"a","fieldRef":{"fieldPath":"metadata.name"}}]}},
                {"downwardAPI":{"items":[{"path":"a/b","fieldRef":{"fieldPath":"metadata.uid"}}]}}
            ]),
            json!([
                {"downwardAPI":{"items":[{"path":"../escape","fieldRef":{"fieldPath":"metadata.name"}}]}}
            ]),
            json!([{}]),
            json!([
                {"configMap":{"name":"cm"},"secret":{"name":"sec"}}
            ]),
            json!([{"downwardAPI":{"items":[]},"bogus":true}]),
        ];
        for sources in cases {
            let volume = json!({"projected":{"sources":sources}});
            assert!(
                projected_files(&agent, &pod, &volume, scope, &field_ctx("default"))
                    .await
                    .is_err()
            );
        }
    }

    /// # Panics
    /// Panics when standalone downwardAPI rendering, modes, or mount readonly drift.
    #[test]
    fn standalone_downward_volume_renders_maps_and_stays_readonly() {
        let dir = tempfile::tempdir().unwrap();
        let client = reqwest::Client::builder().build().unwrap();
        let agent = crate::test_agent(dir.path(), None, client).unwrap();
        let pod = standalone_downward_pod();
        let spec = parse_prepare_spec(&pod).expect("spec");
        assert!(spec.projections);
        assert!(sources(&pod).expect("sources").is_empty());
        let data = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(fetch_prepared(
                &agent,
                &pod,
                &dir.path().join("pod"),
                &spec,
                &field_ctx("default"),
            ))
            .expect("prepared");
        let item = data.prepared.first().expect("down item");
        assert_eq!(item.name, "down");
        assert_projected_file(&item.files, "labels", b"a=\"first\"\nz=\"last\"\n", 0o640);
        assert_projected_file(&item.files, "annotations", b"a=\"one\"\nb=\"two\"\n", 0o400);
        assert_projected_file(&item.files, "ip", b"10.0.0.10", 0o640);
        let c = pod.pointer("/spec/containers/0").expect("container");
        let ms = mounts(&pod, c, Path::new("/private/u")).expect("mounts");
        assert!(ms.first().expect("mount").readonly);
    }

    /// # Panics
    /// Panics when downward item validation accepts duplicates or resource refs.
    #[test]
    fn downward_payload_rejects_duplicates_resource_refs_and_bad_paths() {
        let pod = projected_fixture();
        let fields = field_ctx("default");
        let dup = json!([
            {"path": "same", "fieldRef": {"fieldPath": "metadata.name"}},
            {"path": "same", "fieldRef": {"fieldPath": "metadata.uid"}}
        ]);
        assert!(downward_payload(&pod, &dup, &fields, 0o644).is_err());
        let resource = json!([
            {"path": "cpu", "resourceFieldRef": {"resource": "limits.cpu"}}
        ]);
        assert!(downward_payload(&pod, &resource, &fields, 0o644).is_err());
        let both = json!([{
            "path": "x",
            "fieldRef": {"fieldPath": "metadata.name"},
            "resourceFieldRef": {"resource": "limits.cpu"}
        }]);
        assert!(downward_payload(&pod, &both, &fields, 0o644).is_err());
        let extra = json!([{
            "path": "x",
            "fieldRef": {"fieldPath": "metadata.name"},
            "extra": true
        }]);
        assert!(downward_payload(&pod, &extra, &fields, 0o644).is_err());
        let bad = json!([
            {"path": "../escape", "fieldRef": {"fieldPath": "metadata.name"}}
        ]);
        assert!(downward_payload(&pod, &bad, &fields, 0o644).is_err());
        let missing = json!([{"path": "name"}]);
        assert!(downward_payload(&pod, &missing, &fields, 0o644).is_err());
    }

    /// # Panics
    /// Panics when claim staging swallows a directory creation error.
    #[test]
    fn stage_claims_rejects_unpreparable_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let blocked = dir.path().join("blocked");
        fs::write(&blocked, b"x").expect("blocked file");
        assert!(
            stage_claims(&[blocked.join("claim")]).is_err(),
            "unpreparable claim path rejected"
        );
    }

    /// # Panics
    /// Panics when projection staging swallows a blocked root error.
    #[test]
    fn stage_projections_rejects_blocked_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let blocked = dir.path().join("pod");
        fs::write(&blocked, b"x").expect("blocked file");
        let data = PreparedPod {
            prepared: vec![],
            account: None,
            claim_paths: vec![],
            empty_dirs: vec![],
        };
        assert!(
            stage_projections(&blocked, &data).is_err(),
            "blocked projection root rejected"
        );
    }

    /// # Panics
    /// Panics when emptyDir-only detection requires extra mounted inputs.
    #[test]
    fn empty_dir_only_accepts_pure_empty_dir() {
        let dirs = emptydir::parse(&json!({
            "spec": {"volumes": [{"name": "scratch", "emptyDir": {}}]}
        }))
        .expect("emptyDir parse");
        let base = PreparedPod {
            prepared: vec![],
            account: None,
            claim_paths: vec![],
            empty_dirs: dirs,
        };
        assert!(empty_dir_only(&base), "emptyDir only");
    }

    /// # Panics
    /// Panics when emptyDir-only detection ignores a mounted input kind.
    #[test]
    fn empty_dir_only_rejects_other_inputs() {
        let dirs = emptydir::parse(&json!({
            "spec": {"volumes": [{"name": "scratch", "emptyDir": {}}]}
        }))
        .expect("emptyDir parse");
        let projection = PreparedPod {
            prepared: vec![ItemRef {
                name: "cfg".into(),
                files: Payload::new(),
            }],
            account: None,
            claim_paths: vec![],
            empty_dirs: dirs.clone(),
        };
        assert!(!empty_dir_only(&projection), "projection rejected");
        let account = PreparedPod {
            prepared: vec![],
            account: Some(Payload::new()),
            claim_paths: vec![],
            empty_dirs: dirs.clone(),
        };
        assert!(!empty_dir_only(&account), "account rejected");
        let claims = PreparedPod {
            prepared: vec![],
            account: None,
            claim_paths: vec![PathBuf::from("/tmp/claim")],
            empty_dirs: dirs,
        };
        assert!(!empty_dir_only(&claims), "claim rejected");
        let none = PreparedPod {
            prepared: vec![],
            account: None,
            claim_paths: vec![],
            empty_dirs: vec![],
        };
        assert!(!empty_dir_only(&none), "no emptyDir volumes");
    }
}
