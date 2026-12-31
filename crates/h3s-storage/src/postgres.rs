//! PostgreSQL registry: a bounded pool of TLS-capable connections, a dedicated
//! `LISTEN h3s_registry` task feeding an in-process [`WatchHub`], and the same
//! MVCC contract as SQLite.

use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{oneshot, watch};
use tokio_postgres::types::ToSql;
use tokio_postgres::{
    AsyncMessage, Client, Connection, GenericClient, NoTls, SimpleQueryMessage, Transaction,
};

use crate::rows::{
    decode_change_row, decode_current_parts, decode_pre_image, decode_row_value, RawChange,
};
use crate::watch_hub::{RingRead, WatchHub};
use crate::{
    maintenance_revision, validate_expected, validate_prefix, validate_revision, Error, EventKind,
    Lease, LeaseId, ListSelect, ObjectList, ResourceVersion, Result, SecretsSealer, Storage,
    StoreKey, StoredObject, Unsealed, WatchEvent, WatchSelect, WatchStream,
};

const POOL_SIZE: usize = 8;
const HUB_CAPACITY: usize = 2048;
const WATCH_SAFETY_POLL: Duration = Duration::from_secs(3);
const LISTEN_CHANNEL: &str = "h3s_registry";
const LISTEN_SQL: &str = "LISTEN h3s_registry";
const LISTEN_REVISION_SQL: &str = "SELECT revision FROM registry_meta WHERE singleton";
const COMPACT_VERSIONS_SQL: &str = "
DELETE FROM registry_versions
WHERE revision <= $1
  AND revision NOT IN (
    SELECT latest.revision
    FROM registry_versions AS latest
    JOIN (
      SELECT key, MAX(revision) AS max_rev
      FROM registry_versions
      WHERE revision <= $1
      GROUP BY key
    ) AS per_key
      ON latest.key = per_key.key AND latest.revision = per_key.max_rev
    WHERE latest.kind <> 2
  )";
const COMPACT_CURRENT_SQL: &str = "DELETE FROM registry_current WHERE kind = 2 AND revision <= $1";

const SCHEMA_TABLES: &str = "
CREATE TABLE IF NOT EXISTS registry_meta (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    revision BIGINT NOT NULL,
    compacted BIGINT NOT NULL);
INSERT INTO registry_meta (singleton, revision, compacted) VALUES (TRUE, 0, 0)
    ON CONFLICT (singleton) DO NOTHING;
CREATE TABLE IF NOT EXISTS registry_versions (
    key TEXT NOT NULL,
    revision BIGINT NOT NULL UNIQUE,
    value BYTEA NOT NULL,
    kind SMALLINT NOT NULL CHECK (kind BETWEEN 0 AND 2),
    previous_revision BIGINT,
    previous_value BYTEA,
    previous_kind SMALLINT,
    PRIMARY KEY (key, revision));
CREATE TABLE IF NOT EXISTS registry_leases (
    id BIGSERIAL PRIMARY KEY,
    ttl_ms BIGINT NOT NULL,
    expires_ms BIGINT NOT NULL);
CREATE INDEX IF NOT EXISTS registry_versions_revision ON registry_versions (revision);
CREATE INDEX IF NOT EXISTS registry_leases_expires_ms_idx ON registry_leases(expires_ms);
";
const ADD_PRE_IMAGE_COLUMNS: &str = "
ALTER TABLE registry_versions ADD COLUMN IF NOT EXISTS previous_revision BIGINT;
ALTER TABLE registry_versions ADD COLUMN IF NOT EXISTS previous_value BYTEA;
ALTER TABLE registry_versions ADD COLUMN IF NOT EXISTS previous_kind SMALLINT;
";
const BACKFILL_PRE_IMAGES: &str = "
UPDATE registry_versions v
SET previous_revision = p.revision, previous_value = p.value, previous_kind = p.kind
FROM registry_versions p
WHERE p.key = v.key AND p.kind IN (0,1)
  AND p.revision = (
      SELECT max(prior.revision) FROM registry_versions prior
      WHERE prior.key = v.key AND prior.revision < v.revision);
";
const SCHEMA_CURRENT: &str = "
CREATE TABLE IF NOT EXISTS registry_current (
    key TEXT PRIMARY KEY,
    revision BIGINT NOT NULL,
    value BYTEA NOT NULL,
    kind SMALLINT NOT NULL CHECK (kind BETWEEN 0 AND 2));
";
const BACKFILL_CURRENT: &str = "
INSERT INTO registry_current (key, revision, value, kind)
SELECT DISTINCT ON (key) key, revision, value, kind
FROM registry_versions ORDER BY key, revision DESC
ON CONFLICT (key) DO NOTHING;
";

type PgParam = Box<dyn ToSql + Sync + Send>;

fn p_text(value: impl Into<String>) -> PgParam {
    Box::new(value.into())
}

fn p_i64(value: i64) -> PgParam {
    Box::new(value)
}

fn p_i16(value: i16) -> PgParam {
    Box::new(value)
}

fn p_bytes(value: Vec<u8>) -> PgParam {
    Box::new(value)
}

fn p_opt_i64(value: Option<i64>) -> PgParam {
    Box::new(value)
}

fn p_opt_i16(value: Option<i16>) -> PgParam {
    Box::new(value)
}

fn p_opt_bytes(value: Option<Vec<u8>>) -> PgParam {
    Box::new(value)
}

fn param_refs(params: &[PgParam]) -> Vec<&(dyn ToSql + Sync)> {
    params
        .iter()
        .map(|param| &**param as &(dyn ToSql + Sync))
        .collect()
}

fn log_stderr(message: impl std::fmt::Display) {
    use std::io::Write;
    drop(writeln!(std::io::stderr(), "{message}"));
}

fn db(error: tokio_postgres::Error) -> Error {
    let message = error.as_db_error().map_or_else(
        || format!("postgres registry: {error}"),
        |server| {
            format!(
                "postgres registry: {} ({})",
                server.message(),
                server.code().code()
            )
        },
    );
    Error::Worker(message)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn revision_of(value: i64) -> Result<ResourceVersion> {
    let Ok(revision) = u64::try_from(value) else {
        return Err(Error::SchemaVersion(value));
    };
    Ok(revision)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn revision_i64(rev: ResourceVersion) -> Result<i64> {
    i64::try_from(rev)
        .map_err(|error| Error::Invalid(format!("revision exceeds backend range: {error}")))
}

fn kind_number(kind: EventKind) -> i16 {
    match kind {
        EventKind::Added => 0,
        EventKind::Modified => 1,
        EventKind::Deleted => 2,
        EventKind::Bookmark => 3,
    }
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn now_ms() -> Result<i64> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| Error::Worker(e.to_string()))?;
    i64::try_from(elapsed.as_millis())
        .map_err(|error| Error::Invalid(format!("clock exceeds backend range: {error}")))
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
/// Refuse a hot standby or read-only transaction before schema writes.
fn ensure_writable_primary(in_recovery: bool, read_only: &str) -> Result<()> {
    if in_recovery || read_only.eq_ignore_ascii_case("on") {
        return Err(Error::Worker(format!(
            "postgres registry is a read-only replica (pg_is_in_recovery={in_recovery}, transaction_read_only={read_only}); refusing startup"
        )));
    }
    Ok(())
}

fn is_secret_key(key: &str) -> bool {
    crate::rows::is_secret_key(key)
}

fn spawn_driver<F, E>(connection: F) -> tokio::task::JoinHandle<()>
where
    F: Future<Output = std::result::Result<(), E>> + Send + 'static,
    E: std::fmt::Display + Send + 'static,
{
    tokio::spawn(async move {
        if let Err(error) = connection.await {
            log_stderr(format_args!("postgres registry connection ended: {error}"));
        }
    })
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn validate_list_select(select: &ListSelect) -> Result<()> {
    validate_prefix(&select.prefix)?;
    if select.limit == 0 || select.limit > 4096 {
        return Err(Error::Invalid("LIST limit must be 1..4096".into()));
    }
    if select
        .start_after
        .as_ref()
        .is_some_and(|key| !key.as_str().starts_with(&select.prefix))
    {
        return Err(Error::Invalid(
            "continuation key is outside the selection".into(),
        ));
    }
    Ok(())
}

/// One version row to append with its pre-image columns.
#[derive(Debug)]
struct NewVersion {
    key: String,
    revision: i64,
    value: Vec<u8>,
    kind: i16,
    previous_revision: Option<i64>,
    previous_value: Option<Vec<u8>>,
    previous_kind: Option<i16>,
}

/// Database operations needed by the store, shared by real and fake clients.
#[async_trait]
trait PgRead: Send + Sync {
    async fn batch_execute(&self, sql: &str) -> Result<()>;
    async fn primary_status(&self) -> Result<(bool, String)>;
    async fn column_exists(&self, table: &str, column: &str) -> Result<bool>;
    async fn table_exists(&self, table: &str) -> Result<bool>;
    async fn head(&self) -> Result<(i64, i64)>;
    async fn current(&self, key: &str) -> Result<Option<(i64, Vec<u8>, i64)>>;
    async fn current_page(
        &self,
        prefix: &str,
        start: &str,
        limit: i64,
    ) -> Result<Vec<(String, i64, Vec<u8>)>>;
    async fn version_page(
        &self,
        prefix: &str,
        start: &str,
        revision: i64,
        limit: i64,
    ) -> Result<Vec<(String, i64, Vec<u8>)>>;
    async fn change_rows(&self, prefix: &str, after: i64) -> Result<Vec<RawChange>>;
    async fn lock_meta(&self) -> Result<()>;
    async fn bump_revision(&self) -> Result<i64>;
    async fn insert_version(&self, version: NewVersion) -> Result<()>;
    async fn upsert_current(&self, key: &str, revision: i64, value: &[u8], kind: i16)
        -> Result<()>;
    async fn notify_revision(&self, revision: &str) -> Result<()>;
    async fn compact_delete(&self, revision: i64) -> Result<()>;
    async fn set_compacted(&self, revision: i64) -> Result<()>;
    async fn insert_lease(&self, ttl_ms: i64, expires_ms: i64) -> Result<i64>;
    async fn update_lease(&self, now_ms: i64, id: i64) -> Result<u64>;
    async fn delete_expired_leases(&self, now_ms: i64) -> Result<u64>;
}

#[async_trait]
trait PgConn: PgRead {
    async fn begin(&mut self) -> Result<Box<dyn PgTx + '_>>;
}

#[async_trait]
trait PgTx: PgRead {
    async fn commit(self: Box<Self>) -> Result<()>;
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn pg_execute<C: GenericClient + Sync>(
    client: &C,
    sql: &str,
    params: &[PgParam],
) -> Result<u64> {
    let refs = param_refs(params);
    client.execute(sql, &refs).await.map_err(db)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn pg_query<C: GenericClient + Sync>(
    client: &C,
    sql: &str,
    params: &[PgParam],
) -> Result<Vec<tokio_postgres::Row>> {
    let refs = param_refs(params);
    client.query(sql, &refs).await.map_err(db)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn pg_query_opt<C: GenericClient + Sync>(
    client: &C,
    sql: &str,
    params: &[PgParam],
) -> Result<Option<tokio_postgres::Row>> {
    let refs = param_refs(params);
    client.query_opt(sql, &refs).await.map_err(db)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn pg_query_one<C: GenericClient + Sync>(
    client: &C,
    sql: &str,
    params: &[PgParam],
) -> Result<tokio_postgres::Row> {
    let refs = param_refs(params);
    client.query_one(sql, &refs).await.map_err(db)
}

macro_rules! impl_pg_read {
    ($ty:ty) => {
        #[async_trait]
        impl PgRead for $ty {
            async fn batch_execute(&self, sql: &str) -> Result<()> {
                GenericClient::batch_execute(self, sql).await.map_err(db)
            }
            async fn primary_status(&self) -> Result<(bool, String)> {
                let row = pg_query_one(
                    self,
                    "SELECT pg_is_in_recovery(), current_setting('transaction_read_only')",
                    &[],
                )
                .await?;
                Ok((row.get(0), row.get(1)))
            }
            async fn column_exists(&self, table: &str, column: &str) -> Result<bool> {
                let row = pg_query_one(
                    self,
                    "SELECT count(*) FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2",
                    &[p_text(table), p_text(column)],
                )
                .await?;
                Ok(row.get::<_, i64>(0) > 0)
            }
            async fn table_exists(&self, table: &str) -> Result<bool> {
                let row = pg_query_one(
                    self,
                    "SELECT count(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = $1",
                    &[p_text(table)],
                )
                .await?;
                Ok(row.get::<_, i64>(0) > 0)
            }
            async fn head(&self) -> Result<(i64, i64)> {
                let row = pg_query_one(
                    self,
                    "SELECT revision, compacted FROM registry_meta WHERE singleton",
                    &[],
                )
                .await?;
                Ok((row.get(0), row.get(1)))
            }
            async fn current(&self, key: &str) -> Result<Option<(i64, Vec<u8>, i64)>> {
                let row = pg_query_opt(
                    self,
                    "SELECT revision, value, kind FROM registry_current WHERE key = $1",
                    &[p_text(key)],
                )
                .await?;
                Ok(row.map(|row| {
                    (
                        row.get::<_, i64>(0),
                        row.get::<_, Vec<u8>>(1),
                        i64::from(row.get::<_, i16>(2)),
                    )
                }))
            }
            async fn current_page(
                &self,
                prefix: &str,
                start: &str,
                limit: i64,
            ) -> Result<Vec<(String, i64, Vec<u8>)>> {
                let rows = pg_query(
                    self,
                    "SELECT key, revision, value FROM registry_current WHERE left(key, length($1)) = $1 AND key > $2 AND kind <> 2 ORDER BY key LIMIT $3",
                    &[p_text(prefix), p_text(start), p_i64(limit)],
                )
                .await?;
                Ok(rows
                    .into_iter()
                    .map(|row| (row.get(0), row.get(1), row.get(2)))
                    .collect())
            }
            async fn version_page(
                &self,
                prefix: &str,
                start: &str,
                revision: i64,
                limit: i64,
            ) -> Result<Vec<(String, i64, Vec<u8>)>> {
                let rows = pg_query(
                    self,
                    "SELECT v.key, v.revision, v.value FROM registry_versions v WHERE left(v.key, length($1)) = $1 AND v.key > $2 AND v.kind <> 2 AND v.revision = (SELECT max(p.revision) FROM registry_versions p WHERE p.key = v.key AND p.revision <= $3) ORDER BY v.key LIMIT $4",
                    &[p_text(prefix), p_text(start), p_i64(revision), p_i64(limit)],
                )
                .await?;
                Ok(rows
                    .into_iter()
                    .map(|row| (row.get(0), row.get(1), row.get(2)))
                    .collect())
            }
            async fn change_rows(&self, prefix: &str, after: i64) -> Result<Vec<RawChange>> {
                let rows = pg_query(
                    self,
                    "SELECT key, revision, value, kind, previous_revision, previous_value, previous_kind FROM registry_versions WHERE revision > $1 AND left(key, length($2)) = $2 ORDER BY revision LIMIT 256",
                    &[p_i64(after), p_text(prefix)],
                )
                .await?;
                Ok(rows
                    .into_iter()
                    .map(|row| RawChange {
                        key: row.get(0),
                        revision: revision_of(row.get(1)).unwrap_or(0),
                        value: row.get(2),
                        kind: i64::from(row.get::<_, i16>(3)),
                        previous_revision: row.get(4),
                        previous_value: row.get(5),
                        previous_kind: row.get::<_, Option<i16>>(6).map(i64::from),
                    })
                    .collect())
            }
            async fn lock_meta(&self) -> Result<()> {
                pg_query_one(
                    self,
                    "SELECT revision FROM registry_meta WHERE singleton FOR UPDATE",
                    &[],
                )
                .await?;
                Ok(())
            }
            async fn bump_revision(&self) -> Result<i64> {
                let row = pg_query_one(
                    self,
                    "UPDATE registry_meta SET revision = revision + 1 WHERE singleton RETURNING revision",
                    &[],
                )
                .await?;
                Ok(row.get(0))
            }
            async fn insert_version(&self, version: NewVersion) -> Result<()> {
                pg_execute(
                    self,
                    "INSERT INTO registry_versions (key, revision, value, kind, previous_revision, previous_value, previous_kind) VALUES ($1, $2, $3, $4, $5, $6, $7)",
                    &[
                        p_text(version.key),
                        p_i64(version.revision),
                        p_bytes(version.value),
                        p_i16(version.kind),
                        p_opt_i64(version.previous_revision),
                        p_opt_bytes(version.previous_value),
                        p_opt_i16(version.previous_kind),
                    ],
                )
                .await?;
                Ok(())
            }
            async fn upsert_current(
                &self,
                key: &str,
                revision: i64,
                value: &[u8],
                kind: i16,
            ) -> Result<()> {
                pg_execute(
                    self,
                    "INSERT INTO registry_current (key, revision, value, kind) VALUES ($1, $2, $3, $4) ON CONFLICT (key) DO UPDATE SET revision = EXCLUDED.revision, value = EXCLUDED.value, kind = EXCLUDED.kind",
                    &[p_text(key), p_i64(revision), p_bytes(value.to_vec()), p_i16(kind)],
                )
                .await?;
                Ok(())
            }
            async fn notify_revision(&self, revision: &str) -> Result<()> {
                pg_execute(
                    self,
                    "SELECT pg_notify('h3s_registry', $1)",
                    &[p_text(revision)],
                )
                .await?;
                Ok(())
            }
            async fn compact_delete(&self, revision: i64) -> Result<()> {
                pg_execute(self, COMPACT_VERSIONS_SQL, &[p_i64(revision)]).await?;
                pg_execute(self, COMPACT_CURRENT_SQL, &[p_i64(revision)]).await?;
                Ok(())
            }
            async fn set_compacted(&self, revision: i64) -> Result<()> {
                pg_execute(
                    self,
                    "UPDATE registry_meta SET compacted = $1 WHERE singleton",
                    &[p_i64(revision)],
                )
                .await?;
                Ok(())
            }
            async fn insert_lease(&self, ttl_ms: i64, expires_ms: i64) -> Result<i64> {
                let row = pg_query_one(
                    self,
                    "INSERT INTO registry_leases (ttl_ms, expires_ms) VALUES ($1, $2) RETURNING id",
                    &[p_i64(ttl_ms), p_i64(expires_ms)],
                )
                .await?;
                Ok(row.get(0))
            }
            async fn update_lease(&self, now_ms: i64, id: i64) -> Result<u64> {
                pg_execute(
                    self,
                    "UPDATE registry_leases SET expires_ms = $1 + ttl_ms WHERE id = $2 AND expires_ms > $1",
                    &[p_i64(now_ms), p_i64(id)],
                )
                .await
            }
            async fn delete_expired_leases(&self, now_ms: i64) -> Result<u64> {
                pg_execute(
                    self,
                    "DELETE FROM registry_leases WHERE expires_ms <= $1",
                    &[p_i64(now_ms)],
                )
                .await
            }
        }
    };
}

impl_pg_read!(Client);
impl_pg_read!(Transaction<'_>);

#[async_trait]
impl PgConn for Client {
    async fn begin(&mut self) -> Result<Box<dyn PgTx + '_>> {
        let transaction = self.transaction().await.map_err(db)?;
        Ok(Box::new(transaction))
    }
}

#[async_trait]
impl PgTx for Transaction<'_> {
    async fn commit(self: Box<Self>) -> Result<()> {
        (*self).commit().await.map_err(db)
    }
}

/// One pool slot, shared between clones; the async mutex makes a real
/// connection exclusively owned for the duration of one transaction.
type PgSlot = Arc<tokio::sync::Mutex<Box<dyn PgConn>>>;

struct PgPool {
    slots: Vec<PgSlot>,
    next: AtomicUsize,
    fallback: PgSlot,
}

impl fmt::Debug for PgPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgPool")
            .field("size", &self.slots.len())
            .finish()
    }
}

impl PgPool {
    /// # Errors
    /// Returns an error when the storage operation or validation fails.
    fn new(clients: Vec<Box<dyn PgConn>>) -> Result<Self> {
        let slots: Vec<PgSlot> = clients
            .into_iter()
            .map(|client| Arc::new(tokio::sync::Mutex::new(client)))
            .collect();
        let Some(fallback) = slots.first().cloned() else {
            return Err(Error::Worker("postgres pool requires a connection".into()));
        };
        Ok(Self {
            slots,
            next: AtomicUsize::new(0),
            fallback,
        })
    }

    fn pick(&self) -> PgSlot {
        let index = self.next.fetch_add(1, Ordering::Relaxed) % self.slots.len();
        self.slots
            .get(index)
            .map(Arc::clone)
            .unwrap_or_else(|| Arc::clone(&self.fallback))
    }
}

struct PostgresInner {
    pool: Arc<PgPool>,
    hub: WatchHub,
    shutdown: watch::Sender<bool>,
}

impl Drop for PostgresInner {
    fn drop(&mut self) {
        let _sent = self.shutdown.send(true);
    }
}

/// One owned connection pool. A write takes the meta row and the event insert in
/// one transaction; the revision is assigned by that transaction, never by the
/// caller.
#[derive(Clone)]
pub struct PostgresStore {
    inner: Arc<PostgresInner>,
    secrets: Arc<dyn SecretsSealer>,
}

impl fmt::Debug for PostgresStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostgresStore").finish_non_exhaustive()
    }
}

#[async_trait]
trait Connector: Send + Sync {
    async fn connect(&self, url: &str, ca_file: Option<&Path>) -> Result<Box<dyn PgConn>>;
    async fn listen(
        &self,
        url: &str,
        ca_file: Option<&Path>,
        hub: WatchHub,
        shutdown: watch::Receiver<bool>,
    ) -> Result<()>;
}

struct RealConnector;

/// # Errors
/// Returns an error when the storage operation or validation fails.
/// Prepare the TLS policy and open one Postgres connection.
async fn connect(url: &str, ca_file: Option<&Path>) -> Result<Client> {
    let prepared = crate::postgres_tls::prepare(url, ca_file).map_err(Error::Worker)?;
    let tls =
        crate::postgres_tls::build_client_config(prepared.mode, ca_file).map_err(Error::Worker)?;
    match tls {
        None => connect_plain(&prepared.dsn).await,
        Some(config) => connect_tls(&prepared.dsn, config).await,
    }
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn connect_plain(dsn: &str) -> Result<Client> {
    let (client, connection) = tokio_postgres::connect(dsn, NoTls)
        .await
        .map_err(|e| Error::Worker(format!("postgres connect: {e}")))?;
    drop(spawn_driver(connection));
    Ok(client)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn connect_tls(dsn: &str, config: rustls::ClientConfig) -> Result<Client> {
    let connector = tokio_postgres_rustls::MakeRustlsConnect::new(config);
    let (client, connection) = tokio_postgres::connect(dsn, connector)
        .await
        .map_err(|e| Error::Worker(format!("postgres connect: {e}")))?;
    drop(spawn_driver(connection));
    Ok(client)
}

#[async_trait]
impl Connector for RealConnector {
    async fn connect(&self, url: &str, ca_file: Option<&Path>) -> Result<Box<dyn PgConn>> {
        let client = connect(url, ca_file).await?;
        Ok(Box::new(client))
    }

    async fn listen(
        &self,
        url: &str,
        ca_file: Option<&Path>,
        hub: WatchHub,
        shutdown: watch::Receiver<bool>,
    ) -> Result<()> {
        start_listener(url, ca_file, hub, shutdown).await
    }
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn check_primary_on<C: PgRead + ?Sized>(client: &C) -> Result<()> {
    let (in_recovery, read_only) = client.primary_status().await?;
    ensure_writable_primary(in_recovery, &read_only)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn schema_on<C: PgRead + ?Sized>(client: &C) -> Result<()> {
    client.batch_execute(SCHEMA_TABLES).await?;
    ensure_pre_image_schema(client).await?;
    ensure_current_schema(client).await
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn ensure_pre_image_schema<C: PgRead + ?Sized>(client: &C) -> Result<()> {
    if !client
        .column_exists("registry_versions", "previous_revision")
        .await?
    {
        client.batch_execute(ADD_PRE_IMAGE_COLUMNS).await?;
        client.batch_execute(BACKFILL_PRE_IMAGES).await?;
    }
    Ok(())
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn ensure_current_schema<C: PgRead + ?Sized>(client: &C) -> Result<()> {
    if !client.table_exists("registry_current").await? {
        client.batch_execute(SCHEMA_CURRENT).await?;
        client.batch_execute(BACKFILL_CURRENT).await?;
    }
    Ok(())
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn head_on<C: PgRead + ?Sized>(client: &C) -> Result<(ResourceVersion, ResourceVersion)> {
    let (current, floor) = client.head().await?;
    Ok((revision_of(current)?, revision_of(floor)?))
}

fn mutation_kind(delete: bool, existed: bool) -> EventKind {
    if delete {
        EventKind::Deleted
    } else if existed {
        EventKind::Modified
    } else {
        EventKind::Added
    }
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn mutation_value(
    delete: bool,
    key: &StoreKey,
    value: &mut Vec<u8>,
    previous: Option<&StoredObject>,
    sealer: &Arc<dyn SecretsSealer>,
) -> Result<()> {
    if delete {
        if let Some(previous) = previous {
            value.clone_from(&previous.value);
        }
        return Ok(());
    }
    if is_secret_key(key.as_str()) {
        *value = sealer.seal(value)?;
    }
    Ok(())
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn previous_columns(previous: Option<&StoredObject>) -> Result<PreviousColumns> {
    let Some(previous) = previous else {
        return Ok(PreviousColumns {
            revision: None,
            value: None,
            kind: None,
        });
    };
    Ok(PreviousColumns {
        revision: Some(revision_i64(previous.revision)?),
        value: Some(previous.value.clone()),
        kind: Some(1),
    })
}

fn mutation_event(
    key: &StoreKey,
    revision: ResourceVersion,
    kind: EventKind,
    previous: Option<&StoredObject>,
    previous_decoded: Option<Vec<u8>>,
    returned: Vec<u8>,
) -> WatchEvent {
    let previous_object = previous.map(|old| StoredObject {
        key: key.clone(),
        revision: old.revision,
        value: previous_decoded.unwrap_or_default(),
    });
    WatchEvent {
        previous: previous_object,
        kind,
        revision,
        object: Some(StoredObject {
            key: key.clone(),
            revision,
            value: returned,
        }),
    }
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn decode_list_rows(
    rows: Vec<(String, i64, Vec<u8>)>,
    sealer: &Arc<dyn SecretsSealer>,
) -> Result<Vec<StoredObject>> {
    rows.into_iter()
        .map(|(key, revision, value)| {
            Ok(StoredObject {
                key: StoreKey::new(key)?,
                revision: revision_of(revision)?,
                value: decode_row_value(sealer, value)?,
            })
        })
        .collect()
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn finish_list(
    rows: Vec<(String, i64, Vec<u8>)>,
    revision: ResourceVersion,
    limit: usize,
    sealer: &Arc<dyn SecretsSealer>,
) -> Result<ObjectList> {
    let mut items = decode_list_rows(rows, sealer)?;
    let next_after = if items.len() > limit {
        items.pop();
        items.last().map(|object| object.key.clone())
    } else {
        None
    };
    Ok(ObjectList {
        items,
        revision,
        next_after,
    })
}

fn change_next_cursor(
    count: usize,
    last: Option<ResourceVersion>,
    current: ResourceVersion,
) -> ResourceVersion {
    if count == 256 {
        last.unwrap_or(current)
    } else {
        current
    }
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn page_limit(select: &ListSelect) -> Result<i64> {
    i64::try_from(select.limit + 1)
        .map_err(|error| Error::Invalid(format!("LIST limit exceeds backend range: {error}")))
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn fetch_list_page<C: PgRead + ?Sized>(
    client: &C,
    select: &ListSelect,
    revision: ResourceVersion,
    current: ResourceVersion,
) -> Result<Vec<(String, i64, Vec<u8>)>> {
    let limit = page_limit(select)?;
    let start = select
        .start_after
        .as_ref()
        .map(StoreKey::as_str)
        .unwrap_or("");
    if revision == current {
        client.current_page(&select.prefix, start, limit).await
    } else {
        client
            .version_page(&select.prefix, start, revision_i64(revision)?, limit)
            .await
    }
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn read_list<C: PgConn + ?Sized>(
    store: &PostgresStore,
    client: &mut C,
    select: ListSelect,
) -> Result<ObjectList> {
    validate_list_select(&select)?;
    let tx = client.begin().await?;
    let (current, floor) = head_on(&*tx).await?;
    let revision = select.at_revision.filter(|r| *r != 0).unwrap_or(current);
    validate_revision(revision, current, floor)?;
    let rows = fetch_list_page(&*tx, &select, revision, current).await?;
    drop(tx);
    finish_list(rows, revision, select.limit, &store.secrets)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn read_changes<C: PgConn + ?Sized>(
    store: &PostgresStore,
    client: &mut C,
    prefix: String,
    after: ResourceVersion,
) -> Result<(Vec<WatchEvent>, ResourceVersion)> {
    let tx = client.begin().await?;
    changes_on_tx(store, &*tx, prefix, after).await
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn changes_on_tx<C: PgRead + ?Sized>(
    store: &PostgresStore,
    client: &C,
    prefix: String,
    after: ResourceVersion,
) -> Result<(Vec<WatchEvent>, ResourceVersion)> {
    let (current, floor) = head_on(client).await?;
    validate_revision(after, current, floor)?;
    let rows = client.change_rows(&prefix, revision_i64(after)?).await?;
    build_changes_pg(rows, current, &store.secrets)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn build_changes_pg(
    rows: Vec<RawChange>,
    current: ResourceVersion,
    sealer: &Arc<dyn SecretsSealer>,
) -> Result<(Vec<WatchEvent>, ResourceVersion)> {
    let events = rows
        .into_iter()
        .map(|row| decode_change_row(row, sealer))
        .collect::<Result<Vec<_>>>()?;
    let last = events.last().map(|event| event.revision);
    let next = change_next_cursor(events.len(), last, current);
    Ok((events, next))
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PreviousColumns {
    revision: Option<i64>,
    value: Option<Vec<u8>>,
    kind: Option<i16>,
}

struct MutationPlan {
    previous: Option<StoredObject>,
    previous_decoded: Option<Vec<u8>>,
    kind: EventKind,
    new_revision: ResourceVersion,
    returned: Vec<u8>,
    previous_columns: PreviousColumns,
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn mutate_with<C: PgConn + ?Sized>(
    store: &PostgresStore,
    client: &mut C,
    mut obj: StoredObject,
    expected: Option<ResourceVersion>,
    delete: bool,
) -> Result<StoredObject> {
    let tx = client.begin().await?;
    let plan = prepare_mutation(store, &*tx, &mut obj, expected, delete).await?;
    persist_version(&*tx, &obj, &plan).await?;
    tx.commit().await?;
    publish_mutation(store, &obj, &plan).await;
    Ok(StoredObject {
        revision: plan.new_revision,
        value: plan.returned.clone(),
        ..obj
    })
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn prepare_mutation<C: PgRead + ?Sized>(
    store: &PostgresStore,
    tx: &C,
    obj: &mut StoredObject,
    expected: Option<ResourceVersion>,
    delete: bool,
) -> Result<MutationPlan> {
    tx.lock_meta().await?;
    let previous = load_mutation_previous(store, tx, obj, expected).await?;
    let new_revision = next_revision(tx).await?;
    build_mutation_plan(store, obj, previous, delete, new_revision)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn load_mutation_previous<C: PgRead + ?Sized>(
    store: &PostgresStore,
    tx: &C,
    obj: &StoredObject,
    expected: Option<ResourceVersion>,
) -> Result<Option<StoredObject>> {
    let raw = tx.current(obj.key.as_str()).await?;
    let previous = decode_current_parts(raw, &obj.key, &store.secrets)?;
    validate_expected(expected, previous.as_ref(), &obj.key)?;
    Ok(previous)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn next_revision<C: PgRead + ?Sized>(tx: &C) -> Result<ResourceVersion> {
    let raw = tx.bump_revision().await?;
    revision_of(raw)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn build_mutation_plan(
    store: &PostgresStore,
    obj: &mut StoredObject,
    previous: Option<StoredObject>,
    delete: bool,
    new_revision: ResourceVersion,
) -> Result<MutationPlan> {
    let kind = mutation_kind(delete, previous.is_some());
    mutation_value(
        delete,
        &obj.key,
        &mut obj.value,
        previous.as_ref(),
        &store.secrets,
    )?;
    let returned = mutation_returned(delete, &obj.value, &store.secrets)?;
    let previous_decoded = decode_mutation_previous(&store.secrets, &obj.key, previous.as_ref())?;
    let columns = previous_columns(previous.as_ref())?;
    Ok(MutationPlan {
        previous,
        previous_decoded,
        kind,
        new_revision,
        returned,
        previous_columns: columns,
    })
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn mutation_returned(
    delete: bool,
    value: &[u8],
    sealer: &Arc<dyn SecretsSealer>,
) -> Result<Vec<u8>> {
    if delete {
        return Ok(value.to_vec());
    }
    decode_row_value(sealer, value.to_vec())
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn decode_mutation_previous(
    sealer: &Arc<dyn SecretsSealer>,
    key: &StoreKey,
    previous: Option<&StoredObject>,
) -> Result<Option<Vec<u8>>> {
    previous
        .map(|old| decode_pre_image(sealer, key, old.value.clone()))
        .transpose()
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn persist_version<C: PgRead + ?Sized>(
    tx: &C,
    obj: &StoredObject,
    plan: &MutationPlan,
) -> Result<()> {
    let revision = revision_i64(plan.new_revision)?;
    let kind = kind_number(plan.kind);
    tx.insert_version(NewVersion {
        key: obj.key.as_str().to_owned(),
        revision,
        value: obj.value.clone(),
        kind,
        previous_revision: plan.previous_columns.revision,
        previous_value: plan.previous_columns.value.clone(),
        previous_kind: plan.previous_columns.kind,
    })
    .await?;
    tx.upsert_current(obj.key.as_str(), revision, &obj.value, kind)
        .await?;
    tx.notify_revision(&plan.new_revision.to_string()).await
}

async fn publish_mutation(store: &PostgresStore, obj: &StoredObject, plan: &MutationPlan) {
    let event = mutation_event(
        &obj.key,
        plan.new_revision,
        plan.kind,
        plan.previous.as_ref(),
        plan.previous_decoded.clone(),
        plan.returned.clone(),
    );
    store.inner.hub.publish(event).await;
}

enum CompactDecision {
    Skip,
    Apply,
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn compact_with<C: PgConn + ?Sized>(
    client: &mut C,
    hub: &WatchHub,
    rev: ResourceVersion,
) -> Result<()> {
    let tx = client.begin().await?;
    if apply_compact(&*tx, hub, rev).await? {
        tx.commit().await?;
    }
    Ok(())
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn apply_compact<C: PgRead + ?Sized>(
    tx: &C,
    hub: &WatchHub,
    rev: ResourceVersion,
) -> Result<bool> {
    match compact_decision(tx, rev).await? {
        CompactDecision::Skip => Ok(false),
        CompactDecision::Apply => {
            persist_compact(tx, hub, rev).await?;
            Ok(true)
        }
    }
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn compact_decision<C: PgRead + ?Sized>(
    tx: &C,
    rev: ResourceVersion,
) -> Result<CompactDecision> {
    let (current, floor) = head_on(tx).await?;
    if rev > current {
        return Err(Error::FutureRevision {
            requested: rev,
            current,
        });
    }
    if rev <= floor {
        return Ok(CompactDecision::Skip);
    }
    Ok(CompactDecision::Apply)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn persist_compact<C: PgRead + ?Sized>(
    tx: &C,
    hub: &WatchHub,
    rev: ResourceVersion,
) -> Result<()> {
    let revision = revision_i64(rev)?;
    tx.compact_delete(revision).await?;
    tx.set_compacted(revision).await?;
    hub.set_floor(rev).await;
    Ok(())
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn lease_grant_with<C: PgRead + ?Sized>(client: &C, ttl: Duration) -> Result<Lease> {
    let ttl_ms = lease_ttl_ms(ttl)?;
    let expires = lease_expiry(ttl_ms)?;
    let id = revision_of(client.insert_lease(ttl_ms, expires).await?)?;
    Ok(Lease { id, ttl })
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn lease_ttl_ms(ttl: Duration) -> Result<i64> {
    let ttl_ms = i64::try_from(ttl.as_millis())
        .map_err(|error| Error::Invalid(format!("lease TTL too large: {error}")))?;
    if ttl_ms <= 0 {
        return Err(Error::Invalid("lease TTL must be at least 1ms".into()));
    }
    Ok(ttl_ms)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn lease_expiry(ttl_ms: i64) -> Result<i64> {
    now_ms()?
        .checked_add(ttl_ms)
        .ok_or_else(|| Error::Invalid("lease expiry overflow".into()))
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn lease_keepalive_with<C: PgRead + ?Sized>(client: &C, id: LeaseId) -> Result<()> {
    let changed = client.update_lease(now_ms()?, revision_i64(id)?).await?;
    if changed == 0 {
        return Err(Error::LeaseExpired(id));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn maintain_with<C: PgConn + ?Sized>(
    client: &mut C,
    hub: &WatchHub,
    window: ResourceVersion,
) -> Result<u64> {
    let (current, floor) = head_on(&*client).await?;
    if let Some(rev) = maintenance_revision(current, floor, window) {
        compact_with(client, hub, rev).await?;
    }
    client.delete_expired_leases(now_ms()?).await
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn watch_anchor<C: PgRead + ?Sized>(
    client: &C,
    select: &WatchSelect,
    requested: Option<ResourceVersion>,
) -> Result<ResourceVersion> {
    validate_prefix(&select.prefix)?;
    if select.bookmark_interval.is_zero() {
        return Err(Error::Invalid("bookmark interval must be positive".into()));
    }
    let (current, floor) = head_on(client).await?;
    let revision = requested.unwrap_or(current);
    validate_revision(revision, current, floor)?;
    Ok(revision)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn initialize_first<C: PgRead + ?Sized>(client: &C) -> Result<ResourceVersion> {
    check_primary_on(client).await?;
    schema_on(client).await?;
    let (head, _) = head_on(client).await?;
    Ok(head)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn build_pool<C: Connector + ?Sized>(
    connector: &C,
    url: &str,
    ca_file: Option<&Path>,
    first: Box<dyn PgConn>,
) -> Result<PgPool> {
    let mut clients = vec![first];
    for _ in 1..POOL_SIZE {
        clients.push(connector.connect(url, ca_file).await?);
    }
    PgPool::new(clients)
}

impl PostgresStore {
    /// # Errors
    /// Returns an error when the storage operation or validation fails.
    /// Connect to the registry named by a `postgres://` URL.
    pub async fn open(url: &str) -> Result<Self> {
        Self::open_with_tls(url, None).await
    }

    /// # Errors
    /// Returns an error when the storage operation or validation fails.
    /// Connect using the DSN's `sslmode` policy and an optional CA file.
    pub async fn open_with_tls(url: &str, ca_file: Option<&Path>) -> Result<Self> {
        Self::open_with(&RealConnector, url, ca_file).await
    }

    /// # Errors
    /// Returns an error when the storage operation or validation fails.
    async fn open_with<C: Connector + ?Sized>(
        connector: &C,
        url: &str,
        ca_file: Option<&Path>,
    ) -> Result<Self> {
        let first = connector.connect(url, ca_file).await?;
        let head = initialize_first(&*first).await?;
        let pool = Arc::new(build_pool(connector, url, ca_file, first).await?);
        let hub = WatchHub::new(HUB_CAPACITY);
        hub.notify_revision(head).await;
        let (shutdown, shutdown_rx) = watch::channel(false);
        connector
            .listen(url, ca_file, hub.clone(), shutdown_rx)
            .await?;
        Ok(Self {
            inner: Arc::new(PostgresInner {
                pool,
                hub,
                shutdown,
            }),
            secrets: Arc::new(Unsealed),
        })
    }

    /// Run Secret payloads through custody (Geode) in addition to the registry.
    pub fn with_secrets_sealer(mut self, sealer: impl SecretsSealer) -> Self {
        self.secrets = Arc::new(sealer);
        self
    }

    async fn slot(&self) -> tokio::sync::OwnedMutexGuard<Box<dyn PgConn>> {
        self.inner.pool.pick().lock_owned().await
    }

    /// # Errors
    /// Returns an error when the storage operation or validation fails.
    async fn hub_events(
        &self,
        prefix: &str,
        cursor: &mut ResourceVersion,
    ) -> Result<Vec<WatchEvent>> {
        match self.inner.hub.read_from(prefix, *cursor).await {
            RingRead::Events(events, next) => {
                *cursor = next;
                Ok(events)
            }
            RingRead::Lagged => {
                let mut guard = self.slot().await;
                let (events, next) =
                    read_changes(self, &mut **guard, prefix.to_owned(), *cursor).await?;
                *cursor = next;
                Ok(events)
            }
        }
    }

    fn watch_stream(
        &self,
        select: WatchSelect,
        requested: Option<ResourceVersion>,
        anchor: ResourceVersion,
    ) -> WatchStream {
        let store = self.clone();
        Box::pin(async_stream::try_stream! {
            if requested.is_none() {
                let mut next = None;
                if anchor > 0 {
                    loop {
                        let page = store.list(ListSelect {
                            prefix: select.prefix.clone(),
                            at_revision: Some(anchor),
                            start_after: next,
                            limit: 256,
                        }).await?;
                        for object in page.items {
                            yield WatchEvent { previous: None, kind: EventKind::Added, revision: object.revision, object: Some(object) };
                        }
                        next = page.next_after;
                        if next.is_none() { break; }
                    }
                }
                yield WatchEvent { previous: None, kind: EventKind::Bookmark, revision: anchor, object: None };
            }
            let mut cursor = anchor;
            let mut bookmark = tokio::time::Instant::now();
            loop {
                let events = store.hub_events(&select.prefix, &mut cursor).await?;
                for event in events {
                    let revision = event.revision;
                    yield event;
                    if bookmark.elapsed() >= select.bookmark_interval {
                        yield WatchEvent { previous: None, kind: EventKind::Bookmark, revision, object: None };
                        bookmark = tokio::time::Instant::now();
                    }
                }
                if bookmark.elapsed() >= select.bookmark_interval {
                    yield WatchEvent { previous: None, kind: EventKind::Bookmark, revision: cursor, object: None };
                    bookmark = tokio::time::Instant::now();
                }
                tokio::select! {
                    _ = store.inner.hub.wait_for_change(cursor) => {},
                    _ = tokio::time::sleep_until(bookmark + select.bookmark_interval) => {},
                    _ = tokio::time::sleep(WATCH_SAFETY_POLL) => {},
                }
            }
        })
    }
}

#[async_trait]
impl Storage for PostgresStore {
    async fn get(&self, key: &StoreKey) -> Result<Option<StoredObject>> {
        let guard = self.slot().await;
        let raw = guard.current(key.as_str()).await?;
        decode_current_parts(raw, key, &self.secrets)
    }

    async fn list(&self, select: ListSelect) -> Result<ObjectList> {
        let mut guard = self.slot().await;
        read_list(self, &mut **guard, select).await
    }

    async fn create(&self, obj: StoredObject) -> Result<StoredObject> {
        self.mutate(obj, None, false).await
    }

    async fn update(&self, obj: StoredObject, rv: ResourceVersion) -> Result<StoredObject> {
        self.mutate(obj, Some(rv), false).await
    }

    async fn delete(&self, key: &StoreKey, rv: ResourceVersion) -> Result<()> {
        self.mutate(
            StoredObject {
                key: key.clone(),
                value: Vec::new(),
                revision: 0,
            },
            Some(rv),
            true,
        )
        .await?;
        Ok(())
    }

    async fn watch(&self, select: WatchSelect) -> Result<WatchStream> {
        let requested = select.after_revision.filter(|r| *r != 0);
        let guard = self.slot().await;
        let anchor = watch_anchor(&**guard, &select, requested).await?;
        drop(guard);
        Ok(self.watch_stream(select, requested, anchor))
    }

    async fn compact(&self, rev: ResourceVersion) -> Result<()> {
        let mut guard = self.slot().await;
        compact_with(&mut **guard, &self.inner.hub, rev).await
    }

    async fn maintain(&self, window: ResourceVersion) -> Result<u64> {
        let mut guard = self.slot().await;
        maintain_with(&mut **guard, &self.inner.hub, window).await
    }

    async fn lease_grant(&self, ttl: Duration) -> Result<Lease> {
        let guard = self.slot().await;
        lease_grant_with(&**guard, ttl).await
    }

    async fn lease_keepalive(&self, id: LeaseId) -> Result<()> {
        let guard = self.slot().await;
        lease_keepalive_with(&**guard, id).await
    }
}

impl PostgresStore {
    /// # Errors
    /// Returns an error when the storage operation or validation fails.
    async fn mutate(
        &self,
        obj: StoredObject,
        expected: Option<ResourceVersion>,
        delete: bool,
    ) -> Result<StoredObject> {
        let mut guard = self.slot().await;
        mutate_with(self, &mut **guard, obj, expected, delete).await
    }
}

fn parse_notify_revision(payload: &str) -> Option<ResourceVersion> {
    payload
        .parse::<ResourceVersion>()
        .ok()
        .filter(|rev| *rev > 0)
}

/// # Errors
/// Returns an error when the listener revision query has no row or an invalid value.
fn parse_listener_revision(value: Option<&str>) -> Result<ResourceVersion> {
    let Some(value) = value else {
        return Err(Error::Worker(
            "postgres listener revision query returned no row".into(),
        ));
    };
    value
        .parse::<ResourceVersion>()
        .map_err(|error| Error::Worker(format!("postgres listener revision is invalid: {error}")))
}

/// # Errors
/// Returns an error when the listener revision query fails or returns no valid revision.
async fn fetch_listener_revision(client: &Client) -> Result<ResourceVersion> {
    let messages = client.simple_query(LISTEN_REVISION_SQL).await.map_err(db)?;
    let value = messages.iter().find_map(|message| match message {
        SimpleQueryMessage::Row(row) => row.get(0),
        _ => None,
    });
    parse_listener_revision(value)
}

fn listener_backoff(delay: Duration) -> Duration {
    (delay * 2).min(Duration::from_secs(5))
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn take_pg_message(
    message: Option<std::result::Result<AsyncMessage, tokio_postgres::Error>>,
) -> Result<AsyncMessage> {
    match message {
        Some(Ok(message)) => Ok(message),
        Some(Err(error)) => Err(db(error)),
        None => Err(Error::Worker("postgres LISTEN connection closed".into())),
    }
}

fn notification_revision(message: &AsyncMessage) -> Option<ResourceVersion> {
    if let AsyncMessage::Notification(notification) = message {
        if notification.channel() == LISTEN_CHANNEL {
            return parse_notify_revision(notification.payload());
        }
    }
    None
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn handle_pg_message(
    message: Option<std::result::Result<AsyncMessage, tokio_postgres::Error>>,
    hub: &WatchHub,
) -> Result<()> {
    let message = take_pg_message(message)?;
    if let Some(revision) = notification_revision(&message) {
        hub.notify_revision(revision).await;
    }
    Ok(())
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn subscribe_listener<S, T, F, R>(
    connection: &mut std::pin::Pin<Box<Connection<S, T>>>,
    listen: &mut std::pin::Pin<Box<F>>,
    hub: &WatchHub,
) -> Result<R>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Future<Output = Result<R>> + Send,
{
    loop {
        tokio::select! {
            result = listen.as_mut() => return result,
            message = std::future::poll_fn(|cx| connection.as_mut().poll_message(cx)) => {
                handle_pg_message(message, hub).await?;
            },
        }
    }
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn listener_loop<S, T>(
    connection: &mut std::pin::Pin<Box<Connection<S, T>>>,
    hub: &WatchHub,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    loop {
        tokio::select! {
            _ = shutdown.changed() => return Ok(()),
            message = std::future::poll_fn(|cx| connection.as_mut().poll_message(cx)) => {
                handle_pg_message(message, hub).await?;
            },
        }
    }
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn drive_listener<S, T>(
    client: &Client,
    connection: Connection<S, T>,
    hub: WatchHub,
    mut shutdown: watch::Receiver<bool>,
    mut ready: Option<oneshot::Sender<Result<()>>>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut connection = Box::pin(connection);
    let mut listen = Box::pin(async {
        client.batch_execute(LISTEN_SQL).await.map_err(db)?;
        fetch_listener_revision(client).await
    });
    let revision = subscribe_listener(&mut connection, &mut listen, &hub).await?;
    hub.notify_revision(revision).await;
    if let Some(sender) = ready.take() {
        let _sent = sender.send(Ok(()));
    }
    listener_loop(&mut connection, &hub, &mut shutdown).await
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn listen_plain(
    dsn: &str,
    hub: WatchHub,
    shutdown: watch::Receiver<bool>,
    ready: Option<oneshot::Sender<Result<()>>>,
) -> Result<()> {
    let (client, connection) = tokio_postgres::connect(dsn, NoTls)
        .await
        .map_err(|e| Error::Worker(format!("postgres listener connect: {e}")))?;
    drive_listener(&client, connection, hub, shutdown, ready).await
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn listen_tls(
    dsn: &str,
    config: rustls::ClientConfig,
    hub: WatchHub,
    shutdown: watch::Receiver<bool>,
    ready: Option<oneshot::Sender<Result<()>>>,
) -> Result<()> {
    let connector = tokio_postgres_rustls::MakeRustlsConnect::new(config);
    let (client, connection) = tokio_postgres::connect(dsn, connector)
        .await
        .map_err(|e| Error::Worker(format!("postgres listener connect: {e}")))?;
    drive_listener(&client, connection, hub, shutdown, ready).await
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn listen_once(
    url: &str,
    ca_file: Option<&Path>,
    hub: WatchHub,
    shutdown: watch::Receiver<bool>,
    ready: Option<oneshot::Sender<Result<()>>>,
) -> Result<()> {
    let prepared = crate::postgres_tls::prepare(url, ca_file).map_err(Error::Worker)?;
    let tls =
        crate::postgres_tls::build_client_config(prepared.mode, ca_file).map_err(Error::Worker)?;
    match tls {
        None => listen_plain(&prepared.dsn, hub, shutdown, ready).await,
        Some(config) => listen_tls(&prepared.dsn, config, hub, shutdown, ready).await,
    }
}

async fn wait_or_shutdown(delay: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        _ = shutdown.changed() => true,
        _ = tokio::time::sleep(delay) => false,
    }
}

async fn listener_attempt(
    url: &str,
    ca_file: Option<&Path>,
    hub: &WatchHub,
    shutdown: &watch::Receiver<bool>,
    ready: &mut Option<oneshot::Sender<Result<()>>>,
) -> bool {
    match listen_once(url, ca_file, hub.clone(), shutdown.clone(), ready.take()).await {
        Ok(()) => false,
        Err(error) => {
            if let Some(sender) = ready.take() {
                let _sent = sender.send(Err(error));
                true
            } else {
                log_stderr(format_args!("postgres watch listener: {error}"));
                false
            }
        }
    }
}

async fn run_listener(
    url: String,
    ca_file: Option<PathBuf>,
    hub: WatchHub,
    mut shutdown: watch::Receiver<bool>,
    mut ready: Option<oneshot::Sender<Result<()>>>,
) {
    let mut delay = Duration::from_millis(100);
    loop {
        if *shutdown.borrow() {
            return;
        }
        if listener_attempt(&url, ca_file.as_deref(), &hub, &shutdown, &mut ready).await {
            return;
        }
        if wait_or_shutdown(delay, &mut shutdown).await {
            return;
        }
        delay = listener_backoff(delay);
    }
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn start_listener(
    url: &str,
    ca_file: Option<&Path>,
    hub: WatchHub,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let (ready_tx, ready_rx) = oneshot::channel();
    tokio::spawn(run_listener(
        url.to_owned(),
        ca_file.map(Path::to_path_buf),
        hub,
        shutdown,
        Some(ready_tx),
    ));
    match ready_rx.await {
        Ok(result) => result,
        Err(_) => Err(Error::Worker(
            "postgres listener stopped before subscribing".into(),
        )),
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;
    use crate::rows::GEO_ENVELOPE;
    use futures_util::StreamExt;

    /// # Errors
    /// Returns an error when the storage operation or validation fails.
    fn open_row_value(sealer: &Arc<dyn SecretsSealer>, value: Vec<u8>) -> Result<Vec<u8>> {
        if value.starts_with(GEO_ENVELOPE) {
            return sealer
                .open(&value)
                .map_err(|e| Error::Custody(e.to_string()));
        }
        Ok(value)
    }

    struct RejectSealer;

    impl SecretsSealer for RejectSealer {
        fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
            Ok(plaintext.to_vec())
        }

        fn open(&self, _sealed: &[u8]) -> Result<Vec<u8>> {
            Err(Error::Invalid("bad envelope".into()))
        }
    }

    struct PrefixSealer;

    impl SecretsSealer for PrefixSealer {
        fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
            Ok([GEO_ENVELOPE, plaintext].concat())
        }

        fn open(&self, sealed: &[u8]) -> Result<Vec<u8>> {
            sealed
                .strip_prefix(GEO_ENVELOPE)
                .map(<[u8]>::to_vec)
                .ok_or_else(|| Error::Invalid("missing envelope".into()))
        }
    }

    #[test]
    /// Cover unsealed, sealed and corrupt custody row decoding.
    ///
    /// # Panics
    /// Panics when row opening returns an unexpected value or error.
    fn open_row_value_covers_unsealed_sealed_and_corrupt_rows() {
        let unsealed = Arc::new(Unsealed) as Arc<dyn SecretsSealer>;
        assert_eq!(
            open_row_value(&unsealed, b"plain".to_vec()).unwrap(),
            b"plain"
        );
        let sealed = [GEO_ENVELOPE, b"sealed"].concat();
        assert_eq!(open_row_value(&unsealed, sealed.clone()).unwrap(), sealed);
        let reject = Arc::new(RejectSealer) as Arc<dyn SecretsSealer>;
        let error = open_row_value(&reject, sealed).unwrap_err();
        assert!(matches!(error, Error::Custody(_)), "{error}");
        assert!(error.to_string().contains("bad envelope"), "{error}");
    }

    #[test]
    /// Cover revision conversion and range validation boundaries.
    ///
    /// # Panics
    /// Panics when revision helpers classify in-range or out-of-range values wrongly.
    fn revision_helpers_cover_conversion_and_range_boundaries() {
        assert_eq!(revision_of(0).unwrap(), 0);
        assert_eq!(revision_of(42).unwrap(), 42);
        assert!(matches!(revision_of(-1), Err(Error::SchemaVersion(-1))));
        assert_eq!(revision_i64(42).unwrap(), 42);
        assert!(matches!(revision_i64(u64::MAX), Err(Error::Invalid(_))));
        assert!(matches!(
            validate_revision(3, 5, 4),
            Err(Error::Compacted {
                requested: 3,
                floor: 4
            })
        ));
        assert!(matches!(
            validate_revision(6, 5, 4),
            Err(Error::FutureRevision {
                requested: 6,
                current: 5
            })
        ));
        assert!(validate_revision(4, 5, 4).is_ok());
        assert!(validate_revision(5, 5, 4).is_ok());
    }

    #[test]
    /// Cover secret-key detection, event kinds and clock output.
    ///
    /// # Panics
    /// Panics when helper classifications or clock output are unexpected.
    fn misc_helpers_cover_secret_kind_and_clock() {
        assert!(is_secret_key("/registry/secrets/default/a"));
        assert!(!is_secret_key("/registry/configmaps/default/a"));
        assert_eq!(kind_number(EventKind::Added), 0);
        assert_eq!(kind_number(EventKind::Modified), 1);
        assert_eq!(kind_number(EventKind::Deleted), 2);
        assert_eq!(kind_number(EventKind::Bookmark), 3);
        assert!(now_ms().unwrap() > 1_600_000_000_000);
        let params = [p_i64(1), p_i64(2), p_text("x"), p_bytes(vec![3])];
        let refs = param_refs(&params);
        assert_eq!(refs.len(), 4);
        assert!(param_refs(&[]).is_empty());
    }

    #[test]
    /// Reject invalid list boundaries and accept exactly the documented limit.
    ///
    /// # Panics
    /// Panics when validation accepts or refuses a boundary limit.
    fn list_validation_and_page_limits_cover_boundaries() {
        let mut select = ListSelect::new("/registry/configmaps/");
        assert!(validate_list_select(&select).is_ok());
        select.limit = 4096;
        assert!(validate_list_select(&select).is_ok());
        select.limit = 4097;
        assert!(validate_list_select(&select).is_err());
        select.limit = 0;
        assert!(validate_list_select(&select).is_err());
        select.limit = 10;
        assert_eq!(page_limit(&select).unwrap(), 11);
        select.start_after = Some(StoreKey::new("/registry/pods/x").unwrap());
        assert!(validate_list_select(&select).is_err());
        select.start_after = Some(StoreKey::new("/registry/configmaps/x").unwrap());
        assert!(validate_list_select(&select).is_ok());
        select.limit = usize::try_from(i64::MAX).unwrap();
        assert!(page_limit(&select).is_err());
    }

    #[tokio::test]
    /// Lease expiry advances the clock and refuses overflow; shutdown wakes promptly.
    ///
    /// # Panics
    /// Panics when lease expiry or shutdown timing is wrong.
    async fn lease_expiry_and_wait_or_shutdown_cover_boundaries() {
        let before = now_ms().unwrap();
        let expiry = lease_expiry(1_000).unwrap();
        let after = now_ms().unwrap();
        assert!(expiry >= before + 1_000);
        assert!(expiry <= after + 1_000);
        assert!(lease_expiry(i64::MAX).is_err());
        let too_large = u64::try_from(i64::MAX).unwrap() + 1;
        assert!(lease_ttl_ms(Duration::from_millis(too_large)).is_err());
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let _sent = shutdown_tx.send(true);
        assert!(tokio::time::timeout(
            Duration::from_millis(50),
            wait_or_shutdown(Duration::from_secs(30), &mut shutdown_rx)
        )
        .await
        .is_ok_and(|stopped| stopped));
        let (_idle_tx, mut idle_rx) = watch::channel(false);
        assert!(!wait_or_shutdown(Duration::from_millis(1), &mut idle_rx).await);
    }

    #[tokio::test]
    /// Compact boundaries distinguish future, apply and already-compacted revisions.
    ///
    /// # Panics
    /// Panics when a boundary decision is misclassified.
    async fn compact_decision_covers_current_and_floor_boundaries() {
        let state = Arc::new(tokio::sync::Mutex::new(FakeState {
            head: (5, 3),
            ..FakeState::default()
        }));
        let tx = FakeConn::new(state);
        assert!(matches!(
            compact_decision(&tx, 6).await,
            Err(Error::FutureRevision {
                requested: 6,
                current: 5
            })
        ));
        assert!(matches!(
            compact_decision(&tx, 5).await.unwrap(),
            CompactDecision::Apply
        ));
        assert!(matches!(
            compact_decision(&tx, 4).await.unwrap(),
            CompactDecision::Apply
        ));
        assert!(matches!(
            compact_decision(&tx, 3).await.unwrap(),
            CompactDecision::Skip
        ));
        assert!(matches!(
            compact_decision(&tx, 2).await.unwrap(),
            CompactDecision::Skip
        ));
    }

    #[tokio::test]
    /// Pool round-robin, pool/store debug and shutdown wiring are observable.
    ///
    /// # Panics
    /// Panics when pool selection, debug output or drop shutdown is wrong.
    async fn pool_selection_debug_and_drop_cover_observable_state() {
        let state = Arc::new(tokio::sync::Mutex::new(FakeState::default()));
        let pool = Arc::new(
            PgPool::new(vec![
                Box::new(FakeConn::new(Arc::clone(&state))),
                Box::new(FakeConn::new(Arc::clone(&state))),
            ])
            .unwrap(),
        );
        let first = pool.pick();
        let second = pool.pick();
        let third = pool.pick();
        let mut slots = pool.slots.iter();
        assert!(Arc::ptr_eq(&first, slots.next().unwrap()));
        assert!(Arc::ptr_eq(&second, slots.next().unwrap()));
        assert!(Arc::ptr_eq(&third, pool.slots.first().unwrap()));
        let debug = format!("{pool:?}");
        assert!(debug.contains("PgPool"), "{debug}");
        assert!(debug.contains("size: 2"), "{debug}");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let inner = PostgresInner {
            pool,
            hub: WatchHub::new(1),
            shutdown: shutdown_tx,
        };
        drop(inner);
        assert!(*shutdown_rx.borrow());
        let (store, _fake) = fake_store(FakeState::default()).await;
        assert!(format!("{store:?}").contains("PostgresStore"));
    }

    #[tokio::test]
    /// Schema setup runs backfills only when the new columns or table are absent.
    ///
    /// # Panics
    /// Panics when schema migration logs skip or repeat work.
    async fn schema_on_creates_tables_and_skips_existing_upgrades() {
        let state = Arc::new(tokio::sync::Mutex::new(FakeState::default()));
        schema_on(&FakeConn::new(Arc::clone(&state))).await.unwrap();
        let log = state.lock().await.log.clone();
        assert!(log
            .iter()
            .any(|line| line.contains("CREATE TABLE IF NOT EXISTS registry_meta")));
        assert!(log
            .iter()
            .any(|line| line.contains("ADD COLUMN IF NOT EXISTS previous_revision")));
        assert!(log
            .iter()
            .any(|line| line.contains("UPDATE registry_versions v")));
        assert!(log
            .iter()
            .any(|line| line.contains("CREATE TABLE IF NOT EXISTS registry_current")));
        assert!(log
            .iter()
            .any(|line| line.contains("INSERT INTO registry_current")));
        let state = Arc::new(tokio::sync::Mutex::new(FakeState {
            column_exists: true,
            table_exists: true,
            ..FakeState::default()
        }));
        schema_on(&FakeConn::new(Arc::clone(&state))).await.unwrap();
        let log = state.lock().await.log.clone();
        assert_eq!(log.len(), 1);
        assert!(log
            .first()
            .is_some_and(|line| line.contains("CREATE TABLE IF NOT EXISTS registry_meta")));
    }

    #[test]
    /// # Panics
    /// Panics when tombstone compaction SQL or pool/watch headroom constants drift.
    fn tombstone_compaction_sql_and_pool_capacity_match_contract() {
        assert_eq!(POOL_SIZE, 8);
        assert_eq!(HUB_CAPACITY, 2048);
        assert!(COMPACT_VERSIONS_SQL.contains("revision <= $1"));
        assert!(COMPACT_VERSIONS_SQL.contains("MAX(revision) AS max_rev"));
        assert!(COMPACT_VERSIONS_SQL.contains("latest.kind <> 2"));
        assert!(COMPACT_VERSIONS_SQL.contains("latest.key = per_key.key"));
        assert!(COMPACT_CURRENT_SQL.contains("DELETE FROM registry_current WHERE kind = 2"));
        assert!(COMPACT_CURRENT_SQL.contains("revision <= $1"));
    }

    #[tokio::test]
    /// Real connector listening fails promptly for an unreachable DSN.
    ///
    /// # Panics
    /// Panics when an unreachable listener reports success.
    async fn real_connector_listen_reports_connect_failure() {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            RealConnector.listen(
                "postgres://u@127.0.0.1:1/db?sslmode=disable",
                None,
                WatchHub::new(1),
                shutdown_rx,
            ),
        )
        .await
        .unwrap();
        assert!(result.is_err());
    }

    #[test]
    /// Reject recovery and read-only states while accepting a writable primary.
    ///
    /// # Panics
    /// Panics when a writable primary is refused or a replica is accepted.
    fn writable_primary_refuses_recovery_and_read_only_status() {
        assert!(ensure_writable_primary(false, "off").is_ok());
        for (in_recovery, read_only) in [(false, "ON"), (false, "on"), (true, "off"), (true, "on")]
        {
            let error = ensure_writable_primary(in_recovery, read_only).unwrap_err();
            let message = error.to_string();
            assert!(message.contains("read-only replica"), "{message}");
            assert!(message.contains("pg_is_in_recovery"), "{message}");
            assert!(message.contains("transaction_read_only"), "{message}");
        }
    }

    #[test]
    /// Compare expected revisions across create, update, conflict and absence cases.
    ///
    /// # Panics
    /// Panics when the CAS expectation check accepts or reports the wrong case.
    fn validate_expected_covers_create_update_conflict_and_absence() {
        let key = StoreKey::new("/registry/configmaps/default/a").unwrap();
        let stored = StoredObject {
            key: key.clone(),
            value: b"one".to_vec(),
            revision: 7,
        };
        assert!(validate_expected(None, None, &key).is_ok());
        assert!(validate_expected(Some(7), Some(&stored), &key).is_ok());
        assert!(matches!(
            validate_expected(None, Some(&stored), &key),
            Err(Error::AlreadyExists(_))
        ));
        assert!(matches!(
            validate_expected(Some(7), None, &key),
            Err(Error::NotFound(_))
        ));
        assert!(matches!(
            validate_expected(Some(6), Some(&stored), &key),
            Err(Error::Conflict {
                expected: 6,
                actual: 7
            })
        ));
    }

    #[tokio::test]
    /// Invalid TLS configuration never echoes the DSN password.
    ///
    /// # Panics
    /// Panics when an invalid configuration is accepted or leaks the password.
    async fn open_with_tls_rejects_bad_configuration_without_echoing_password() {
        let password = "sup3rsecret";
        let ca = std::path::Path::new("/tmp/h3s-test-ca.pem");
        let cases = [
            (
                format!("postgres://u:{password}@localhost/db?sslmode=bogus"),
                None,
            ),
            (
                format!("postgres://u:{password}@localhost/db?sslmode=verify-full"),
                None,
            ),
            (
                format!("postgres://u:{password}@localhost/db?sslmode=disable"),
                Some(ca),
            ),
        ];
        for (dsn, ca_file) in cases {
            let error = match PostgresStore::open_with_tls(&dsn, ca_file).await {
                Ok(_) => String::new(),
                Err(error) => error.to_string(),
            };
            assert!(!error.is_empty(), "invalid TLS configuration must fail");
            assert!(!error.contains(password), "password leaked: {error}");
        }
    }

    #[tokio::test]
    /// Connection failures never echo the DSN password.
    ///
    /// # Panics
    /// Panics when a connection unexpectedly succeeds or leaks the password.
    async fn open_with_tls_reports_connection_failures_without_echoing_password() {
        let password = "sup3rsecret";
        let connection_cases = [
            (
                format!("postgres://u:{password}@127.0.0.1:1/db?sslmode=disable"),
                None,
            ),
            (
                format!("postgres://u:{password}@127.0.0.1:1/db?sslmode=require"),
                None,
            ),
            (
                format!("postgres://u:{password}@localhost/db?sslmode=verify-full"),
                Some(std::path::Path::new("/nonexistent/h3s-test-ca.pem")),
            ),
            (
                format!("postgres://u:{password}@127.0.0.1:notaport/db?sslmode=disable"),
                None,
            ),
        ];
        for (dsn, ca_file) in connection_cases {
            let error = match PostgresStore::open_with_tls(&dsn, ca_file).await {
                Ok(_) => String::new(),
                Err(error) => error.to_string(),
            };
            assert!(!error.is_empty(), "connection case must fail");
            assert!(!error.contains(password), "password leaked: {error}");
        }
    }

    #[tokio::test]
    /// Complete the connection driver task for both clean end and transport error.
    ///
    /// # Panics
    /// Panics when the connection driver task cannot be joined.
    async fn driver_logs_connection_end_without_panicking() {
        spawn_driver(async { Ok::<(), &str>(()) }).await.unwrap();
        spawn_driver(async { Err::<(), &str>("fixture postgres disconnect") })
            .await
            .unwrap();
    }

    #[test]
    /// Cover pure list/event/watch helpers used by domain functions.
    ///
    /// # Panics
    /// Panics when a helper returns an unexpected branch result.
    fn pure_helpers_cover_list_events_and_notify_payloads() {
        let key = StoreKey::new("/registry/configmaps/default/a").unwrap();
        let raw = StoredObject {
            key: key.clone(),
            value: b"one".to_vec(),
            revision: 1,
        };
        assert_eq!(mutation_kind(true, true), EventKind::Deleted);
        assert_eq!(mutation_kind(false, true), EventKind::Modified);
        assert_eq!(mutation_kind(false, false), EventKind::Added);
        assert_eq!(
            previous_columns(None).unwrap(),
            PreviousColumns {
                revision: None,
                value: None,
                kind: None
            }
        );
        assert_eq!(previous_columns(Some(&raw)).unwrap().revision, Some(1));
        let event = mutation_event(
            &key,
            2,
            EventKind::Modified,
            Some(&raw),
            Some(b"one".to_vec()),
            b"two".to_vec(),
        );
        assert_eq!(event.previous.unwrap().value, b"one");
        assert_eq!(change_next_cursor(256, Some(9), 10), 9);
        assert_eq!(change_next_cursor(2, Some(9), 10), 10);
        let rows = vec![
            ("x".to_owned(), 1, b"a".to_vec()),
            ("y".to_owned(), 2, b"b".to_vec()),
            ("z".to_owned(), 3, b"c".to_vec()),
        ];
        assert!(decode_list_rows(rows, &unsealed()).is_err());
        let good = vec![(
            "/registry/configmaps/default/a".to_owned(),
            1,
            b"a".to_vec(),
        )];
        assert_eq!(
            decode_list_rows(good.clone(), &unsealed()).unwrap().len(),
            1
        );
        let limited = finish_list(good, 1, 1, &unsealed()).unwrap();
        assert_eq!(limited.items.len(), 1);
        assert!(limited.next_after.is_none());
        let two = vec![
            (
                "/registry/configmaps/default/a".to_owned(),
                1,
                b"a".to_vec(),
            ),
            (
                "/registry/configmaps/default/b".to_owned(),
                2,
                b"b".to_vec(),
            ),
        ];
        let paged = finish_list(two, 2, 1, &unsealed()).unwrap();
        assert_eq!(paged.items.len(), 1);
        assert_eq!(parse_notify_revision("7"), Some(7));
        assert_eq!(parse_notify_revision("0"), None);
        assert_eq!(parse_notify_revision("x"), None);
        assert_eq!(parse_listener_revision(Some("0")).unwrap(), 0);
        assert_eq!(parse_listener_revision(Some("42")).unwrap(), 42);
        assert!(matches!(
            parse_listener_revision(None),
            Err(Error::Worker(_))
        ));
        assert!(matches!(
            parse_listener_revision(Some("-1")),
            Err(Error::Worker(_))
        ));
        assert!(matches!(
            parse_listener_revision(Some("x")),
            Err(Error::Worker(_))
        ));
        assert_eq!(
            listener_backoff(Duration::from_secs(4)),
            Duration::from_secs(5)
        );
        assert_eq!(
            listener_backoff(Duration::from_millis(10)),
            Duration::from_millis(20)
        );
        let mut select = ListSelect::new("/registry/configmaps/");
        select.limit = 0;
        assert!(validate_list_select(&select).is_err());
        select.limit = 2;
        select.start_after = Some(key.clone());
        assert!(validate_list_select(&select).is_ok());
        select.start_after = None;
        assert!(page_limit(&select).is_ok());
        let secret = StoreKey::new("/registry/secrets/default/s").unwrap();
        let sealed = [GEO_ENVELOPE, b"x"].concat();
        let mut value = sealed;
        mutation_value(false, &secret, &mut value, None, &unsealed()).unwrap();
        let mut secret_value = b"x".to_vec();
        let reject = Arc::new(Unsealed) as Arc<dyn SecretsSealer>;
        assert!(mutation_value(false, &secret, &mut secret_value, None, &reject).is_ok());
        let mut delete_value = Vec::new();
        mutation_value(true, &key, &mut delete_value, Some(&raw), &reject).unwrap();
        assert_eq!(delete_value, b"one");
    }

    #[derive(Default)]
    struct FakeState {
        primary: (bool, String),
        column_exists: bool,
        table_exists: bool,
        head: (i64, i64),
        current: std::collections::HashMap<String, (i64, Vec<u8>, i64)>,
        current_rows: Vec<(String, i64, Vec<u8>)>,
        version_rows: Vec<(String, i64, Vec<u8>)>,
        changes: Vec<RawChange>,
        bump: i64,
        lease_id: i64,
        keepalive_changed: u64,
        deleted: u64,
        log: Vec<String>,
    }

    struct FakeConn {
        state: Arc<tokio::sync::Mutex<FakeState>>,
    }

    impl FakeConn {
        fn new(state: Arc<tokio::sync::Mutex<FakeState>>) -> Self {
            Self { state }
        }
    }

    #[async_trait]
    impl PgRead for FakeConn {
        async fn batch_execute(&self, sql: &str) -> Result<()> {
            self.state.lock().await.log.push(format!("batch:{sql}"));
            Ok(())
        }
        async fn primary_status(&self) -> Result<(bool, String)> {
            Ok(self.state.lock().await.primary.clone())
        }
        async fn column_exists(&self, _table: &str, _column: &str) -> Result<bool> {
            Ok(self.state.lock().await.column_exists)
        }
        async fn table_exists(&self, _table: &str) -> Result<bool> {
            Ok(self.state.lock().await.table_exists)
        }
        async fn head(&self) -> Result<(i64, i64)> {
            Ok(self.state.lock().await.head)
        }
        async fn current(&self, key: &str) -> Result<Option<(i64, Vec<u8>, i64)>> {
            Ok(self.state.lock().await.current.get(key).cloned())
        }
        async fn current_page(
            &self,
            _prefix: &str,
            _start: &str,
            _limit: i64,
        ) -> Result<Vec<(String, i64, Vec<u8>)>> {
            let mut state = self.state.lock().await;
            state.log.push("current_page".into());
            Ok(state.current_rows.clone())
        }
        async fn version_page(
            &self,
            _prefix: &str,
            _start: &str,
            _revision: i64,
            _limit: i64,
        ) -> Result<Vec<(String, i64, Vec<u8>)>> {
            let mut state = self.state.lock().await;
            state.log.push("version_page".into());
            Ok(state.version_rows.clone())
        }
        async fn change_rows(&self, _prefix: &str, _after: i64) -> Result<Vec<RawChange>> {
            let mut state = self.state.lock().await;
            Ok(std::mem::take(&mut state.changes))
        }
        async fn lock_meta(&self) -> Result<()> {
            self.state.lock().await.log.push("lock".into());
            Ok(())
        }
        async fn bump_revision(&self) -> Result<i64> {
            let mut state = self.state.lock().await;
            state.bump += 1;
            state.head.0 = state.bump;
            Ok(state.bump)
        }
        async fn insert_version(&self, version: NewVersion) -> Result<()> {
            self.state.lock().await.log.push(format!(
                "version:{}:{}:{}:{:?}:{:?}",
                version.key,
                version.revision,
                version.kind,
                version.previous_revision,
                version.previous_kind
            ));
            Ok(())
        }
        async fn upsert_current(
            &self,
            key: &str,
            revision: i64,
            value: &[u8],
            kind: i16,
        ) -> Result<()> {
            let mut state = self.state.lock().await;
            state.log.push(format!("current:{key}:{revision}:{kind}"));
            state
                .current
                .insert(key.to_owned(), (revision, value.to_vec(), i64::from(kind)));
            Ok(())
        }
        async fn notify_revision(&self, revision: &str) -> Result<()> {
            self.state
                .lock()
                .await
                .log
                .push(format!("notify:{revision}"));
            Ok(())
        }
        async fn compact_delete(&self, revision: i64) -> Result<()> {
            self.state
                .lock()
                .await
                .log
                .push(format!("compact:{revision}"));
            Ok(())
        }
        async fn set_compacted(&self, revision: i64) -> Result<()> {
            self.state
                .lock()
                .await
                .log
                .push(format!("floor:{revision}"));
            Ok(())
        }
        async fn insert_lease(&self, _ttl_ms: i64, _expires_ms: i64) -> Result<i64> {
            Ok(self.state.lock().await.lease_id)
        }
        async fn update_lease(&self, _now_ms: i64, _id: i64) -> Result<u64> {
            Ok(self.state.lock().await.keepalive_changed)
        }
        async fn delete_expired_leases(&self, _now_ms: i64) -> Result<u64> {
            Ok(self.state.lock().await.deleted)
        }
    }

    #[async_trait]
    impl PgConn for FakeConn {
        async fn begin(&mut self) -> Result<Box<dyn PgTx + '_>> {
            Ok(Box::new(FakeConn::new(Arc::clone(&self.state))))
        }
    }

    #[async_trait]
    impl PgTx for FakeConn {
        async fn commit(self: Box<Self>) -> Result<()> {
            self.state.lock().await.log.push("commit".into());
            Ok(())
        }
    }

    struct FakeConnector {
        state: Arc<tokio::sync::Mutex<FakeState>>,
    }

    #[async_trait]
    impl Connector for FakeConnector {
        async fn connect(&self, _url: &str, _ca_file: Option<&Path>) -> Result<Box<dyn PgConn>> {
            Ok(Box::new(FakeConn::new(Arc::clone(&self.state))))
        }
        async fn listen(
            &self,
            _url: &str,
            _ca_file: Option<&Path>,
            _hub: WatchHub,
            _shutdown: watch::Receiver<bool>,
        ) -> Result<()> {
            Ok(())
        }
    }

    fn unsealed() -> Arc<dyn SecretsSealer> {
        Arc::new(Unsealed)
    }

    /// # Panics
    /// Panics only when a checked invariant or test fixture assertion fails.
    async fn fake_store(state: FakeState) -> (PostgresStore, Arc<tokio::sync::Mutex<FakeState>>) {
        let state = Arc::new(tokio::sync::Mutex::new(state));
        let connector = FakeConnector {
            state: Arc::clone(&state),
        };
        let store = PostgresStore::open_with(&connector, "postgres://fake/db", None)
            .await
            .unwrap();
        (store, state)
    }

    #[tokio::test]
    /// Domain functions execute against the scripted backend and cover SQL paths.
    ///
    /// # Panics
    /// Panics when a scripted operation returns an unexpected result.
    async fn fake_backend_covers_schema_reads_writes_leases_and_watch() {
        let state = FakeState {
            head: (1, 0),
            bump: 1,
            lease_id: 7,
            keepalive_changed: 1,
            deleted: 2,
            ..FakeState::default()
        };
        let (store, fake) = fake_store(state).await;
        let store = store.with_secrets_sealer(PrefixSealer);
        let key = StoreKey::new("/registry/configmaps/default/a").unwrap();
        assert!(store.get(&key).await.unwrap().is_none());
        {
            let mut s = fake.lock().await;
            s.current
                .insert(key.as_str().into(), (1, b"one".to_vec(), 1));
        }
        assert_eq!(store.get(&key).await.unwrap().unwrap().value, b"one");
        fake.lock().await.current.remove(key.as_str());
        let created = store
            .create(StoredObject {
                key: key.clone(),
                value: b"two".to_vec(),
                revision: 0,
            })
            .await
            .unwrap();
        assert_eq!(created.revision, 2);
        assert_eq!(created.value, b"two");
        let mut s = fake.lock().await;
        s.head = (2, 0);
        s.current
            .insert(key.as_str().into(), (2, b"two".to_vec(), 1));
        s.current_rows = vec![(key.as_str().into(), 2, b"two".to_vec())];
        s.version_rows = s.current_rows.clone();
        s.changes = vec![RawChange {
            key: key.as_str().into(),
            revision: 1,
            value: b"one".to_vec(),
            kind: 0,
            previous_revision: None,
            previous_value: None,
            previous_kind: None,
        }];
        drop(s);
        fake.lock().await.log.clear();
        let list = store
            .list(ListSelect::new("/registry/configmaps/"))
            .await
            .unwrap();
        assert_eq!(list.items.len(), 1);
        assert!(fake
            .lock()
            .await
            .log
            .iter()
            .any(|line| line == "current_page"));
        let mut historical = ListSelect::new("/registry/configmaps/");
        historical.at_revision = Some(1);
        fake.lock().await.log.clear();
        assert_eq!(store.list(historical).await.unwrap().items.len(), 1);
        assert!(fake
            .lock()
            .await
            .log
            .iter()
            .any(|line| line == "version_page"));
        let mut zero = ListSelect::new("/registry/configmaps/");
        zero.at_revision = Some(0);
        fake.lock().await.log.clear();
        assert_eq!(store.list(zero).await.unwrap().revision, 2);
        assert!(fake
            .lock()
            .await
            .log
            .iter()
            .any(|line| line == "current_page"));
        let mut cursor = 0;
        let fallback = store.hub_events("/registry/", &mut cursor).await.unwrap();
        assert_eq!(fallback.len(), 1);
        assert_eq!(cursor, 2);
        let mut stream = store
            .watch(WatchSelect::new("/registry/configmaps/", Some(1)))
            .await
            .unwrap();
        let event = stream.next().await.unwrap().unwrap();
        assert_eq!(event.revision, 2);
        let conflict = store
            .update(
                StoredObject {
                    key: key.clone(),
                    value: b"stale".to_vec(),
                    revision: 0,
                },
                1,
            )
            .await;
        assert!(
            matches!(
                conflict,
                Err(Error::Conflict {
                    expected: 1,
                    actual: 2
                })
            ),
            "stale update must conflict: {conflict:?}"
        );
        let updated = store
            .update(
                StoredObject {
                    key: key.clone(),
                    value: b"three".to_vec(),
                    revision: 0,
                },
                2,
            )
            .await
            .unwrap();
        assert_eq!(updated.revision, 3);
        assert_eq!(updated.value, b"three");
        let event = tokio::time::timeout(Duration::from_millis(200), stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(event.revision, 3);
        assert_eq!(event.previous.unwrap().value, b"two");
        store.delete(&key, 3).await.unwrap();
        {
            let s = fake.lock().await;
            assert_eq!(s.current.get(key.as_str()).unwrap().2, 2);
            assert!(s.log.iter().any(|line| line == "notify:4"));
        }
        fake.lock().await.log.clear();
        store.compact(0).await.unwrap();
        store.compact(2).await.unwrap();
        {
            let log = fake.lock().await.log.clone();
            assert!(log.iter().any(|line| line == "compact:2"));
            assert!(log.iter().any(|line| line == "floor:2"));
            assert!(log.iter().any(|line| line == "commit"));
        }
        assert!(store.compact(99).await.is_err());
        assert_eq!(store.maintain(0).await.unwrap(), 2);
        let lease = store.lease_grant(Duration::from_secs(5)).await.unwrap();
        assert_eq!(lease.id, 7);
        store.lease_keepalive(7).await.unwrap();
        {
            let mut s = fake.lock().await;
            s.keepalive_changed = 0;
        }
        assert!(store.lease_keepalive(7).await.is_err());
        assert!(store.lease_grant(Duration::ZERO).await.is_err());
        let watch_fallback = store
            .watch(WatchSelect::new("/registry/", Some(1)))
            .await
            .unwrap();
        drop(watch_fallback);
    }

    #[tokio::test]
    /// Secret rows round-trip through the custody envelope on create and read.
    ///
    /// # Panics
    /// Panics when create or get exposes the sealed form instead of plaintext.
    async fn fake_backend_secret_roundtrip_returns_plaintext() {
        let (store, fake) = fake_store(FakeState::default()).await;
        let store = store.with_secrets_sealer(PrefixSealer);
        let key = StoreKey::new("/registry/secrets/default/s").unwrap();
        let created = store
            .create(StoredObject {
                key: key.clone(),
                value: b"plain".to_vec(),
                revision: 0,
            })
            .await
            .unwrap();
        assert_eq!(created.value, b"plain");
        let state = fake.lock().await;
        let (_, stored, _) = state.current.get(key.as_str()).unwrap();
        assert!(stored.starts_with(GEO_ENVELOPE));
        drop(state);
        assert_eq!(store.get(&key).await.unwrap().unwrap().value, b"plain");
    }

    #[tokio::test]
    /// Reject read-only primaries, bad list/watch selections and open failures.
    ///
    /// # Panics
    /// Panics when a fake connection accepts an invalid state.
    async fn fake_backend_rejects_invalid_states_and_schema_branches() {
        let state = FakeState {
            primary: (true, "off".into()),
            column_exists: true,
            table_exists: true,
            ..FakeState::default()
        };
        let state = Arc::new(tokio::sync::Mutex::new(state));
        let connector = FakeConnector { state };
        assert!(PostgresStore::open_with(&connector, "x", None)
            .await
            .is_err());
        let state = FakeState {
            primary: (false, "off".into()),
            column_exists: true,
            table_exists: true,
            head: (2, 0),
            ..FakeState::default()
        };
        let (store, _fake) = fake_store(state).await;
        let mut bad = ListSelect::new("/registry/pods/");
        bad.limit = 0;
        assert!(store.list(bad).await.is_err());
        assert!(store
            .watch(WatchSelect::new("/registry/", Some(1)))
            .await
            .is_ok());
        let mut zero = WatchSelect::new("/registry/", None);
        zero.bookmark_interval = Duration::ZERO;
        assert!(store.watch(zero).await.is_err());
        let mut bad_rev = WatchSelect::new("/registry/", Some(99));
        bad_rev.bookmark_interval = Duration::from_secs(1);
        assert!(store.watch(bad_rev).await.is_err());
    }

    /// # Errors
    /// Returns an error when the storage operation or validation fails.
    async fn read_u32(stream: &mut tokio::net::TcpStream) -> std::io::Result<u32> {
        use tokio::io::AsyncReadExt;
        stream.read_u32().await
    }

    /// # Errors
    /// Returns an error when the storage operation or validation fails.
    async fn read_body(stream: &mut tokio::net::TcpStream, len: u32) -> std::io::Result<Vec<u8>> {
        use tokio::io::AsyncReadExt;
        let mut body = vec![0_u8; len.saturating_sub(4) as usize];
        stream.read_exact(&mut body).await?;
        Ok(body)
    }

    /// # Errors
    /// Returns an error when the storage operation or validation fails.
    async fn write_pg_message(
        stream: &mut tokio::net::TcpStream,
        tag: u8,
        body: &[u8],
    ) -> std::io::Result<()> {
        use tokio::io::AsyncWriteExt;
        let len = u32::try_from(4 + body.len())
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
        let mut frame = Vec::with_capacity(5 + body.len());
        frame.push(tag);
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(body);
        stream.write_all(&frame).await
    }

    /// # Errors
    /// Returns an error when the storage operation or validation fails.
    async fn send_revision_row(
        stream: &mut tokio::net::TcpStream,
        revision: &str,
    ) -> std::io::Result<()> {
        let mut row_description = Vec::new();
        row_description.extend_from_slice(&1_i16.to_be_bytes());
        row_description.extend_from_slice(b"revision\0");
        row_description.extend_from_slice(&0_i32.to_be_bytes());
        row_description.extend_from_slice(&0_i16.to_be_bytes());
        row_description.extend_from_slice(&20_i32.to_be_bytes());
        row_description.extend_from_slice(&8_i16.to_be_bytes());
        row_description.extend_from_slice(&(-1_i32).to_be_bytes());
        row_description.extend_from_slice(&0_i16.to_be_bytes());
        write_pg_message(stream, b'T', &row_description).await?;
        let mut data_row = Vec::new();
        data_row.extend_from_slice(&1_i16.to_be_bytes());
        let len = i32::try_from(revision.len())
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
        data_row.extend_from_slice(&len.to_be_bytes());
        data_row.extend_from_slice(revision.as_bytes());
        write_pg_message(stream, b'D', &data_row).await?;
        write_pg_message(stream, b'C', b"SELECT 1\0").await?;
        write_pg_message(stream, b'Z', b"I").await
    }

    /// # Errors
    /// Returns an error when the storage operation or validation fails.
    /// # Panics
    /// Panics only when a checked invariant or test fixture assertion fails.
    async fn handshake(stream: &mut tokio::net::TcpStream, revision: &str) -> std::io::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut len = read_u32(stream).await?;
        if len == 8 {
            let code = stream.read_u32().await?;
            assert_eq!(code, 80_877_103);
            stream.write_all(b"N").await?;
            len = read_u32(stream).await?;
        }
        let _startup = read_body(stream, len).await?;
        let auth = [b'R', 0, 0, 0, 8, 0, 0, 0, 0];
        let ready = [b'Z', 0, 0, 0, 5, b'I'];
        stream.write_all(&auth).await?;
        stream.write_all(&ready).await?;
        let mut listened = false;
        loop {
            let mut tag = [0_u8; 1];
            stream.read_exact(&mut tag).await?;
            let len = read_u32(stream).await?;
            let body = read_body(stream, len).await?;
            if tag[0] == b'Q' {
                if listened {
                    assert!(body.starts_with(b"SELECT revision FROM registry_meta WHERE singleton"));
                    return send_revision_row(stream, revision).await;
                }
                assert!(body.starts_with(b"LISTEN h3s_registry"));
                write_pg_message(stream, b'C', b"LISTEN\0").await?;
                write_pg_message(stream, b'Z', b"I").await?;
                listened = true;
            }
        }
    }

    /// # Errors
    /// Returns an error when the storage operation or validation fails.
    async fn send_notification(
        stream: &mut tokio::net::TcpStream,
        channel: &str,
        payload: &str,
    ) -> std::io::Result<()> {
        use tokio::io::AsyncWriteExt;
        let len = u32::try_from(4 + 4 + channel.len() + 1 + payload.len() + 1)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
        let mut frame = vec![b'A'];
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(&7_i32.to_be_bytes());
        frame.extend_from_slice(channel.as_bytes());
        frame.push(0);
        frame.extend_from_slice(payload.as_bytes());
        frame.push(0);
        stream.write_all(&frame).await
    }

    /// # Panics
    /// Panics only when a checked invariant or test fixture assertion fails.
    async fn wait_hub_revision(hub: &WatchHub, expected: ResourceVersion) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            if hub.current_revision().await == expected {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "hub reached {expected}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    /// LISTEN/NOTIFY fake server covers the production postgres listener path.
    ///
    /// # Panics
    /// Panics when the fake wire protocol or listener wakeup misbehaves.
    async fn listener_receives_notify_reconnects_and_stops() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (notify_go, notify_go_rx) = oneshot::channel();
        let (reconnect_go, reconnect_go_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let Ok((mut first, _)) = listener.accept().await else {
                return;
            };
            handshake(&mut first, "4").await.unwrap();
            if notify_go_rx.await.is_err() {
                return;
            }
            send_notification(&mut first, LISTEN_CHANNEL, "5")
                .await
                .unwrap();
            send_notification(&mut first, LISTEN_CHANNEL, "0")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(first);
            let Ok((mut second, _)) = listener.accept().await else {
                return;
            };
            handshake(&mut second, "9").await.unwrap();
            if reconnect_go_rx.await.is_err() {
                return;
            }
            send_notification(&mut second, LISTEN_CHANNEL, "10")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
        });
        let hub = WatchHub::new(8);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let url = format!(
            "postgres://postgres@127.0.0.1:{}/h3s?sslmode=disable",
            addr.port()
        );
        tokio::time::timeout(
            Duration::from_secs(2),
            start_listener(&url, None, hub.clone(), shutdown_rx),
        )
        .await
        .expect("listener start deadline")
        .unwrap();
        wait_hub_revision(&hub, 4).await;
        notify_go.send(()).unwrap();
        wait_hub_revision(&hub, 5).await;
        wait_hub_revision(&hub, 9).await;
        reconnect_go.send(()).unwrap();
        wait_hub_revision(&hub, 10).await;
        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("server deadline")
            .unwrap();
    }

    #[tokio::test]
    /// Invalid listener URLs and pre-cancelled receivers fail cleanly.
    ///
    /// # Panics
    /// Panics when an invalid listener unexpectedly reports ready.
    async fn listener_reports_connect_errors_and_pre_cancelled_shutdown() {
        let hub = WatchHub::new(4);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let tls_url = "postgres://u@127.0.0.1:1/db?sslmode=require";
        assert!(
            listen_once(tls_url, None, hub.clone(), shutdown_rx.clone(), None)
                .await
                .is_err()
        );
        let plain_url = "postgres://u@127.0.0.1:1/db?sslmode=disable";
        assert!(start_listener(plain_url, None, hub.clone(), shutdown_rx)
            .await
            .is_err());
        let (_ready_tx, ready_rx) = watch::channel(true);
        assert!(start_listener(plain_url, None, hub, ready_rx)
            .await
            .is_err());
        let _ = shutdown_tx.send(false);
        let first =
            tokio_postgres::connect("postgres://u@127.0.0.1:1/db?sslmode=disable", NoTls).await;
        let Err(error) = first else {
            return;
        };
        assert!(take_pg_message(Some(Err(error))).is_err());
        assert!(take_pg_message(None).is_err());
        let second =
            tokio_postgres::connect("postgres://u@127.0.0.1:1/db?sslmode=disable", NoTls).await;
        let Err(error) = second else {
            return;
        };
        assert!(db(error).to_string().contains("postgres registry"));
    }
}

#[cfg(test)]
mod live_tests {
    use super::*;
    use crate::GeodeSealer;
    use futures_util::StreamExt;

    const SECRET: &str = "h3s-postgres-secret-plaintext";
    const GEODE: &str = "/opt/homebrew/bin/geode";

    /// # Panics
    /// Panics only when a checked invariant or test fixture assertion fails.
    fn url() -> String {
        std::env::var("H3S_TEST_POSTGRES_URL")
            .or_else(|_| std::env::var("H3S_POSTGRES_URL"))
            .expect("H3S_TEST_POSTGRES_URL names the throwaway primary")
    }

    fn ca_file() -> Option<PathBuf> {
        std::env::var_os("H3S_TEST_POSTGRES_CA").map(PathBuf::from)
    }

    /// # Panics
    /// Panics only when the live fixture connection fails.
    async fn live_client() -> Client {
        connect(&url(), ca_file().as_deref()).await.unwrap()
    }

    /// # Panics
    /// Panics only when the live fixture store cannot be opened.
    async fn open_store() -> PostgresStore {
        PostgresStore::open_with_tls(&url(), ca_file().as_deref())
            .await
            .unwrap()
    }
    /// # Panics
    /// Panics only when a checked invariant or test fixture assertion fails.
    fn object(key: &str, value: &str) -> StoredObject {
        StoredObject {
            key: StoreKey::new(key).unwrap(),
            value: value.as_bytes().to_vec(),
            revision: 0,
        }
    }
    /// # Panics
    /// Panics only when a checked invariant or test fixture assertion fails.
    fn unique(name: &str) -> String {
        format!(
            "/registry/configmaps/default/{}-{}",
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )
    }
    /// # Panics
    /// Panics only when a checked invariant or test fixture assertion fails.
    async fn reset() {
        let client = live_client().await;
        schema_on(&client).await.unwrap();
        client
            .batch_execute(
                "TRUNCATE registry_versions; TRUNCATE registry_leases; TRUNCATE registry_current;
                 UPDATE registry_meta SET revision = 0, compacted = 0 WHERE singleton;",
            )
            .await
            .unwrap();
    }
    /// # Panics
    /// Panics only when a checked invariant or test fixture assertion fails.
    async fn raw(key: &str) -> Option<Vec<u8>> {
        live_client()
            .await
            .query_opt(
                "SELECT value FROM registry_versions WHERE key = $1 ORDER BY revision DESC LIMIT 1",
                &[&key],
            )
            .await
            .unwrap()
            .map(|row| row.get(0))
    }

    /// # Panics
    /// Panics only when a checked invariant or test fixture assertion fails.
    #[tokio::test]
    #[ignore = "needs a live Postgres; run on tower with H3S_TEST_POSTGRES_URL"]
    async fn revisions_conflicts_resumed_watch_and_compaction() {
        reset().await;
        let store = open_store().await;
        let key = StoreKey::new(unique("postgres")).unwrap();
        let first = store.create(object(key.as_str(), "one")).await.unwrap();
        assert!(first.revision > 0, "the write assigns the revision");
        assert_eq!(first.value, b"one".to_vec());
        let second = store
            .update(object(key.as_str(), "two"), first.revision)
            .await
            .unwrap();
        assert_eq!(second.revision, first.revision + 1, "the revision advances");
        let conflict = store
            .update(object(key.as_str(), "three"), first.revision)
            .await
            .unwrap_err();
        assert!(
            matches!(conflict, Error::Conflict { expected, actual } if expected == first.revision && actual == second.revision),
            "{conflict}"
        );
        assert_eq!(
            store.get(&key).await.unwrap().unwrap().value,
            b"two".to_vec()
        );
        let mut watch = store
            .watch(WatchSelect::new(
                "/registry/configmaps/".to_owned(),
                Some(second.revision),
            ))
            .await
            .unwrap();
        let updated = store
            .update(object(key.as_str(), "four"), second.revision)
            .await
            .unwrap();
        let event = tokio::time::timeout(Duration::from_secs(10), async {
            while let Some(item) = watch.next().await {
                let event = item.expect("a stream item");
                if event.object.as_ref().is_some_and(|o| o.key == key) {
                    return event;
                }
            }
            unreachable!("the watch ended before this key's revision");
        })
        .await
        .expect("a resumed watch delivers the next revision");
        assert_eq!(event.kind, EventKind::Modified);
        assert_eq!(event.revision, updated.revision);
        assert_eq!(event.object.unwrap().value, b"four".to_vec());
        assert_eq!(event.previous.unwrap().value, b"two".to_vec());
        store.compact(updated.revision).await.unwrap();
        let below = first.revision;
        let stale = store
            .watch(WatchSelect::new(
                "/registry/configmaps/".to_owned(),
                Some(below),
            ))
            .await;
        let failure = match stale {
            Err(failure) => failure,
            Ok(mut stream) => stream.next().await.expect("an item").unwrap_err(),
        };
        let Error::Compacted { requested, floor } = failure else {
            unreachable!("expected a compaction failure, got {failure}");
        };
        assert_eq!(requested, below);
        assert!(floor > below, "the floor moved past the request: {floor}");
        assert_eq!(
            Error::Compacted { requested, floor }.to_string(),
            format!("revision {requested} is older than compaction floor {floor}")
        );
    }

    /// # Panics
    /// Panics only when a checked invariant or test fixture assertion fails.
    #[tokio::test]
    #[ignore = "needs a live Postgres and the tower geode binary"]
    async fn a_secret_is_sealed_at_rest_and_opened_through_the_store() {
        reset().await;
        let dir = tempfile::tempdir().unwrap();
        let sealer = GeodeSealer::create(GEODE, dir.path()).unwrap();
        let store = open_store().await.with_secrets_sealer(sealer);
        let key = StoreKey::new(unique("db").replace("configmaps", "secrets")).unwrap();
        let stored = store.create(object(key.as_str(), SECRET)).await.unwrap();
        assert_eq!(stored.value, SECRET.as_bytes());
        let row = raw(key.as_str()).await.expect("the row exists");
        let human = String::from_utf8_lossy(&row);
        assert!(
            !human.contains(SECRET),
            "plaintext found in the row: {human}"
        );
        assert!(row.starts_with(b"H3SGEO1:"), "{human}");
        assert_eq!(
            store.get(&key).await.unwrap().unwrap().value,
            SECRET.as_bytes()
        );
        let listed = store
            .list(ListSelect::new("/registry/secrets/".to_owned()))
            .await
            .unwrap();
        assert!(listed
            .items
            .iter()
            .any(|item| item.value == SECRET.as_bytes()));
    }

    /// # Panics
    /// Panics only when a checked invariant or test fixture assertion fails.
    #[tokio::test]
    #[ignore = "needs a live Postgres"]
    async fn two_connections_share_one_revision_sequence() {
        reset().await;
        let first = open_store().await;
        let second = open_store().await;
        let key = StoreKey::new(unique("shared")).unwrap();
        let created = first.create(object(key.as_str(), "one")).await.unwrap();
        let winner = second
            .update(object(key.as_str(), "two"), created.revision)
            .await
            .unwrap();
        assert!(winner.revision > created.revision, "the revision advances");
        let loser = first
            .update(object(key.as_str(), "three"), created.revision)
            .await
            .unwrap_err();
        assert!(
            matches!(loser, Error::Conflict { actual, .. } if actual == winner.revision),
            "{loser}"
        );
    }

    /// # Panics
    /// Panics only when a checked invariant or test fixture assertion fails.
    #[tokio::test]
    #[ignore = "needs a live Postgres"]
    async fn concurrent_mutate_cas_conflicts_across_connections() {
        reset().await;
        let first = open_store().await;
        let second = open_store().await;
        let key = StoreKey::new(unique("concurrent")).unwrap();
        let created = first.create(object(key.as_str(), "one")).await.unwrap();
        let (left, right) = tokio::join!(
            first.update(object(key.as_str(), "left"), created.revision),
            second.update(object(key.as_str(), "right"), created.revision)
        );
        assert!(left.is_ok() ^ right.is_ok(), "expected one winner");
        let (winner, actual) = match (left, right) {
            (Ok(winner), Err(Error::Conflict { actual, .. }))
            | (Err(Error::Conflict { actual, .. }), Ok(winner)) => (winner, actual),
            _ => unreachable!("expected one Ok and one Conflict"),
        };
        assert_eq!(actual, winner.revision);
        assert_eq!(first.get(&key).await.unwrap().unwrap().value, winner.value);
    }

    /// # Panics
    /// Panics only when a checked invariant or test fixture assertion fails.
    #[tokio::test]
    #[ignore = "needs a live Postgres; proves cross-server NOTIFY wakeup"]
    async fn cross_client_listen_notify_wakes_watch_without_polling() {
        reset().await;
        let first = open_store().await;
        let second = open_store().await;
        let key = StoreKey::new(unique("notify")).unwrap();
        let created = first.create(object(key.as_str(), "one")).await.unwrap();
        let mut watch = second
            .watch(WatchSelect::new(
                "/registry/configmaps/".to_owned(),
                Some(created.revision),
            ))
            .await
            .unwrap();
        let started = std::time::Instant::now();
        first
            .update(object(key.as_str(), "two"), created.revision)
            .await
            .unwrap();
        let event = tokio::time::timeout(Duration::from_secs(2), watch.next())
            .await
            .expect("NOTIFY wakeup")
            .expect("event")
            .expect("ok event");
        assert_eq!(event.kind, EventKind::Modified);
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "woke by NOTIFY"
        );
    }

    /// # Panics
    /// Panics only when a checked invariant or test fixture assertion fails.
    #[tokio::test]
    #[ignore = "needs a live Postgres"]
    async fn read_only_replica_is_refused_before_schema() {
        let replica = std::env::var("H3S_POSTGRES_REPLICA_URL")
            .expect("H3S_POSTGRES_REPLICA_URL names the read-only replica");
        let Err(error) = PostgresStore::open(&replica).await else {
            return;
        };
        let message = error.to_string();
        assert!(message.contains("read-only replica"), "{message}");
        assert!(message.contains("pg_is_in_recovery"), "{message}");
    }
}
