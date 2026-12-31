//! SQLite registry: a single durable writer, a WAL reader pool, and an
//! in-process [`WatchHub`] fed by committed mutations.

use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use rusqlite::{
    params, Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::rows::{
    decode_change_row, decode_pre_image, decode_row_value, is_secret_key, RawChange,
};
use crate::watch_hub::{RingRead, WatchHub};
use crate::{
    validate_expected, validate_prefix, validate_revision, Error, EventKind, Lease, LeaseId,
    ListSelect, ObjectList, ResourceVersion, Result, SecretsSealer, Storage, StoreKey,
    StoredObject, Unsealed, WatchEvent, WatchSelect, WatchStream,
};

/// SQLite registry handle backed by a writer, WAL readers and a watch hub.
#[derive(Clone)]
pub struct SqliteStore {
    writer: Arc<Mutex<Connection>>,
    readers: ReaderPool,
    secrets: Arc<dyn SecretsSealer>,
    hub: WatchHub,
}

impl fmt::Debug for SqliteStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqliteStore").finish_non_exhaustive()
    }
}

const READER_POOL_SIZE: usize = 4;
const HUB_CAPACITY: usize = 2048;
const WATCH_SAFETY_POLL: Duration = Duration::from_secs(3);
const COMPACT_VERSIONS_SQL: &str = "
DELETE FROM registry_versions
WHERE revision <= ?1
  AND revision NOT IN (
    SELECT latest.revision
    FROM registry_versions AS latest
    JOIN (
      SELECT key, MAX(revision) AS max_rev
      FROM registry_versions
      WHERE revision <= ?1
      GROUP BY key
    ) AS per_key
      ON latest.key = per_key.key AND latest.revision = per_key.max_rev
    WHERE latest.kind <> 2
  )";
const COMPACT_CURRENT_SQL: &str = "DELETE FROM registry_current WHERE kind = 2 AND revision <= ?1";
const APPLICATION_ID: i64 = 0x4833_5331;
const SCHEMA_V2: &str = "
CREATE TABLE IF NOT EXISTS registry_meta (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1), revision INTEGER NOT NULL,
    compacted INTEGER NOT NULL);
INSERT OR IGNORE INTO registry_meta VALUES(1,0,0);
CREATE TABLE IF NOT EXISTS registry_versions (
    key TEXT NOT NULL, revision INTEGER NOT NULL UNIQUE,
    value BLOB NOT NULL, kind INTEGER NOT NULL CHECK(kind BETWEEN 0 AND 2),
    previous_revision INTEGER, previous_value BLOB, previous_kind INTEGER,
    PRIMARY KEY(key,revision));
CREATE TABLE IF NOT EXISTS registry_current (
    key TEXT PRIMARY KEY, revision INTEGER NOT NULL, value BLOB NOT NULL,
    kind INTEGER NOT NULL CHECK(kind BETWEEN 0 AND 2));
CREATE TABLE IF NOT EXISTS registry_leases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ttl_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS registry_leases_expires_ms_idx ON registry_leases(expires_ms);
";

static HUBS: LazyLock<Mutex<HashMap<std::path::PathBuf, WatchHub>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn is_memory_path(path: &Path) -> bool {
    path.as_os_str() == ":memory:" || path.as_os_str().is_empty()
}

fn hub_for_path(path: &Path, memory: bool) -> WatchHub {
    if memory {
        return WatchHub::new(HUB_CAPACITY);
    }
    let key = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let Ok(mut hubs) = HUBS.lock() else {
        return WatchHub::new(HUB_CAPACITY);
    };
    hubs.entry(key)
        .or_insert_with(|| WatchHub::new(HUB_CAPACITY))
        .clone()
}

/// A bounded pool of read-only WAL connections for file databases; memory
/// databases share the single writer connection.
#[derive(Clone)]
struct ReaderPool {
    kind: ReaderKind,
}

#[derive(Clone)]
enum ReaderKind {
    Single(Arc<Mutex<Connection>>),
    Pool(Arc<PoolState>),
}

struct PoolState {
    permits: Arc<Semaphore>,
    idle: Mutex<Vec<Connection>>,
}

impl fmt::Debug for ReaderPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReaderPool").finish_non_exhaustive()
    }
}

impl ReaderPool {
    fn single(connection: Arc<Mutex<Connection>>) -> Self {
        Self {
            kind: ReaderKind::Single(connection),
        }
    }

    fn pool(connections: Vec<Connection>) -> Self {
        let permits = Arc::new(Semaphore::new(connections.len()));
        Self {
            kind: ReaderKind::Pool(Arc::new(PoolState {
                permits,
                idle: Mutex::new(connections),
            })),
        }
    }

    /// # Errors
    /// Returns an error when the storage operation or validation fails.
    async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        match &self.kind {
            ReaderKind::Single(writer) => run_single(Arc::clone(writer), f).await,
            ReaderKind::Pool(pool) => run_pool(Arc::clone(pool), f).await,
        }
    }
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn run_single<T: Send + 'static>(
    writer: Arc<Mutex<Connection>>,
    f: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(move || {
        let mut guard = writer
            .lock()
            .map_err(|error| Error::Worker(format!("sqlite writer lock poisoned: {error}")))?;
        f(&mut guard)
    })
    .await
    .map_err(|e| Error::Worker(e.to_string()))?
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn pop_reader(pool: &PoolState) -> Result<Connection> {
    let mut idle = pool
        .idle
        .lock()
        .map_err(|error| Error::Worker(format!("sqlite reader pool poisoned: {error}")))?;
    idle.pop()
        .ok_or_else(|| Error::Worker("sqlite reader pool has no connection".into()))
}

fn return_reader(pool: &PoolState, connection: Connection) {
    pool.idle
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(connection);
}

/// Keeps a checked-out reader connection owned by the blocking task. Dropping
/// the guard (on normal return, cancellation or panic) returns the connection
/// before releasing its semaphore permit.
struct ReturnReader {
    pool: Arc<PoolState>,
    connection: Option<Connection>,
    _permit: OwnedSemaphorePermit,
}

impl ReturnReader {
    /// # Errors
    /// Returns an error when the reader guard has lost its connection or `f` fails.
    fn run<T>(mut self, f: impl FnOnce(&mut Connection) -> Result<T>) -> Result<T> {
        let Some(connection) = self.connection.as_mut() else {
            return Err(Error::Worker(
                "sqlite reader guard missing connection".into(),
            ));
        };
        f(connection)
    }
}

impl Drop for ReturnReader {
    fn drop(&mut self) {
        if let Some(connection) = self.connection.take() {
            return_reader(&self.pool, connection);
        }
    }
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
async fn run_pool<T: Send + 'static>(
    pool: Arc<PoolState>,
    f: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static,
) -> Result<T> {
    let permit = Arc::clone(&pool.permits)
        .acquire_owned()
        .await
        .map_err(|error| Error::Worker(format!("sqlite reader pool closed: {error}")))?;
    let connection = pop_reader(&pool)?;
    let reader = ReturnReader {
        pool,
        connection: Some(connection),
        _permit: permit,
    };
    tokio::task::spawn_blocking(move || reader.run(f))
        .await
        .map_err(|e| Error::Worker(e.to_string()))?
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn lock_writer(writer: &Arc<Mutex<Connection>>) -> Result<std::sync::MutexGuard<'_, Connection>> {
    writer
        .lock()
        .map_err(|error| Error::Worker(format!("sqlite writer lock poisoned: {error}")))
}

impl SqliteStore {
    /// The `--store` default: the durable single-server registry.
    pub const DEFAULT_BACKEND: &'static str = "sqlite";

    /// Open the registry selected by a `--store` value.
    ///
    /// # Errors
    /// Returns an error for unsupported backends or a storage open failure.
    pub async fn open_backend(backend: &str, path: impl AsRef<Path>) -> Result<Self> {
        match backend {
            "sqlite" => Self::open(path).await,
            "memory" => Self::open(":memory:").await,
            other => Err(Error::Invalid(format!(
                "--store={other} is not implemented; supported backends are sqlite (default) and memory"
            ))),
        }
    }

    /// Open on a blocking worker; callers provide a private, persistent data path.
    ///
    /// # Errors
    /// Returns schema, foreign-database, SQLite or reader-pool errors.
    pub async fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_owned();
        let memory = is_memory_path(&path);
        let open_path = path.clone();
        let (writer, readers, head) =
            tokio::task::spawn_blocking(move || open_connections(&open_path, memory))
                .await
                .map_err(|e| Error::Worker(e.to_string()))??;
        let hub = hub_for_path(&path, memory);
        let writer = Arc::new(Mutex::new(writer));
        let readers = if memory {
            ReaderPool::single(Arc::clone(&writer))
        } else {
            ReaderPool::pool(readers)
        };
        hub.notify_revision(head).await;
        Ok(Self {
            writer,
            readers,
            secrets: Arc::new(Unsealed),
            hub,
        })
    }

    /// # Errors
    /// Returns an error when the storage operation or validation fails.
    async fn write<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let writer = Arc::clone(&self.writer);
        tokio::task::spawn_blocking(move || {
            let mut guard = lock_writer(&writer)?;
            f(&mut guard)
        })
        .await
        .map_err(|e| Error::Worker(e.to_string()))?
    }

    /// # Errors
    /// Returns an error when the storage operation or validation fails.
    async fn read<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.readers.run(f).await
    }

    /// Run Secret payloads through custody (Geode) in addition to the
    /// registry itself. Rows written without an envelope stay readable.
    pub fn with_secrets_sealer(mut self, sealer: impl SecretsSealer) -> Self {
        self.secrets = Arc::new(sealer);
        self
    }

    /// # Errors
    /// Returns an error when the storage operation or validation fails.
    async fn mutate(
        &self,
        mut obj: StoredObject,
        expected: Option<ResourceVersion>,
        delete: bool,
    ) -> Result<StoredObject> {
        let sealer = Arc::clone(&self.secrets);
        let (stored, event) = self
            .write(move |connection| {
                let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let previous = load_current(&tx, &obj.key)?;
                validate_expected(expected, previous.as_ref(), &obj.key)?;
                let kind = mutation_kind(delete, previous.is_some());
                if delete {
                    if let Some(previous) = &previous {
                        obj.value.clone_from(&previous.value);
                    }
                } else if is_secret_key(obj.key.as_str()) {
                    obj.value = sealer.seal(&obj.value)?;
                }
                let new_revision = bump_revision(&tx)?;
                let returned_value = if delete {
                    obj.value.clone()
                } else {
                    decode_row_value(&sealer, obj.value.clone())?
                };
                let previous_decoded = previous
                    .as_ref()
                    .map(|old| decode_pre_image(&sealer, &obj.key, old.value.clone()))
                    .transpose()?;
                insert_version(
                    &tx,
                    &obj.key,
                    new_revision,
                    &obj.value,
                    kind,
                    previous.as_ref(),
                )?;
                upsert_current(&tx, &obj.key, new_revision, &obj.value, kind)?;
                tx.commit()?;
                let event = mutation_event(
                    &obj.key,
                    new_revision,
                    kind,
                    previous_decoded,
                    previous.as_ref(),
                    returned_value.clone(),
                );
                Ok((
                    StoredObject {
                        revision: new_revision,
                        value: returned_value,
                        ..obj
                    },
                    event,
                ))
            })
            .await?;
        self.hub.publish(event).await;
        Ok(stored)
    }

    /// # Errors
    /// Returns an error when the storage operation or validation fails.
    async fn changes(
        &self,
        prefix: String,
        after: ResourceVersion,
    ) -> Result<(Vec<WatchEvent>, ResourceVersion)> {
        let sealer = Arc::clone(&self.secrets);
        self.read(move |connection| read_changes(connection, &sealer, &prefix, after))
            .await
    }

    /// # Errors
    /// Returns an error when the storage operation or validation fails.
    async fn anchor(&self, requested: Option<ResourceVersion>) -> Result<ResourceVersion> {
        self.read(move |connection| {
            let (current, floor) = head(connection)?;
            let revision = requested.unwrap_or(current);
            validate_revision(revision, current, floor)?;
            Ok(revision)
        })
        .await
    }

    /// # Errors
    /// Returns an error when the storage operation or validation fails.
    async fn hub_events(
        &self,
        prefix: &str,
        cursor: &mut ResourceVersion,
    ) -> Result<Vec<WatchEvent>> {
        match self.hub.read_from(prefix, *cursor).await {
            RingRead::Events(events, next) => {
                *cursor = next;
                Ok(events)
            }
            RingRead::Lagged => {
                let (events, next) = self.changes(prefix.to_owned(), *cursor).await?;
                *cursor = next;
                Ok(events)
            }
        }
    }
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn open_connections(
    path: &Path,
    memory: bool,
) -> Result<(Connection, Vec<Connection>, ResourceVersion)> {
    let mut writer = open_writer(path)?;
    let head = initialize_schema(&mut writer)?;
    configure_writer(&writer)?;
    let readers = open_readers(path, memory)?;
    Ok((writer, readers, head))
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn open_writer(path: &Path) -> Result<Connection> {
    let connection = Connection::open(path)?;
    connection.busy_timeout(Duration::from_secs(5))?;
    Ok(connection)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn configure_writer(connection: &Connection) -> Result<()> {
    connection.pragma_update(None, "journal_mode", "WAL")?;
    connection.pragma_update(None, "synchronous", "FULL")?;
    Ok(())
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn open_readers(path: &Path, memory: bool) -> Result<Vec<Connection>> {
    if memory {
        return Ok(Vec::new());
    }
    (0..READER_POOL_SIZE)
        .map(|_| open_reader(path))
        .collect::<Result<Vec<_>>>()
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn open_reader(path: &Path) -> Result<Connection> {
    let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    connection.busy_timeout(Duration::from_secs(5))?;
    Ok(connection)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn initialize_schema(connection: &mut Connection) -> Result<ResourceVersion> {
    let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (version, application) = schema_context(&tx)?;
    apply_schema(&tx, version, application)?;
    let head = head(&tx)?.0;
    tx.commit()?;
    Ok(head)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn schema_context(tx: &Transaction<'_>) -> Result<(i64, i64)> {
    let version: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
    let application: i64 = tx.pragma_query_value(None, "application_id", |r| r.get(0))?;
    Ok((version, application))
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn apply_schema(tx: &Transaction<'_>, version: i64, application: i64) -> Result<()> {
    if version == 0 {
        initialize_new_schema(tx, application)
    } else {
        initialize_existing_schema(tx, version, application)
    }
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn initialize_new_schema(tx: &Transaction<'_>, application: i64) -> Result<()> {
    reject_foreign(tx, application)?;
    tx.execute_batch(SCHEMA_V2)?;
    tx.execute_batch("PRAGMA user_version=2; PRAGMA application_id=0x48335331;")?;
    Ok(())
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn initialize_existing_schema(tx: &Transaction<'_>, version: i64, application: i64) -> Result<()> {
    check_existing_version(version)?;
    check_application(application)?;
    upgrade_schema(tx)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn check_existing_version(version: i64) -> Result<()> {
    if version == 1 || version == 2 {
        return Ok(());
    }
    Err(Error::SchemaVersion(version))
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn check_application(application: i64) -> Result<()> {
    if application == APPLICATION_ID {
        return Ok(());
    }
    Err(Error::ForeignDatabase)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn reject_foreign(tx: &Transaction<'_>, application: i64) -> Result<()> {
    let objects: i64 = tx.query_row(
        "SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'",
        [],
        |r| r.get(0),
    )?;
    if objects != 0 || application != 0 {
        return Err(Error::ForeignDatabase);
    }
    Ok(())
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn upgrade_schema(tx: &Transaction<'_>) -> Result<()> {
    ensure_pre_image_columns(tx)?;
    ensure_current_table(tx)?;
    tx.execute_batch(
        "CREATE INDEX IF NOT EXISTS registry_leases_expires_ms_idx
            ON registry_leases(expires_ms);
         PRAGMA user_version=2;",
    )?;
    Ok(())
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn ensure_pre_image_columns(tx: &Transaction<'_>) -> Result<()> {
    if !column_exists(tx, "previous_revision")? {
        add_pre_image_columns(tx)?;
        backfill_pre_images(tx)?;
    }
    Ok(())
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn ensure_current_table(tx: &Transaction<'_>) -> Result<()> {
    if !table_exists(tx, "registry_current")? {
        tx.execute_batch(
            "CREATE TABLE registry_current (
                key TEXT PRIMARY KEY, revision INTEGER NOT NULL, value BLOB NOT NULL,
                kind INTEGER NOT NULL CHECK(kind BETWEEN 0 AND 2));",
        )?;
        backfill_current(tx)?;
    }
    Ok(())
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn column_exists(tx: &Transaction<'_>, column: &str) -> Result<bool> {
    let mut statement = tx.prepare("PRAGMA table_info(registry_versions)")?;
    let names = statement.query_map([], |row| row.get::<_, String>(1))?;
    for name in names {
        if name? == column {
            return Ok(true);
        }
    }
    Ok(false)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn table_exists(tx: &Transaction<'_>, table: &str) -> Result<bool> {
    let count: i64 = tx.query_row(
        "SELECT count(*) FROM sqlite_schema WHERE type='table' AND name=?1",
        [table],
        |row| row.get(0),
    )?;
    Ok(count > 0)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn add_pre_image_columns(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "ALTER TABLE registry_versions ADD COLUMN previous_revision INTEGER;
         ALTER TABLE registry_versions ADD COLUMN previous_value BLOB;
         ALTER TABLE registry_versions ADD COLUMN previous_kind INTEGER;",
    )?;
    Ok(())
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn backfill_pre_images(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "UPDATE registry_versions
         SET previous_revision = (
             SELECT p.revision FROM registry_versions p
             WHERE p.key = registry_versions.key AND p.kind IN (0,1)
               AND p.revision = (
                   SELECT MAX(prior.revision) FROM registry_versions prior
                   WHERE prior.key = registry_versions.key
                     AND prior.revision < registry_versions.revision)),
             previous_value = (
             SELECT p.value FROM registry_versions p
             WHERE p.key = registry_versions.key AND p.kind IN (0,1)
               AND p.revision = (
                   SELECT MAX(prior.revision) FROM registry_versions prior
                   WHERE prior.key = registry_versions.key
                     AND prior.revision < registry_versions.revision)),
             previous_kind = (
             SELECT p.kind FROM registry_versions p
             WHERE p.key = registry_versions.key AND p.kind IN (0,1)
               AND p.revision = (
                   SELECT MAX(prior.revision) FROM registry_versions prior
                   WHERE prior.key = registry_versions.key
                     AND prior.revision < registry_versions.revision));",
    )?;
    Ok(())
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn backfill_current(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "INSERT OR REPLACE INTO registry_current(key, revision, value, kind)
         SELECT v.key, v.revision, v.value, v.kind FROM registry_versions v
         WHERE v.revision = (
             SELECT MAX(p.revision) FROM registry_versions p WHERE p.key = v.key);",
    )?;
    Ok(())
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
fn bump_revision(tx: &Transaction<'_>) -> Result<ResourceVersion> {
    let raw: i64 = tx.query_row(
        "UPDATE registry_meta SET revision=revision+1 WHERE singleton=1 RETURNING revision",
        [],
        |row| row.get(0),
    )?;
    let Ok(revision) = u64::try_from(raw) else {
        return Err(Error::SchemaVersion(raw));
    };
    Ok(revision)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn insert_version(
    tx: &Transaction<'_>,
    key: &StoreKey,
    revision: ResourceVersion,
    value: &[u8],
    kind: EventKind,
    previous: Option<&StoredObject>,
) -> Result<()> {
    let previous_revision = previous.map(|old| revision_i64(old.revision)).transpose()?;
    let previous_kind = previous.map(|_| 1_i64);
    tx.execute(
        "INSERT INTO registry_versions
            (key, revision, value, kind, previous_revision, previous_value, previous_kind)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            key.as_str(),
            revision_i64(revision)?,
            value,
            kind_number(kind),
            previous_revision,
            previous.map(|old| old.value.as_slice()),
            previous_kind,
        ],
    )?;
    Ok(())
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn upsert_current(
    tx: &Transaction<'_>,
    key: &StoreKey,
    revision: ResourceVersion,
    value: &[u8],
    kind: EventKind,
) -> Result<()> {
    tx.execute(
        "INSERT INTO registry_current(key, revision, value, kind)
         VALUES(?1, ?2, ?3, ?4)
         ON CONFLICT(key) DO UPDATE SET
             revision=excluded.revision, value=excluded.value, kind=excluded.kind",
        params![
            key.as_str(),
            revision_i64(revision)?,
            value,
            kind_number(kind)
        ],
    )?;
    Ok(())
}

fn mutation_event(
    key: &StoreKey,
    revision: ResourceVersion,
    kind: EventKind,
    previous_decoded: Option<Vec<u8>>,
    previous_raw: Option<&StoredObject>,
    returned_value: Vec<u8>,
) -> WatchEvent {
    let previous = previous_raw.map(|_| StoredObject {
        key: key.clone(),
        revision: previous_raw.map_or(0, |old| old.revision),
        value: previous_decoded.unwrap_or_default(),
    });
    WatchEvent {
        previous,
        kind,
        revision,
        object: Some(StoredObject {
            key: key.clone(),
            revision,
            value: returned_value,
        }),
    }
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn load_current(connection: &Connection, key: &StoreKey) -> Result<Option<StoredObject>> {
    let row = connection
        .query_row(
            "SELECT revision, value, kind FROM registry_current WHERE key=?1",
            [key.as_str()],
            |r| {
                Ok((
                    read_revision(r, 0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()?;
    Ok(row
        .filter(|(_, _, kind)| *kind != 2)
        .map(|(revision, value, _)| StoredObject {
            key: key.clone(),
            revision,
            value,
        }))
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn read_changes(
    connection: &mut Connection,
    sealer: &Arc<dyn SecretsSealer>,
    prefix: &str,
    after: ResourceVersion,
) -> Result<(Vec<WatchEvent>, ResourceVersion)> {
    let (rows, current) = collect_changes(connection, prefix, after)?;
    build_changes(rows, current, sealer)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn collect_changes(
    connection: &mut Connection,
    prefix: &str,
    after: ResourceVersion,
) -> Result<(Vec<RawChange>, ResourceVersion)> {
    let tx = connection.transaction()?;
    let (current, floor) = head(&tx)?;
    validate_revision(after, current, floor)?;
    let rows = query_change_rows(&tx, prefix, after)?;
    Ok((rows, current))
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn build_changes(
    rows: Vec<RawChange>,
    current: ResourceVersion,
    sealer: &Arc<dyn SecretsSealer>,
) -> Result<(Vec<WatchEvent>, ResourceVersion)> {
    let events = rows
        .into_iter()
        .map(|row| decode_change_row(row, sealer))
        .collect::<Result<Vec<_>>>()?;
    let last = events.last().map(|event| event.revision);
    let next = if events.len() == 256 {
        last.unwrap_or(current)
    } else {
        current
    };
    Ok((events, next))
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn query_change_rows(
    tx: &Transaction<'_>,
    prefix: &str,
    after: ResourceVersion,
) -> Result<Vec<RawChange>> {
    let mut statement = tx.prepare(
        "SELECT key, revision, value, kind, previous_revision, previous_value, previous_kind
         FROM registry_versions
         WHERE revision>?1 AND substr(key,1,length(?2))=?2 ORDER BY revision LIMIT 256",
    )?;
    let rows = statement.query_map(params![revision_i64(after)?, prefix], |r| {
        Ok(RawChange {
            key: r.get(0)?,
            revision: read_revision(r, 1)?,
            value: r.get(2)?,
            kind: r.get(3)?,
            previous_revision: r.get(4)?,
            previous_value: r.get(5)?,
            previous_kind: r.get(6)?,
        })
    })?;
    let raw = rows.collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(raw)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn read_list(
    connection: &mut Connection,
    sealer: &Arc<dyn SecretsSealer>,
    select: &ListSelect,
) -> Result<ObjectList> {
    validate_list(select)?;
    let tx = connection.transaction()?;
    let (revision, current) = select_revision(&tx, select)?;
    let rows = query_list_rows(&tx, select, revision, current)?;
    drop(tx);
    build_list(rows, revision, select.limit, sealer)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn select_revision(
    tx: &Transaction<'_>,
    select: &ListSelect,
) -> Result<(ResourceVersion, ResourceVersion)> {
    let (current, floor) = head(tx)?;
    let revision = select.at_revision.filter(|r| *r != 0).unwrap_or(current);
    validate_revision(revision, current, floor)?;
    Ok((revision, current))
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn query_list_rows(
    tx: &Transaction<'_>,
    select: &ListSelect,
    revision: ResourceVersion,
    current: ResourceVersion,
) -> Result<Vec<(StoreKey, ResourceVersion, Vec<u8>)>> {
    let limit = page_limit(select)?;
    let start = select
        .start_after
        .as_ref()
        .map(StoreKey::as_str)
        .unwrap_or("");
    if revision == current {
        query_current_page(tx, &select.prefix, start, limit)
    } else {
        query_version_page(tx, &select.prefix, start, revision, limit)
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
fn build_list(
    rows: Vec<(StoreKey, ResourceVersion, Vec<u8>)>,
    revision: ResourceVersion,
    limit: usize,
    sealer: &Arc<dyn SecretsSealer>,
) -> Result<ObjectList> {
    let mut items = rows
        .into_iter()
        .map(|(key, revision, value)| decode_stored(sealer, key, revision, value))
        .collect::<Result<Vec<_>>>()?;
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

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn validate_list(select: &ListSelect) -> Result<()> {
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

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn query_current_page(
    tx: &Transaction<'_>,
    prefix: &str,
    start: &str,
    limit: i64,
) -> Result<Vec<(StoreKey, ResourceVersion, Vec<u8>)>> {
    let mut statement = tx.prepare(
        "SELECT key, revision, value FROM registry_current
         WHERE substr(key,1,length(?1))=?1 AND key>?2 AND kind!=2
         ORDER BY key LIMIT ?3",
    )?;
    let rows = statement.query_map(params![prefix, start, limit], |row| {
        Ok((
            StoreKey(row.get(0)?),
            read_revision(row, 1)?,
            row.get::<_, Vec<u8>>(2)?,
        ))
    })?;
    Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn query_version_page(
    tx: &Transaction<'_>,
    prefix: &str,
    start: &str,
    revision: ResourceVersion,
    limit: i64,
) -> Result<Vec<(StoreKey, ResourceVersion, Vec<u8>)>> {
    let mut statement = tx.prepare(
        "SELECT v.key, v.revision, v.value FROM registry_versions v
         WHERE substr(v.key,1,length(?1))=?1 AND v.key>?2 AND v.kind!=2
         AND v.revision=(SELECT MAX(p.revision) FROM registry_versions p
             WHERE p.key=v.key AND p.revision<=?3)
         ORDER BY v.key LIMIT ?4",
    )?;
    let rows = statement.query_map(
        params![prefix, start, revision_i64(revision)?, limit],
        |row| {
            Ok((
                StoreKey(row.get(0)?),
                read_revision(row, 1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        },
    )?;
    Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn decode_stored(
    sealer: &Arc<dyn SecretsSealer>,
    key: StoreKey,
    revision: ResourceVersion,
    value: Vec<u8>,
) -> Result<StoredObject> {
    Ok(StoredObject {
        key,
        revision,
        value: decode_row_value(sealer, value)?,
    })
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn read_get(
    connection: &mut Connection,
    sealer: &Arc<dyn SecretsSealer>,
    key: &StoreKey,
) -> Result<Option<StoredObject>> {
    let current = load_current(connection, key)?;
    current
        .map(|object| decode_stored(sealer, object.key, object.revision, object.value))
        .transpose()
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn read_revision(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<ResourceVersion> {
    let value: i64 = row.get(index)?;
    u64::try_from(value).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Integer,
            Box::new(error),
        )
    })
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn revision_i64(rev: ResourceVersion) -> Result<i64> {
    i64::try_from(rev)
        .map_err(|error| Error::Invalid(format!("revision exceeds backend range: {error}")))
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn head(c: &Connection) -> Result<(ResourceVersion, ResourceVersion)> {
    Ok(c.query_row(
        "SELECT revision,compacted FROM registry_meta WHERE singleton=1",
        [],
        |r| Ok((read_revision(r, 0)?, read_revision(r, 1)?)),
    )?)
}

fn kind_number(kind: EventKind) -> i64 {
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
        .map_err(|_| Error::Invalid("clock exceeds backend range".into()))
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
fn compact_write(connection: &mut Connection, rev: ResourceVersion) -> Result<bool> {
    let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let changed = compact_transaction(&tx, rev)?;
    if changed {
        tx.commit()?;
    }
    Ok(changed)
}

/// # Errors
fn compact_transaction(tx: &Transaction<'_>, rev: ResourceVersion) -> Result<bool> {
    if !compact_allowed(tx, rev)? {
        return Ok(false);
    }
    let revision = revision_i64(rev)?;
    apply_compaction_rows(tx, revision)?;
    Ok(true)
}

/// # Errors
fn apply_compaction_rows(tx: &Transaction<'_>, revision: i64) -> Result<()> {
    purge_compacted_rows(tx, revision)?;
    tx.execute(
        "UPDATE registry_meta SET compacted=?1 WHERE singleton=1",
        [revision],
    )?;
    Ok(())
}

/// # Errors
fn compact_allowed(tx: &Transaction<'_>, rev: ResourceVersion) -> Result<bool> {
    let (current, floor) = head(tx)?;
    if rev > current {
        return Err(Error::FutureRevision {
            requested: rev,
            current,
        });
    }
    Ok(rev > floor)
}

/// # Errors
fn purge_compacted_rows(tx: &Transaction<'_>, revision: i64) -> Result<()> {
    tx.execute(COMPACT_VERSIONS_SQL, [revision])?;
    tx.execute(COMPACT_CURRENT_SQL, [revision])?;
    Ok(())
}

#[async_trait]
impl Storage for SqliteStore {
    async fn get(&self, key: &StoreKey) -> Result<Option<StoredObject>> {
        let key = key.clone();
        let sealer = Arc::clone(&self.secrets);
        self.read(move |connection| read_get(connection, &sealer, &key))
            .await
    }

    async fn list(&self, select: ListSelect) -> Result<ObjectList> {
        let sealer = Arc::clone(&self.secrets);
        self.read(move |connection| read_list(connection, &sealer, &select))
            .await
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

    async fn watch(&self, sel: WatchSelect) -> Result<WatchStream> {
        validate_prefix(&sel.prefix)?;
        if sel.bookmark_interval.is_zero() {
            return Err(Error::Invalid("bookmark interval must be positive".into()));
        }
        let requested = sel.after_revision.filter(|r| *r != 0);
        let anchor = self.anchor(requested).await?;
        let store = self.clone();
        Ok(Box::pin(async_stream::try_stream! {
            if requested.is_none() {
                let mut next=None;
                if anchor > 0 {
                    loop {
                        let page=store.list(ListSelect {
                            prefix:sel.prefix.clone(), at_revision:Some(anchor),
                            start_after:next, limit:256,
                        }).await?;
                        for object in page.items {
                            yield WatchEvent { previous:None, kind:EventKind::Added, revision:object.revision, object:Some(object) };
                        }
                        next=page.next_after;
                        if next.is_none() { break; }
                    }
                }
                yield WatchEvent { previous:None, kind:EventKind::Bookmark, revision:anchor, object:None };
            }
            let mut cursor=anchor;
            let mut bookmark=tokio::time::Instant::now();
            loop {
                let events=store.hub_events(&sel.prefix, &mut cursor).await?;
                for event in events {
                    let revision=event.revision;
                    yield event;
                    if bookmark.elapsed() >= sel.bookmark_interval {
                        yield WatchEvent { previous:None, kind:EventKind::Bookmark, revision, object:None };
                        bookmark=tokio::time::Instant::now();
                    }
                }
                if bookmark.elapsed() >= sel.bookmark_interval {
                    yield WatchEvent { previous:None, kind:EventKind::Bookmark, revision:cursor, object:None };
                    bookmark=tokio::time::Instant::now();
                }
                tokio::select! {
                    _ = store.hub.wait_for_change(cursor) => {},
                    _ = tokio::time::sleep_until(bookmark + sel.bookmark_interval) => {},
                    _ = tokio::time::sleep(WATCH_SAFETY_POLL) => {},
                }
            }
        }))
    }

    async fn compact(&self, rev: ResourceVersion) -> Result<()> {
        let changed = self
            .write(move |connection| compact_write(connection, rev))
            .await?;
        if changed {
            self.hub.set_floor(rev).await;
        }
        Ok(())
    }

    async fn lease_grant(&self, ttl: Duration) -> Result<Lease> {
        let ttl_ms = lease_ttl_ms(ttl)?;
        self.write(move |connection| {
            let expires = now_ms()?
                .checked_add(ttl_ms)
                .ok_or_else(|| Error::Invalid("lease expiry overflow".into()))?;
            connection.execute(
                "INSERT INTO registry_leases(ttl_ms,expires_ms) VALUES(?1,?2)",
                params![ttl_ms, expires],
            )?;
            Ok(Lease {
                id: connection.last_insert_rowid() as u64,
                ttl,
            })
        })
        .await
    }

    async fn lease_keepalive(&self, id: LeaseId) -> Result<()> {
        self.write(move |connection| {
            let now = now_ms()?;
            let changed = connection.execute(
                "UPDATE registry_leases SET expires_ms=?1+ttl_ms WHERE id=?2 AND expires_ms>?1",
                params![now, revision_i64(id)?],
            )?;
            if changed == 0 {
                return Err(Error::LeaseExpired(id));
            }
            Ok(())
        })
        .await
    }

    async fn maintain(&self, window: ResourceVersion) -> Result<u64> {
        let compact_to = self
            .read(move |connection| {
                let (current, floor) = head(connection)?;
                Ok(crate::maintenance_revision(current, floor, window))
            })
            .await?;
        if let Some(rev) = compact_to {
            self.compact(rev).await?;
        }
        self.write(|connection| {
            let now = now_ms()?;
            let deleted =
                connection.execute("DELETE FROM registry_leases WHERE expires_ms<=?1", [now])?;
            Ok(deleted as u64)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rows::GEO_ENVELOPE;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// # Panics
    /// Panics when the counter does not reach `target` within two seconds.
    async fn wait_counter(counter: &AtomicUsize, target: usize) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while counter.load(Ordering::SeqCst) < target {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("counter target reached");
    }

    type ReaderTestState = (AtomicUsize, AtomicUsize, AtomicBool);

    /// Spawns sixteen reader-pool reads blocked until the release flag is set.
    fn spawn_blocked_pool_reads(
        readers: &ReaderPool,
        state: &Arc<ReaderTestState>,
    ) -> Vec<tokio::task::JoinHandle<Result<()>>> {
        let mut handles = Vec::new();
        for _ in 0..16 {
            let readers = readers.clone();
            let state = Arc::clone(state);
            handles.push(tokio::spawn(async move {
                readers
                    .run(move |_connection| {
                        let (started, finished, release) = &*state;
                        started.fetch_add(1, Ordering::SeqCst);
                        while !release.load(Ordering::SeqCst) {
                            std::thread::yield_now();
                        }
                        finished.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    })
                    .await
            }));
        }
        handles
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

    /// # Panics
    /// Panics only when a checked invariant or test fixture assertion fails.
    fn object(key: &str, value: &str) -> StoredObject {
        StoredObject {
            key: StoreKey::new(key).unwrap(),
            value: value.as_bytes().to_vec(),
            revision: 0,
        }
    }

    struct ChurnSeed {
        store: SqliteStore,
        floor: ResourceVersion,
        active: StoreKey,
        updated: StoreKey,
        recreated: StoreKey,
    }

    /// # Panics
    /// Panics when the churn fixture cannot create, update, or delete keys.
    async fn seed_churn_store() -> ChurnSeed {
        let store = SqliteStore::open(":memory:").await.expect("store");
        let prefix = "/registry/pods/default/";
        seed_churn_keys(&store).await;
        let active = StoreKey::new(format!("{prefix}active")).expect("active key");
        let a1 = store
            .create(object(active.as_str(), "active-v1"))
            .await
            .expect("active create");
        store
            .update(object(active.as_str(), "active-v2"), a1.revision)
            .await
            .expect("active update");
        let updated = StoreKey::new(format!("{prefix}updated")).expect("updated key");
        let u1 = store
            .create(object(updated.as_str(), "u1"))
            .await
            .expect("updated create");
        store
            .update(object(updated.as_str(), "u2"), u1.revision)
            .await
            .expect("updated update");
        let recreated = StoreKey::new(format!("{prefix}recreated")).expect("recreated key");
        let r1 = store
            .create(object(recreated.as_str(), "old"))
            .await
            .expect("recreated create");
        store
            .delete(&recreated, r1.revision)
            .await
            .expect("recreated delete");
        let floor = r1.revision + 1;
        ChurnSeed {
            store,
            floor,
            active,
            updated,
            recreated,
        }
    }

    /// # Panics
    /// Panics when the 200 churn keys cannot be created and deleted.
    async fn seed_churn_keys(store: &SqliteStore) {
        let prefix = "/registry/pods/default/";
        for index in 0..200 {
            let key = StoreKey::new(format!("{prefix}churn-{index}")).expect("churn key");
            let created = store
                .create(object(key.as_str(), "payload"))
                .await
                .expect("churn create");
            store
                .delete(&key, created.revision)
                .await
                .expect("churn delete");
        }
    }

    /// # Panics
    /// Panics when tombstone or churn rows remain after compaction.
    fn assert_tombstones_purged(seed: &ChurnSeed) {
        let writer = seed.store.writer.lock().expect("writer");
        let floor = revision_i64(seed.floor).expect("floor");
        let count = |sql: &str| -> i64 {
            writer
                .query_row(sql, [floor], |row| row.get(0))
                .expect("count")
        };
        assert_eq!(
            count("SELECT count(*) FROM registry_versions WHERE kind=2 AND revision<=?1"),
            0,
            "version tombstones <= floor"
        );
        let churn: i64 = writer
            .query_row(
                "SELECT count(*) FROM registry_versions WHERE key LIKE '/registry/pods/default/churn-%'",
                [],
                |row| row.get(0),
            )
            .expect("churn count");
        assert_eq!(churn, 0, "all churn rows deleted");
        assert_eq!(
            count("SELECT count(*) FROM registry_current WHERE kind=2 AND revision<=?1"),
            0,
            "current tombstones <= floor"
        );
        let recreated: i64 = writer
            .query_row(
                "SELECT count(*) FROM registry_current WHERE key=?1",
                [seed.recreated.as_str()],
                |row| row.get(0),
            )
            .expect("recreated count");
        assert_eq!(recreated, 0, "deleted key purged from current");
    }

    fn object_value(list: &ObjectList, key: &StoreKey) -> Option<Vec<u8>> {
        list.items
            .iter()
            .find(|item| &item.key == key)
            .map(|item| item.value.clone())
    }

    /// # Panics
    /// Panics when current reads or lists do not match the recreated and updated keys.
    async fn assert_current_views(seed: &ChurnSeed) {
        let active = seed
            .store
            .get(&seed.active)
            .await
            .expect("get active")
            .expect("active object");
        assert_eq!(active.value, b"active-v3");
        let updated = seed
            .store
            .get(&seed.updated)
            .await
            .expect("get updated")
            .expect("updated object");
        assert_eq!(updated.value, b"u2");
        let recreated = seed
            .store
            .get(&seed.recreated)
            .await
            .expect("get recreated")
            .expect("recreated object");
        assert_eq!(recreated.value, b"reborn");
        let churn = StoreKey::new("/registry/pods/default/churn-0").expect("churn key");
        assert!(seed.store.get(&churn).await.expect("get churn").is_none());
        let current = seed
            .store
            .list(ListSelect::new("/registry/pods/default/"))
            .await
            .expect("current list");
        assert_eq!(
            object_value(&current, &seed.active),
            Some(b"active-v3".to_vec())
        );
        assert_eq!(object_value(&current, &seed.updated), Some(b"u2".to_vec()));
        assert_eq!(
            object_value(&current, &seed.recreated),
            Some(b"reborn".to_vec())
        );
    }

    /// # Panics
    /// Panics when the compacted revision view resurrects a deleted key or loses history.
    async fn assert_floor_views(seed: &ChurnSeed) {
        let mut select = ListSelect::new("/registry/pods/default/");
        select.at_revision = Some(seed.floor);
        let floor_view = seed.store.list(select).await.expect("floor list");
        assert_eq!(
            object_value(&floor_view, &seed.active),
            Some(b"active-v2".to_vec())
        );
        assert_eq!(
            object_value(&floor_view, &seed.updated),
            Some(b"u2".to_vec())
        );
        assert_eq!(object_value(&floor_view, &seed.recreated), None);
    }

    /// # Panics
    /// Panics when watching from the floor misses or corrupts subsequent events.
    async fn assert_watch_events(watch: &mut WatchStream, first_rev: ResourceVersion) {
        use futures_util::StreamExt;
        let first = tokio::time::timeout(Duration::from_millis(500), watch.next())
            .await
            .expect("watch timeout")
            .expect("watch item")
            .expect("watch event");
        assert_eq!(first.revision, first_rev);
        assert_eq!(first.kind, EventKind::Added);
        assert_eq!(
            first.object.as_ref().map(|o| o.value.clone()),
            Some(b"reborn".to_vec())
        );
        let second = tokio::time::timeout(Duration::from_millis(500), watch.next())
            .await
            .expect("watch timeout")
            .expect("watch item")
            .expect("watch event");
        assert_eq!(second.revision, first_rev + 1);
        assert_eq!(second.kind, EventKind::Modified);
        assert_eq!(
            second.object.as_ref().map(|o| o.value.clone()),
            Some(b"active-v3".to_vec())
        );
    }

    /// # Panics
    /// Panics when compaction retains tombstones, resurrects deleted keys, or breaks watches.
    #[tokio::test]
    async fn sqlite_churn_compaction_purges_tombstones_and_preserves_active_history() {
        let seed = seed_churn_store().await;
        seed.store.compact(seed.floor).await.expect("compact");
        assert_tombstones_purged(&seed);
        let below = seed
            .store
            .watch(WatchSelect::new("/registry/pods/", Some(seed.floor - 1)))
            .await;
        assert!(matches!(
            below,
            Err(Error::Compacted { requested, floor })
                if requested == seed.floor - 1 && floor == seed.floor
        ));
        let mut watch = seed
            .store
            .watch(WatchSelect::new("/registry/pods/", Some(seed.floor)))
            .await
            .expect("watch at floor");
        let reborn = seed
            .store
            .create(object(seed.recreated.as_str(), "reborn"))
            .await
            .expect("recreated create");
        assert_eq!(reborn.revision, seed.floor + 1);
        let active = seed
            .store
            .get(&seed.active)
            .await
            .expect("active get")
            .expect("active");
        seed.store
            .update(object(seed.active.as_str(), "active-v3"), active.revision)
            .await
            .expect("active update");
        assert_current_views(&seed).await;
        assert_floor_views(&seed).await;
        assert_watch_events(&mut watch, reborn.revision).await;
    }

    /// # Panics
    /// Panics when SQLite watch ring capacity does not match the 50-node headroom contract.
    #[test]
    fn hub_capacity_matches_headroom_contract() {
        assert_eq!(HUB_CAPACITY, 2048);
    }

    /// # Panics
    /// Panics when compact skips the floor incorrectly or accepts a future revision.
    #[tokio::test]
    async fn compact_rejects_future_and_skips_already_compacted_floor() {
        let store = SqliteStore::open(":memory:").await.expect("store");
        let created = store
            .create(object("/registry/pods/default/a", "one"))
            .await
            .expect("create");
        assert!(matches!(
            store.compact(created.revision + 5).await,
            Err(Error::FutureRevision { .. })
        ));
        store
            .compact(created.revision)
            .await
            .expect("compact floor");
        store
            .compact(created.revision)
            .await
            .expect("skip repeat floor");
        let mut writer = store.writer.lock().expect("writer");
        let tx = writer.transaction().expect("tx");
        assert!(!compact_allowed(&tx, created.revision).expect("allowed"));
    }

    /// # Panics
    /// Panics only when a checked invariant or test fixture assertion fails.
    /// KP-19: the store side of `--store`. `sqlite` is the durable default and
    /// `memory` is the same store on an in-memory database; any other name is
    /// refused here so a flag typo cannot open a durable or an empty registry.
    #[tokio::test]
    async fn backend_selection_is_sqlite_memory_or_an_explicit_refusal() {
        let dir = tempfile::tempdir().unwrap();
        let durable =
            SqliteStore::open_backend(SqliteStore::DEFAULT_BACKEND, dir.path().join("h3s.db"))
                .await
                .unwrap();
        let key = StoreKey::new("/registry/configmaps/default/selected").unwrap();
        durable
            .create(object(key.as_str(), "durable"))
            .await
            .unwrap();
        drop(durable);
        // Durable means it is still there after the handle is gone.
        let reopened = SqliteStore::open(dir.path().join("h3s.db")).await.unwrap();
        assert_eq!(
            reopened.get(&key).await.unwrap().unwrap().value,
            b"durable".to_vec()
        );
        // Memory keeps the same contract without a file, and two memory stores
        // are separate registries: nothing survives the process or the handle.
        let memory = SqliteStore::open_backend("memory", dir.path().join("unused"))
            .await
            .unwrap();
        memory.create(object(key.as_str(), "memory")).await.unwrap();
        assert_eq!(
            memory.get(&key).await.unwrap().unwrap().value,
            b"memory".to_vec()
        );
        assert!(memory.create(object(key.as_str(), "again")).await.is_err());
        let second = SqliteStore::open_backend("memory", dir.path().join("unused"))
            .await
            .unwrap();
        assert!(second.get(&key).await.unwrap().is_none());
        assert!(!dir.path().join("unused").exists());
        for backend in ["etcd", "postgres", "mysql", "xline", "", "SQLite"] {
            let error = SqliteStore::open_backend(backend, dir.path().join("h3s.db"))
                .await
                .err()
                .unwrap_or_else(|| panic!("{backend:?} must be refused"));
            let message = error.to_string();
            assert!(
                message.contains("is not implemented")
                    && message.contains("sqlite (default) and memory"),
                "{backend:?}: {message}"
            );
        }
    }

    /// # Panics
    /// Panics when an old v0.14 database does not upgrade in place with pre-images and current rows.
    #[tokio::test]
    async fn upgrades_v014_schema_with_current_table_and_pre_images() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("old.db");
        let old = Connection::open(&path).unwrap();
        old.execute_batch(
            "CREATE TABLE registry_meta (singleton INTEGER PRIMARY KEY CHECK(singleton=1), revision INTEGER NOT NULL, compacted INTEGER NOT NULL);
             INSERT INTO registry_meta VALUES(1,4,0);
             CREATE TABLE registry_versions (key TEXT NOT NULL, revision INTEGER NOT NULL UNIQUE, value BLOB NOT NULL, kind INTEGER NOT NULL CHECK(kind BETWEEN 0 AND 2), PRIMARY KEY(key,revision));
             CREATE TABLE registry_leases (id INTEGER PRIMARY KEY AUTOINCREMENT, ttl_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL);
             INSERT INTO registry_versions VALUES('/registry/pods/default/a',1,CAST('one' AS BLOB),0);
             INSERT INTO registry_versions VALUES('/registry/pods/default/a',2,CAST('two' AS BLOB),1);
             INSERT INTO registry_versions VALUES('/registry/pods/default/a',3,CAST('two' AS BLOB),2);
             INSERT INTO registry_versions VALUES('/registry/pods/default/b',4,CAST('bee' AS BLOB),0);
             PRAGMA user_version=1; PRAGMA application_id=0x48335331;",
        )
        .unwrap();
        drop(old);
        let store = SqliteStore::open(&path).await.unwrap();
        assert!(store
            .get(&StoreKey::new("/registry/pods/default/a").unwrap())
            .await
            .unwrap()
            .is_none());
        assert_eq!(
            store
                .get(&StoreKey::new("/registry/pods/default/b").unwrap())
                .await
                .unwrap()
                .unwrap()
                .value,
            b"bee".to_vec()
        );
        let events = store.changes("/registry/pods/".into(), 0).await.unwrap().0;
        assert_eq!(events.len(), 4);
        assert_eq!(
            events
                .get(1)
                .and_then(|e| e.previous.as_ref())
                .map(|p| p.value.as_slice()),
            Some(b"one".as_slice())
        );
        assert_eq!(
            events
                .get(2)
                .and_then(|e| e.previous.as_ref())
                .map(|p| p.value.as_slice()),
            Some(b"two".as_slice())
        );
        assert!(events.get(3).is_some_and(|e| e.previous.is_none()));
        let check = Connection::open(&path).unwrap();
        let version: i64 = check
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(version, 2);
        let current: i64 = check
            .query_row("SELECT count(*) FROM registry_current", [], |r| r.get(0))
            .unwrap();
        assert_eq!(current, 2);
        let index: i64 = check.query_row("SELECT count(*) FROM sqlite_schema WHERE type='index' AND name='registry_leases_expires_ms_idx'", [], |r| r.get(0)).unwrap();
        assert_eq!(index, 1);
        drop(store);
        let reopened = SqliteStore::open(&path).await.unwrap();
        assert_eq!(
            reopened
                .get(&StoreKey::new("/registry/pods/default/b").unwrap())
                .await
                .unwrap()
                .unwrap()
                .value,
            b"bee".to_vec()
        );
    }

    /// # Panics
    /// Panics when pooled readers fail or memory fallback breaks.
    #[tokio::test]
    async fn wal_reader_pool_serves_concurrent_reads_and_memory_falls_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pool.db");
        let store = SqliteStore::open(&path).await.unwrap();
        store
            .create(object("/registry/pods/default/a", "one"))
            .await
            .unwrap();
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let store = store.clone();
            tasks.push(tokio::spawn(async move {
                store
                    .list(ListSelect::new("/registry/pods/"))
                    .await
                    .unwrap()
                    .items
                    .len()
            }));
        }
        for task in tasks {
            assert_eq!(task.await.unwrap(), 1);
        }
        assert!(matches!(store.readers.kind, ReaderKind::Pool(_)));
        let memory = SqliteStore::open(":memory:").await.unwrap();
        assert!(matches!(memory.readers.kind, ReaderKind::Single(_)));
    }

    /// # Panics
    /// Panics when aborted file-DB reader reads leak connections or block later reads.
    #[tokio::test]
    async fn aborted_reader_pool_reads_return_all_connections() {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(dir.path().join("cancel.db"))
            .await
            .unwrap();
        let readers = store.readers.clone();
        let state = Arc::new((
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicBool::new(false),
        ));
        let handles = spawn_blocked_pool_reads(&readers, &state);
        wait_counter(&state.0, READER_POOL_SIZE).await;
        for handle in &handles {
            handle.abort();
        }
        state.2.store(true, Ordering::SeqCst);
        wait_counter(&state.1, READER_POOL_SIZE).await;
        for _ in 0..READER_POOL_SIZE {
            readers
                .run(|_connection| Ok(()))
                .await
                .expect("post-cancel pool read succeeds");
        }
        let idle = match &readers.kind {
            ReaderKind::Pool(pool) => pool.idle.lock().unwrap().len(),
            ReaderKind::Single(_) => usize::MAX,
        };
        assert_eq!(
            idle, READER_POOL_SIZE,
            "all reader connections must return to idle"
        );
        for handle in handles {
            assert!(handle.await.unwrap_err().is_cancelled());
        }
    }

    /// # Panics
    /// Panics when watch delivery waits for the safety poll instead of the hub.
    #[tokio::test]
    async fn watch_delivers_from_hub_without_polling_wait() {
        use futures_util::StreamExt;
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(dir.path().join("hub.db")).await.unwrap();
        let first = store
            .create(object("/registry/pods/default/a", "one"))
            .await
            .unwrap();
        let mut watch = store
            .watch(WatchSelect::new("/registry/pods/", Some(first.revision)))
            .await
            .unwrap();
        let updated = store
            .update(object("/registry/pods/default/a", "two"), first.revision)
            .await
            .unwrap();
        let event = tokio::time::timeout(Duration::from_millis(500), watch.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(event.object, Some(updated));
    }

    /// # Panics
    /// Panics when debug output hides types or writer pragmas are not applied.
    #[tokio::test]
    async fn debug_and_writer_pragmas_are_observable() {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(dir.path().join("pragmas.db"))
            .await
            .unwrap();
        assert!(format!("{store:?}").contains("SqliteStore"));
        assert!(format!("{:?}", store.readers).contains("ReaderPool"));
        let writer = store.writer.lock().unwrap();
        let mode: String = writer
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .unwrap();
        assert_eq!(mode.to_ascii_lowercase(), "wal");
        let sync: i64 = writer
            .pragma_query_value(None, "synchronous", |row| row.get(0))
            .unwrap();
        assert_eq!(sync, 2);
        drop(writer);
        assert!(matches!(store.readers.kind, ReaderKind::Pool(_)));
    }

    /// # Panics
    /// Panics when a foreign application id is accepted or misreported.
    #[tokio::test]
    async fn existing_schema_with_foreign_application_id_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("foreign.db");
        let old = Connection::open(&path).unwrap();
        old.execute_batch(
            "CREATE TABLE registry_meta (singleton INTEGER PRIMARY KEY CHECK(singleton=1), revision INTEGER NOT NULL, compacted INTEGER NOT NULL);
             INSERT INTO registry_meta VALUES(1,0,0);
             CREATE TABLE registry_versions (key TEXT NOT NULL, revision INTEGER NOT NULL UNIQUE, value BLOB NOT NULL, kind INTEGER NOT NULL CHECK(kind BETWEEN 0 AND 2), PRIMARY KEY(key,revision));
             CREATE TABLE registry_leases (id INTEGER PRIMARY KEY AUTOINCREMENT, ttl_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL);
             PRAGMA user_version=1; PRAGMA application_id=123456;",
        )
        .unwrap();
        drop(old);
        let error = SqliteStore::open(&path).await.unwrap_err();
        assert!(matches!(error, Error::ForeignDatabase), "{error}");
    }

    /// # Panics
    /// Panics when list bounds or 256-row change pagination misclassify a boundary.
    #[test]
    fn list_validation_page_limit_and_change_pagination_boundaries() {
        let mut select = ListSelect::new("/registry/pods/");
        assert!(validate_list(&select).is_ok());
        select.limit = 0;
        assert!(validate_list(&select).is_err());
        select.limit = 4096;
        assert!(validate_list(&select).is_ok());
        select.limit = 4097;
        assert!(validate_list(&select).is_err());
        select.limit = 10;
        assert_eq!(page_limit(&select).unwrap(), 11);
        select.limit = 10;
        select.start_after = Some(StoreKey::new("/registry/configmaps/x").unwrap());
        assert!(validate_list(&select).is_err());
        select.start_after = Some(StoreKey::new("/registry/pods/default/x").unwrap());
        assert!(validate_list(&select).is_ok());
        select.limit = usize::try_from(i64::MAX).unwrap();
        assert!(page_limit(&select).is_err());
        let too_large = u64::try_from(i64::MAX).unwrap() + 1;
        assert!(lease_ttl_ms(Duration::from_millis(too_large)).is_err());
        let sealer = Arc::new(Unsealed) as Arc<dyn SecretsSealer>;
        let row = |revision: u64| RawChange {
            key: format!("/registry/pods/default/{revision}"),
            revision,
            value: b"x".to_vec(),
            kind: 0,
            previous_revision: None,
            previous_value: None,
            previous_kind: None,
        };
        let rows: Vec<_> = (1..=256).map(row).collect();
        let (events, next) = build_changes(rows, 300, &sealer).unwrap();
        assert_eq!(events.len(), 256);
        assert_eq!(next, 256);
        let rows: Vec<_> = (1..=255).map(row).collect();
        let (events, next) = build_changes(rows, 300, &sealer).unwrap();
        assert_eq!(events.len(), 255);
        assert_eq!(next, 300);
    }

    /// # Panics
    /// Panics when a secret mutation returns the sealed envelope instead of plaintext.
    #[tokio::test]
    async fn secret_mutations_return_plaintext_and_store_envelopes() {
        let store = SqliteStore::open(":memory:")
            .await
            .unwrap()
            .with_secrets_sealer(PrefixSealer);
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
        let raw: Vec<u8> = {
            let writer = store.writer.lock().unwrap();
            writer
                .query_row(
                    "SELECT value FROM registry_current WHERE key=?1",
                    [key.as_str()],
                    |row| row.get(0),
                )
                .unwrap()
        };
        assert!(raw.starts_with(GEO_ENVELOPE));
        assert_eq!(store.get(&key).await.unwrap().unwrap().value, b"plain");
    }

    /// # Panics
    /// Panics when negative stored revisions are not reported as schema errors.
    #[test]
    fn negative_revisions_are_schema_errors() {
        let mut connection = Connection::open_in_memory().unwrap();
        let read_error = connection
            .query_row("SELECT -1", [], |row| read_revision(row, 0))
            .unwrap_err();
        assert!(matches!(
            read_error,
            rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Integer, _)
        ));
        connection
            .execute_batch(
                "CREATE TABLE registry_meta (singleton INTEGER PRIMARY KEY CHECK(singleton=1), revision INTEGER NOT NULL, compacted INTEGER NOT NULL);
                 INSERT INTO registry_meta VALUES(1,-2,0);",
            )
            .unwrap();
        let tx = connection.transaction().unwrap();
        let bump_error = bump_revision(&tx).unwrap_err();
        assert!(
            matches!(bump_error, Error::SchemaVersion(-1)),
            "{bump_error}"
        );
    }
}
