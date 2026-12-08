#![expect(
    clippy::expect_used,
    reason = "schema/connection invariants are established before the query runs"
)]
use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

use crate::*;

#[derive(Clone)]
pub struct SqliteStore {
    connection: Arc<Mutex<Connection>>,
    secrets: Arc<dyn SecretsSealer>,
}

/// Geode custody envelope marker; mirrors `geode::ENVELOPE`.
const GEO_ENVELOPE: &[u8] = b"H3SGEO1:";

fn is_secret_key(key: &str) -> bool {
    key.strip_prefix("/registry/")
        .is_some_and(|tail| tail.split('/').next() == Some("secrets"))
}

fn decode_row_value(sealer: &Arc<dyn SecretsSealer>, value: Vec<u8>) -> Result<Vec<u8>> {
    if value.starts_with(GEO_ENVELOPE) {
        return sealer.open(&value);
    }
    Ok(value)
}

impl SqliteStore {
    /// The `--store` default: the durable single-server registry.
    pub const DEFAULT_BACKEND: &'static str = "sqlite";

    /// Open the registry selected by a `--store` value.
    ///
    /// `sqlite` keeps the durable registry at `path`. `memory` runs the same
    /// store on an in-memory database: identical semantics for one server, no
    /// file, nothing survives the process, so `path` is unused. Every other
    /// name is an explicit error, so a typo can never silently open a durable
    /// registry or an empty one.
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
    /// One server per registry is a *process* lock owned by the server entry
    /// point, which owns the data directory: `crates/h3s/src/main.rs` takes
    /// `exclusive_process_lock(<data>/db/.registry.lock)` before this call and
    /// refuses a second server with "registry ... is locked by another h3s
    /// server". This opener deliberately adds no lock of its own, so one
    /// process may hold several connections over one file; their writes are
    /// serialized by SQLite's writer lock and by the CAS in `mutate`
    /// (`tests/contract.rs`, `competing_connections_have_one_cas_winner_...`).
    /// A lock here would not add exclusion across processes, only a second
    /// failure mode beside the one the server already fails closed on.
    pub async fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_owned();
        let connection = tokio::task::spawn_blocking(move || -> Result<Connection> {
            let mut connection = Connection::open(path)?;
            connection.busy_timeout(Duration::from_secs(5))?;
            let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let version: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
            let application: i64 = tx.pragma_query_value(None, "application_id", |r| r.get(0))?;
            if version != 0 && version != 1 {
                return Err(Error::SchemaVersion(version));
            }
            if version == 0 {
                let objects: i64 = tx.query_row(
                    "SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'",
                    [],
                    |r| r.get(0),
                )?;
                if objects != 0 || application != 0 {
                    return Err(Error::ForeignDatabase);
                }
            } else if application != 0x48335331 {
                return Err(Error::ForeignDatabase);
            }
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS registry_meta (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1), revision INTEGER NOT NULL,
                compacted INTEGER NOT NULL);
                INSERT OR IGNORE INTO registry_meta VALUES(1,0,0);
                CREATE TABLE IF NOT EXISTS registry_versions (
                    key TEXT NOT NULL, revision INTEGER NOT NULL UNIQUE,
                    value BLOB NOT NULL, kind INTEGER NOT NULL CHECK(kind BETWEEN 0 AND 2),
                    PRIMARY KEY(key,revision));
                CREATE TABLE IF NOT EXISTS registry_leases (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ttl_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL);
                PRAGMA user_version=1; PRAGMA application_id=0x48335331;",
            )?;
            tx.commit()?;
            connection.pragma_update(None, "journal_mode", "WAL")?;
            connection.pragma_update(None, "synchronous", "FULL")?;
            Ok(connection)
        })
        .await
        .map_err(|e| Error::Worker(e.to_string()))??;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
            secrets: Arc::new(Unsealed),
        })
    }

    async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let connection = self.connection.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = connection
                .lock()
                .map_err(|e| Error::Worker(e.to_string()))?;
            f(&mut guard)
        })
        .await
        .map_err(|e| Error::Worker(e.to_string()))?
    }

    /// Run Secret payloads through custody (Geode) in addition to the
    /// registry itself. Rows written without an envelope stay readable.
    pub fn with_secrets_sealer(mut self, sealer: impl SecretsSealer) -> Self {
        self.secrets = Arc::new(sealer);
        self
    }

    async fn mutate(
        &self,
        mut obj: StoredObject,
        expected: Option<ResourceVersion>,
        delete: bool,
    ) -> Result<StoredObject> {
        let sealer = self.secrets.clone();
        self.run(move |connection| {
            let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let previous = get_current(&tx, &obj.key)?;
            match (expected, previous.as_ref()) {
                (None, Some(_)) => return Err(Error::AlreadyExists(obj.key)),
                (Some(_), None) => return Err(Error::NotFound(obj.key)),
                (Some(expected), Some(old)) if expected != old.revision => {
                    return Err(Error::Conflict {
                        expected,
                        actual: old.revision,
                    })
                }
                _ => {}
            }
            let kind = if delete {
                EventKind::Deleted
            } else if previous.is_some() {
                EventKind::Modified
            } else {
                EventKind::Added
            };
            if delete {
                obj.value = previous.expect("validated existing object").value;
            } else if is_secret_key(obj.key.as_str()) {
                obj.value = sealer.seal(&obj.value)?;
            }
            tx.execute(
                "UPDATE registry_meta SET revision=revision+1 WHERE singleton=1",
                [],
            )?;
            let new_revision = head(&tx)?.0;
            let returned_value = if delete {
                obj.value.clone()
            } else {
                decode_row_value(&sealer, obj.value.clone())?
            };
            tx.execute(
                "INSERT INTO registry_versions(key,revision,value,kind) VALUES(?1,?2,?3,?4)",
                params![
                    obj.key.as_str(),
                    revision_i64(new_revision)?,
                    &obj.value,
                    kind_number(kind)
                ],
            )?;
            tx.commit()?;
            let stored_revision: i64 = connection.query_row(
                "SELECT revision FROM registry_versions WHERE key=?1 ORDER BY revision DESC LIMIT 1",
                [obj.key.as_str()],
                |r| r.get(0),
            )?;
            let stored_revision = read_revision_row(stored_revision)?;
            Ok(StoredObject {
                revision: stored_revision,
                value: returned_value,
                ..obj
            })
        })
        .await
    }

    async fn changes(
        &self,
        prefix: String,
        after: ResourceVersion,
    ) -> Result<(Vec<WatchEvent>, ResourceVersion)> {
        let sealer = self.secrets.clone();
        self.run(move |connection| {
            let tx = connection.transaction()?;
            let (current, floor) = head(&tx)?;
            validate_revision(after, current, floor)?;
            let mut statement = tx.prepare(
                "SELECT v.key,v.revision,v.value,v.kind,p.revision,p.value,p.kind
                FROM registry_versions v LEFT JOIN registry_versions p
                ON p.key=v.key AND p.revision=(SELECT MAX(prior.revision) FROM registry_versions prior
                    WHERE prior.key=v.key AND prior.revision<v.revision)
                WHERE v.revision>?1 AND substr(v.key,1,length(?2))=?2 ORDER BY v.revision LIMIT 256",
            )?;
            let rows = statement.query_map(params![revision_i64(after)?, prefix], |r| {
                let key: String = r.get(0)?;
                Ok((key, read_revision(r, 1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, i64>(3)?, r.get::<_, Option<i64>>(4)?, r.get::<_, Option<Vec<u8>>>(5)?, r.get::<_, Option<i64>>(6)?))
            })?;
            let raw = rows.collect::<std::result::Result<Vec<_>, _>>()?;
            drop(statement);
            drop(tx);
            let mut events = Vec::with_capacity(raw.len());
            for (key, revision, value, kind, previous_revision, previous_value, previous_kind) in raw {
                let previous_revision = match previous_revision {
                    Some(revision) => Some(u64::try_from(revision).map_err(|_| Error::SchemaVersion(revision))?),
                    None => None,
                };
                let kind = match kind {
                    0 => EventKind::Added,
                    1 => EventKind::Modified,
                    _ => EventKind::Deleted,
                };
                let value = decode_row_value(&sealer, value)?;
                let previous = match (previous_kind, previous_revision, previous_value) {
                    (Some(0 | 1), Some(revision), Some(bytes)) => Some(StoredObject {
                        key: StoreKey(key.clone()),
                        revision,
                        value: if is_secret_key(&key) && bytes.starts_with(GEO_ENVELOPE) {
                            sealer.open(&bytes)?
                        } else {
                            bytes
                        },
                    }),
                    _ => None,
                };
                events.push(WatchEvent { previous, kind, revision, object: Some(StoredObject { key: StoreKey(key), revision, value }) });
            }
            let next = if events.len() == 256 {
                events.last().expect("full batch").revision
            } else {
                current
            };
            Ok((events, next))
        })
        .await
    }
}

fn read_revision(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(index)?;
    u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, value))
}

fn read_revision_row(value: i64) -> rusqlite::Result<ResourceVersion> {
    u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(0, value))
}

fn revision_i64(rev: ResourceVersion) -> Result<i64> {
    i64::try_from(rev).map_err(|_| Error::Invalid("revision exceeds backend range".into()))
}

fn head(c: &Connection) -> Result<(ResourceVersion, ResourceVersion)> {
    Ok(c.query_row(
        "SELECT revision,compacted FROM registry_meta WHERE singleton=1",
        [],
        |r| Ok((read_revision(r, 0)?, read_revision(r, 1)?)),
    )?)
}

fn validate_revision(
    rev: ResourceVersion,
    current: ResourceVersion,
    floor: ResourceVersion,
) -> Result<()> {
    if rev < floor {
        return Err(Error::Compacted {
            requested: rev,
            floor,
        });
    }
    if rev > current {
        return Err(Error::FutureRevision {
            requested: rev,
            current,
        });
    }
    Ok(())
}

fn get_current(c: &Connection, key: &StoreKey) -> Result<Option<StoredObject>> {
    let row = c.query_row("SELECT revision,value,kind FROM registry_versions WHERE key=?1 ORDER BY revision DESC LIMIT 1",
        [key.as_str()], |r| Ok((read_revision(r, 0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,i64>(2)?))).optional()?;
    Ok(row
        .filter(|(_, _, kind)| *kind != 2)
        .map(|(revision, value, _)| StoredObject {
            key: key.clone(),
            revision,
            value,
        }))
}

fn kind_number(k: EventKind) -> i64 {
    match k {
        EventKind::Added => 0,
        EventKind::Modified => 1,
        EventKind::Deleted => 2,
        EventKind::Bookmark => unreachable!(),
    }
}

fn now_ms() -> Result<i64> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| Error::Worker(e.to_string()))?;
    i64::try_from(elapsed.as_millis())
        .map_err(|_| Error::Invalid("clock exceeds backend range".into()))
}

#[async_trait]
impl Storage for SqliteStore {
    async fn get(&self, key: &StoreKey) -> Result<Option<StoredObject>> {
        let key = key.clone();
        let sealer = self.secrets.clone();
        self.run(move |c| {
            let current = get_current(c, &key)?;
            current
                .map(|o| {
                    decode_row_value(&sealer, o.value).map(|value| StoredObject { value, ..o })
                })
                .transpose()
        })
        .await
    }

    async fn list(&self, sel: ListSelect) -> Result<ObjectList> {
        validate_prefix(&sel.prefix)?;
        if sel.limit == 0 || sel.limit > 4096 {
            return Err(Error::Invalid("LIST limit must be 1..4096".into()));
        }
        if sel
            .start_after
            .as_ref()
            .is_some_and(|key| !key.as_str().starts_with(&sel.prefix))
        {
            return Err(Error::Invalid(
                "continuation key is outside the selection".into(),
            ));
        }
        let sealer = self.secrets.clone();
        self.run(move |connection| {
            let tx=connection.transaction()?;
            let (current,floor)=head(&tx)?;
            let revision=sel.at_revision.filter(|r| *r!=0).unwrap_or(current);
            validate_revision(revision,current,floor)?;
            let mut statement=tx.prepare("SELECT v.key,v.revision,v.value FROM registry_versions v
                WHERE substr(v.key,1,length(?1))=?1 AND v.key>?2 AND v.kind!=2
                AND v.revision=(SELECT MAX(p.revision) FROM registry_versions p WHERE p.key=v.key AND p.revision<=?3)
                ORDER BY v.key LIMIT ?4")?;
            let rows=statement.query_map(params![sel.prefix,sel.start_after.as_ref().map(StoreKey::as_str).unwrap_or(""),revision_i64(revision)?,(sel.limit+1) as i64], |r| {
                Ok((StoreKey(r.get(0)?), read_revision(r, 1)?, r.get::<_, Vec<u8>>(2)?))
            })?;
            let raw=rows.collect::<std::result::Result<Vec<_>,_>>()?;
            drop(statement);
            drop(tx);
            let mut items=raw.into_iter().map(|(key,revision,value)| Ok(StoredObject { key, revision, value: decode_row_value(&sealer, value)? })).collect::<Result<Vec<_>>>()?;
            let next_after=if items.len()>sel.limit { items.pop();items.last().map(|x|x.key.clone()) } else { None };
            Ok(ObjectList { items,revision,next_after })
        }).await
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
                value: vec![],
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
        let anchor = self
            .run(move |connection| {
                let (current, floor) = head(connection)?;
                let revision = requested.unwrap_or(current);
                validate_revision(revision, current, floor)?;
                Ok(revision)
            })
            .await?;
        let store = self.clone();
        Ok(Box::pin(async_stream::try_stream! {
            if requested.is_none() {
                let mut next=None;
                if anchor > 0 { loop {
                    let page=store.list(ListSelect { prefix:sel.prefix.clone(),at_revision:Some(anchor),start_after:next,limit:256 }).await?;
                    for object in page.items {
                        yield WatchEvent { previous:None,kind:EventKind::Added,revision:object.revision,object:Some(object) };
                    }
                    next=page.next_after;
                    if next.is_none() { break; }
                }}
                yield WatchEvent { previous:None,kind:EventKind::Bookmark,revision:anchor,object:None };
            }
            let mut cursor=anchor;
            let mut bookmark=tokio::time::Instant::now();
            loop {
                let (events,next)=store.changes(sel.prefix.clone(),cursor).await?;
                let full=events.len()==256;
                for event in events { yield event; }
                cursor=next;
                if bookmark.elapsed()>=sel.bookmark_interval {
                    yield WatchEvent { previous:None,kind:EventKind::Bookmark,revision:cursor,object:None };
                    bookmark=tokio::time::Instant::now();
                }
                if !full { tokio::time::sleep(Duration::from_millis(50)).await; }
            }
        }))
    }

    async fn compact(&self, rev: ResourceVersion) -> Result<()> {
        self.run(move |connection| {
            let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let (current, floor) = head(&tx)?;
            if rev > current {
                return Err(Error::FutureRevision {
                    requested: rev,
                    current,
                });
            }
            if rev <= floor {
                return Ok(());
            }
            // Retain each key's baseline at the floor, plus all newer changes.
            tx.execute(
                "DELETE FROM registry_versions WHERE revision<?1 AND revision NOT IN
                (SELECT MAX(revision) FROM registry_versions WHERE revision<=?1 GROUP BY key)",
                [revision_i64(rev)?],
            )?;
            tx.execute(
                "UPDATE registry_meta SET compacted=?1 WHERE singleton=1",
                [revision_i64(rev)?],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    async fn lease_grant(&self, ttl: Duration) -> Result<Lease> {
        let ttl_ms = i64::try_from(ttl.as_millis())
            .map_err(|_| Error::Invalid("lease TTL too large".into()))?;
        if ttl_ms <= 0 {
            return Err(Error::Invalid("lease TTL must be at least 1ms".into()));
        }
        self.run(move |connection| {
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
        self.run(move |connection| {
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
            .run(move |connection| {
                let (current, floor) = head(connection)?;
                Ok(maintenance_revision(current, floor, window))
            })
            .await?;
        if let Some(rev) = compact_to {
            self.compact(rev).await?;
        }
        self.run(|connection| {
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

    fn object(key: &str, value: &str) -> StoredObject {
        StoredObject {
            key: StoreKey::new(key).unwrap(),
            value: value.as_bytes().to_vec(),
            revision: 0,
        }
    }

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
}
