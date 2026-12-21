//! Shared row decoding for the SQLite and PostgreSQL registry backends.

use std::sync::Arc;

use crate::{
    Error, EventKind, ResourceVersion, Result, SecretsSealer, StoreKey, StoredObject, WatchEvent,
};

/// Stored Geode custody envelope marker; mirrors `geode::ENVELOPE`.
pub(crate) const GEO_ENVELOPE: &[u8] = b"H3SGEO1:";

/// Whether a registry key addresses a Secret object.
pub(crate) fn is_secret_key(key: &str) -> bool {
    key.strip_prefix("/registry/")
        .is_some_and(|tail| tail.split('/').next() == Some("secrets"))
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
/// Decode a stored row value through custody only when it carries an envelope.
pub(crate) fn decode_row_value(sealer: &Arc<dyn SecretsSealer>, value: Vec<u8>) -> Result<Vec<u8>> {
    if value.starts_with(GEO_ENVELOPE) {
        return sealer.open(&value);
    }
    Ok(value)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
/// Decode a previous live value for a Secret key, leaving unsealed rows intact.
pub(crate) fn decode_pre_image(
    sealer: &Arc<dyn SecretsSealer>,
    key: &StoreKey,
    raw: Vec<u8>,
) -> Result<Vec<u8>> {
    if is_secret_key(key.as_str()) && raw.starts_with(GEO_ENVELOPE) {
        return sealer.open(&raw);
    }
    Ok(raw)
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
/// Decode a materialized current row, hiding tombstones (`kind == 2`).
pub(crate) fn decode_current_parts(
    parts: Option<(i64, Vec<u8>, i64)>,
    key: &StoreKey,
    sealer: &Arc<dyn SecretsSealer>,
) -> Result<Option<StoredObject>> {
    let Some((revision, value, kind)) = parts else {
        return Ok(None);
    };
    if kind == 2 {
        return Ok(None);
    }
    let Ok(revision) = u64::try_from(revision) else {
        return Err(Error::SchemaVersion(revision));
    };
    Ok(Some(StoredObject {
        key: key.clone(),
        revision,
        value: decode_row_value(sealer, value)?,
    }))
}

/// Raw version row with its pre-image columns.
pub(crate) struct RawChange {
    pub(crate) key: String,
    pub(crate) revision: ResourceVersion,
    pub(crate) value: Vec<u8>,
    pub(crate) kind: i64,
    pub(crate) previous_revision: Option<i64>,
    pub(crate) previous_value: Option<Vec<u8>>,
    pub(crate) previous_kind: Option<i64>,
}

pub(crate) fn event_kind(kind: i64) -> EventKind {
    match kind {
        0 => EventKind::Added,
        1 => EventKind::Modified,
        _ => EventKind::Deleted,
    }
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
/// Decode one version row into a wire watch event, using pre-image columns only.
pub(crate) fn decode_change_row(
    row: RawChange,
    sealer: &Arc<dyn SecretsSealer>,
) -> Result<WatchEvent> {
    let revision = row.revision;
    let kind = event_kind(row.kind);
    let previous = decode_previous(&row, sealer)?;
    let value = decode_row_value(sealer, row.value)?;
    Ok(WatchEvent {
        previous,
        kind,
        revision,
        object: Some(StoredObject {
            key: StoreKey::new(row.key)?,
            revision,
            value,
        }),
    })
}

/// # Errors
/// Returns an error when the storage operation or validation fails.
fn decode_previous(
    row: &RawChange,
    sealer: &Arc<dyn SecretsSealer>,
) -> Result<Option<StoredObject>> {
    let Some(previous_revision) = row.previous_revision else {
        return Ok(None);
    };
    if !matches!(row.previous_kind, Some(0 | 1)) {
        return Ok(None);
    }
    let Some(previous_value) = row.previous_value.clone() else {
        return Ok(None);
    };
    let key = StoreKey::new(row.key.clone())?;
    let value = decode_pre_image(sealer, &key, previous_value)?;
    let Ok(revision) = u64::try_from(previous_revision) else {
        return Err(Error::SchemaVersion(previous_revision));
    };
    Ok(Some(StoredObject {
        key,
        revision,
        value,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Unsealed;

    struct Reject;

    impl SecretsSealer for Reject {
        fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
            Ok(plaintext.to_vec())
        }

        fn open(&self, _sealed: &[u8]) -> Result<Vec<u8>> {
            Err(Error::Invalid("bad envelope".into()))
        }
    }

    fn sealer() -> Arc<dyn SecretsSealer> {
        Arc::new(Unsealed)
    }

    fn raw(kind: i64, previous: Option<(i64, Vec<u8>, i64)>) -> RawChange {
        RawChange {
            key: "/registry/configmaps/default/a".into(),
            revision: 2,
            value: b"two".to_vec(),
            kind,
            previous_revision: previous.as_ref().map(|p| p.0),
            previous_value: previous.as_ref().map(|p| p.1.clone()),
            previous_kind: previous.map(|p| p.2),
        }
    }

    /// # Panics
    /// Panics when row decoding misclassifies a case.
    #[test]
    fn change_rows_decode_added_modified_deleted_and_malformed() {
        let added = decode_change_row(raw(0, None), &sealer()).unwrap();
        assert_eq!(added.kind, EventKind::Added);
        assert!(added.previous.is_none());
        let modified = decode_change_row(raw(1, Some((1, b"one".to_vec(), 1))), &sealer()).unwrap();
        assert_eq!(modified.previous.unwrap().value, b"one");
        let deleted = decode_change_row(raw(2, Some((1, b"one".to_vec(), 0))), &sealer()).unwrap();
        assert_eq!(deleted.kind, EventKind::Deleted);
        let no_kind = decode_change_row(raw(1, Some((1, b"one".to_vec(), 2))), &sealer()).unwrap();
        assert!(no_kind.previous.is_none());
        let mut bad = raw(0, None);
        bad.key = "bad".into();
        assert!(decode_change_row(bad, &sealer()).is_err());
        let mut bad_rev = raw(1, Some((-1, b"one".to_vec(), 1)));
        bad_rev.previous_revision = Some(-1);
        assert!(decode_change_row(bad_rev, &sealer()).is_err());
        let _ = event_kind(7);
    }

    /// # Panics
    /// Panics when current rows or custody envelopes decode differently.
    #[test]
    fn current_rows_hide_tombstones_and_open_envelopes() {
        let key = StoreKey::new("/registry/configmaps/default/a").unwrap();
        assert!(decode_current_parts(None, &key, &sealer())
            .unwrap()
            .is_none());
        assert!(
            decode_current_parts(Some((1, b"x".to_vec(), 2)), &key, &sealer())
                .unwrap()
                .is_none()
        );
        assert_eq!(
            decode_current_parts(Some((3, b"x".to_vec(), 1)), &key, &sealer())
                .unwrap()
                .unwrap()
                .revision,
            3
        );
        assert!(decode_current_parts(Some((-1, b"x".to_vec(), 1)), &key, &sealer()).is_err());
        let sealed = [GEO_ENVELOPE, b"x"].concat();
        assert_eq!(decode_row_value(&sealer(), sealed.clone()).unwrap(), sealed);
        let reject: Arc<dyn SecretsSealer> = Arc::new(Reject);
        assert!(decode_row_value(&reject, sealed.clone()).is_err());
        let secret = StoreKey::new("/registry/secrets/default/s").unwrap();
        assert!(decode_pre_image(&reject, &secret, sealed.clone()).is_err());
        let plain_secret = StoreKey::new("/registry/secrets/default/plain").unwrap();
        assert_eq!(
            decode_pre_image(&reject, &plain_secret, b"plain".to_vec()).unwrap(),
            b"plain".to_vec()
        );
        let config = StoreKey::new("/registry/configmaps/default/a").unwrap();
        assert_eq!(
            decode_pre_image(&reject, &config, sealed).unwrap(),
            [GEO_ENVELOPE, b"x"].concat()
        );
        assert!(is_secret_key("/registry/secrets/default/s"));
        assert!(!is_secret_key("/registry/configmaps/default/s"));
        assert_eq!(event_kind(0), EventKind::Added);
        assert_eq!(event_kind(1), EventKind::Modified);
        assert_eq!(event_kind(2), EventKind::Deleted);
    }
}
