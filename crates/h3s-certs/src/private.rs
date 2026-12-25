//! Small, explicit runtime credential-file operations. Secret contents never
//! enter errors. Paths must be inside operator-selected private directories.
use crate::{Error, Result};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
};

/// Verify that `path` is a private (mode `0700`) non-symlink directory.
///
/// # Errors
/// Returns an error when the directory cannot be created or has unsafe permissions.
pub fn directory(path: &Path) -> Result<()> {
    super::private_directory(path)
}

/// Read a private (mode `0600`) regular non-symlink file up to `limit` bytes.
///
/// # Errors
/// Returns an error when the file is missing, oversized, a symlink, or not mode `0600`.
pub fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    check(&file)?;
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(Error::Invalid("credential file exceeds size limit".into()));
    }
    Ok(bytes)
}

fn check(file: &fs::File) -> Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(Error::Invalid("credential must be a regular file".into()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(Error::Invalid(
                "credential requires private mode 0600".into(),
            ));
        }
    }
    Ok(())
}

/// Atomically write `bytes` into a private directory, replacing only when `replace` is true.
///
/// # Errors
/// Returns an error when the parent directory is invalid, existing target permissions
/// are unsafe, or atomic persistence fails.
pub fn write(path: &Path, bytes: &[u8], replace: bool) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| Error::Invalid("credential parent directory required".into()))?;
    directory(parent)?;
    check_existing(path, replace)?;
    let temp = write_temp_file(parent, bytes)?;
    persist_temp(temp, path, replace)?;
    sync_parent(parent)
}

/// # Errors
fn check_existing(path: &Path, replace: bool) -> Result<()> {
    if replace && path.try_exists()? {
        let _ = read(path, 1024 * 1024)?;
    }
    Ok(())
}

/// # Errors
fn persist_temp(temp: tempfile::NamedTempFile, path: &Path, replace: bool) -> Result<()> {
    if replace {
        temp.persist(path).map_err(|e| Error::Io(e.error))?;
    } else {
        temp.persist_noclobber(path)
            .map_err(|e| Error::Io(e.error))?;
    }
    Ok(())
}

/// # Errors
fn write_temp_file(parent: &Path, bytes: &[u8]) -> Result<tempfile::NamedTempFile> {
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    Ok(temp)
}

/// # Errors
fn sync_parent(parent: &Path) -> Result<()> {
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

/// Hold the returned file for the process lifetime. A second agent must fail,
/// not silently start another reconciler for the same local state directory.
///
/// # Errors
/// Returns an error when the lock file cannot be opened securely or is already held.
pub fn exclusive_process_lock(path: &Path) -> Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    check(&file)?;
    fs2::FileExt::try_lock_exclusive(&file)?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics when credential write, replace, noclobber, or lock semantics fail.
    #[test]
    fn write_read_replace_and_lock_enforce_private_modes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("priv");
        let target = root.join("secret.json");
        write(&target, b"first", false).expect("create");
        assert_eq!(read(&target, 64).expect("read"), b"first");
        assert!(write(&target, b"dup", false).is_err(), "noclobber rejects");
        write(&target, b"second", true).expect("replace");
        assert_eq!(read(&target, 64).expect("read"), b"second");
        assert!(read(&target, 2).is_err(), "limit rejects oversized file");
        let lock_path = root.join("proc.lock");
        let _lock = exclusive_process_lock(&lock_path).expect("first lock");
        assert!(
            exclusive_process_lock(&lock_path).is_err(),
            "second lock fails"
        );
    }

    /// # Panics
    /// Panics when insecure permissions or non-regular targets are accepted.
    #[test]
    fn rejects_root_path_and_world_readable_targets() {
        assert!(write(Path::new("/"), b"x", false).is_err(), "root rejected");
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("priv");
        directory(&root).expect("create dir");
        let target = root.join("open.json");
        fs::write(&target, b"open").expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).expect("chmod");
            assert!(read(&target, 64).is_err(), "0644 read rejected");
            assert!(
                write(&target, b"new", true).is_err(),
                "0644 replace rejected"
            );
        }
        assert!(
            check(&fs::File::open(&root).expect("open dir")).is_err(),
            "directory rejected as credential file"
        );
    }
}
