//! Backup and restore filesystem helpers preserving regular-file checks and modes.

use std::fs::Metadata;
use std::path::Path;

use crate::RunResult;

/// # Errors
fn require_regular_file(
    source: &Path,
) -> Result<Metadata, Box<dyn std::error::Error + Send + Sync>> {
    let metadata = std::fs::symlink_metadata(source)?;
    if !metadata.is_file() {
        return Err(format!("{} must be a regular file", source.display()).into());
    }
    Ok(metadata)
}

/// # Errors
fn remove_existing_if_allowed(destination: &Path, replace: bool) -> RunResult {
    if !replace {
        return Err(format!("{} already exists", destination.display()).into());
    }
    std::fs::remove_file(destination)?;
    Ok(())
}

/// # Errors
fn ensure_parent_dir(destination: &Path) -> RunResult {
    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent)?;
    }
    Ok(())
}

/// # Errors
fn prepare_destination(destination: &Path, replace: bool) -> RunResult {
    if destination.try_exists()? {
        remove_existing_if_allowed(destination, replace)?;
    }
    ensure_parent_dir(destination)
}

/// Copy one regular file (rejecting symlinks/directories) and preserve permissions.
///
/// # Errors
/// Returns metadata, existing-destination, copy, or permission errors.
pub(crate) fn copy_regular(source: &Path, destination: &Path, replace: bool) -> RunResult {
    let metadata = require_regular_file(source)?;
    prepare_destination(destination, replace)?;
    std::fs::copy(source, destination)?;
    #[cfg(unix)]
    std::fs::set_permissions(destination, metadata.permissions())?;
    Ok(())
}

/// # Errors
fn require_real_dir(source: &Path) -> Result<Metadata, Box<dyn std::error::Error + Send + Sync>> {
    let metadata = std::fs::symlink_metadata(source)?;
    if !metadata.is_dir() {
        return Err(format!("{} must be a real directory", source.display()).into());
    }
    Ok(metadata)
}

/// # Errors
fn copy_tree_entry(entry: &std::fs::DirEntry, destination: &Path) -> RunResult {
    let source = entry.path();
    let target = destination.join(entry.file_name());
    let metadata = std::fs::symlink_metadata(&source)?;
    if metadata.is_dir() {
        copy_tree(&source, &target)
    } else {
        copy_regular(&source, &target, false)
    }
}

/// # Errors
fn create_dir_with_mode(destination: &Path, _metadata: &Metadata) -> RunResult {
    std::fs::create_dir_all(destination)?;
    #[cfg(unix)]
    std::fs::set_permissions(destination, _metadata.permissions())?;
    Ok(())
}

/// Recursively copy a real directory tree preserving directory and file permissions.
///
/// # Errors
/// Returns metadata, symlink rejection, directory creation, or copy errors.
fn copy_dir_entries(source: &Path, destination: &Path) -> RunResult {
    for entry in std::fs::read_dir(source)? {
        copy_tree_entry(&entry?, destination)?;
    }
    Ok(())
}

/// # Errors
pub(crate) fn copy_tree(source: &Path, destination: &Path) -> RunResult {
    let metadata = require_real_dir(source)?;
    create_dir_with_mode(destination, &metadata)?;
    copy_dir_entries(source, destination)
}

/// # Errors
fn replace_tls_dir(source: &Path, target: &Path) -> RunResult {
    if target.try_exists()? {
        std::fs::remove_dir_all(target)?;
    }
    copy_tree(source, target)
}

/// Restore the database store, TLS directory, cluster CA, and join token from a backup.
///
/// # Errors
/// Returns lock, storage restore, removal, or copy errors.
pub(crate) fn restore(data_dir: &Path, from: &Path) -> RunResult {
    let server = data_dir.join("server");
    let _registry = h3s_certs::private::exclusive_process_lock(&server.join("db/.registry.lock"))?;
    h3s_storage::backup::restore(data_dir, from)?;
    let source_server = from.join("server");
    replace_tls_dir(&source_server.join("tls"), &server.join("tls"))?;
    copy_regular(&source_server.join("ca.crt"), &server.join("ca.crt"), true)?;
    copy_regular(
        &source_server.join("node-token"),
        &server.join("node-token"),
        true,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics when backup/restore file copying or symlink rejection differs.
    #[test]
    fn copy_regular_and_tree_reject_non_regular_and_handle_replace() {
        let Ok(dir) = tempfile::tempdir() else {
            return;
        };
        let src_dir = dir.path().join("src");
        let sub = src_dir.join("nested");
        assert!(std::fs::create_dir_all(&sub).is_ok());
        let file = sub.join("a.txt");
        assert!(std::fs::write(&file, b"hello").is_ok());
        let dst_dir = dir.path().join("dst");
        assert!(copy_tree(&src_dir, &dst_dir).is_ok());
        assert!(copy_regular(&file, &dst_dir.join("nested/a.txt"), false).is_err());
        assert!(copy_regular(&file, &dst_dir.join("nested/a.txt"), true).is_ok());
        assert!(copy_regular(&src_dir, &dir.path().join("out"), false).is_err());
        assert!(copy_tree(&file, &dir.path().join("out-dir")).is_err());
        assert!(replace_tls_dir(&src_dir, &dst_dir).is_ok());
    }
}
