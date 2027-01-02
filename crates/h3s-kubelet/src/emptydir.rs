//! `emptyDir` volume parsing, host staging, memory tmpfs mounting, and cleanup.
use crate::{invalid, pod, Result};
use h3s_api::{pod_profile::safe_component, quantity::Quantity};
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
};

const EMPTYDIR_DIR: &str = "emptydir";
#[cfg(any(target_os = "linux", test))]
const MEMORY_SOURCE: &str = "h3s-emptydir";
const MAX_SIZE_LIMIT: u64 = 512 * 1024 * 1024;
const DEFAULT_MEMORY_SIZE: u64 = 64 * 1024 * 1024;

/// A validated `emptyDir` volume declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EmptyDir {
    name: String,
    memory: bool,
    size_limit: Option<u64>,
}

impl EmptyDir {
    /// Returns the volume name.
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// Returns whether this emptyDir uses a memory-backed tmpfs.
    pub(crate) fn is_memory(&self) -> bool {
        self.medium() == "Memory"
    }

    /// Returns the emptyDir medium string (`""` or `"Memory"`).
    pub(crate) fn medium(&self) -> &'static str {
        if self.memory {
            "Memory"
        } else {
            ""
        }
    }

    /// Returns the explicit size limit in bytes, when supplied.
    pub(crate) fn size_limit_bytes(&self) -> Option<u64> {
        self.size_limit
    }

    /// Returns the enforced size limit, including the default memory cap.
    pub(crate) fn effective_size_bytes(&self) -> Option<u64> {
        if self.memory {
            Some(self.size_limit_bytes().unwrap_or(DEFAULT_MEMORY_SIZE))
        } else {
            self.size_limit_bytes()
        }
    }
}

/// Parses and validates all emptyDir volumes in a Pod spec.
///
/// # Errors
/// Returns an error for malformed volumes, invalid names, media, or size limits.
pub(crate) fn parse(p: &Value) -> Result<Vec<EmptyDir>> {
    let mut out = Vec::new();
    for volume in volumes(p)? {
        if let Some(empty) = parse_volume(volume)? {
            out.push(empty);
        }
    }
    Ok(out)
}

/// # Errors
/// Returns an error when the Pod volumes field is not an array.
fn volumes(p: &Value) -> Result<&[Value]> {
    let value = p.pointer("/spec/volumes").unwrap_or(&Value::Null);
    if value.is_null() {
        return Ok(&[]);
    }
    value
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| invalid("Pod volumes must be an array"))
}

/// # Errors
/// Returns an error for an invalid emptyDir object, name, or field.
fn parse_volume(volume: &Value) -> Result<Option<EmptyDir>> {
    let Some(source) = volume.get("emptyDir").filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let name = empty_dir_name(volume)?;
    let fields = source
        .as_object()
        .ok_or_else(|| invalid("emptyDir must be an object"))?;
    validate_fields(fields)?;
    Ok(Some(EmptyDir {
        name: name.to_owned(),
        memory: parse_medium(fields.get("medium"))?,
        size_limit: parse_limit_field(fields.get("sizeLimit"))?,
    }))
}

/// # Errors
/// Returns an error when the volume name is missing or unsafe.
fn empty_dir_name(volume: &Value) -> Result<&str> {
    let name = pod::text(volume, "name")?;
    if safe_component(name) && !name.starts_with('.') {
        Ok(name)
    } else {
        Err(invalid("invalid emptyDir volume name"))
    }
}

/// # Errors
/// Returns an error when emptyDir contains an unsupported field.
fn validate_fields(fields: &serde_json::Map<String, Value>) -> Result<()> {
    if fields
        .keys()
        .any(|key| !matches!(key.as_str(), "medium" | "sizeLimit"))
    {
        return Err(invalid("unsupported emptyDir field"));
    }
    Ok(())
}

/// # Errors
/// Returns an error when an explicit sizeLimit is invalid.
fn parse_limit_field(value: Option<&Value>) -> Result<Option<u64>> {
    match value.filter(|value| !value.is_null()) {
        Some(value) => parse_size_limit(value).map(Some),
        None => Ok(None),
    }
}

/// # Errors
/// Returns an error when medium is neither empty nor Memory.
fn parse_medium(value: Option<&Value>) -> Result<bool> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(false);
    };
    match value.as_str() {
        Some("") => Ok(false),
        Some("Memory") => Ok(true),
        _ => Err(invalid("emptyDir medium must be empty or Memory")),
    }
}

/// # Errors
/// Returns an error when sizeLimit is not a positive bounded quantity string.
fn parse_size_limit(value: &Value) -> Result<u64> {
    let text = value
        .as_str()
        .ok_or_else(|| invalid("emptyDir sizeLimit must be a quantity string"))?;
    let bytes = Quantity::parse(text)
        .and_then(|quantity| quantity.as_bytes())
        .and_then(|bytes| u64::try_from(bytes).ok())
        .filter(|bytes| *bytes > 0 && *bytes <= MAX_SIZE_LIMIT)
        .ok_or_else(|| invalid("emptyDir sizeLimit must be positive and <= 512Mi"))?;
    Ok(bytes)
}

/// Returns the host path for a Pod's emptyDir volume.
pub(crate) fn host_path(pod_root: &Path, name: &str) -> PathBuf {
    pod_root.join(EMPTYDIR_DIR).join(name)
}

/// Stages every emptyDir volume for a Pod under its controlled directory.
///
/// # Errors
/// Returns an error for unsafe paths, symlinks, invalid memory mounts, or I/O failures.
pub(crate) fn stage(pod_root: &Path, volumes: &[EmptyDir]) -> Result<()> {
    if volumes.is_empty() {
        return Ok(());
    }
    require_real_directory(pod_root, "Pod root must be a real directory")?;
    let base = prepare_empty_root(pod_root)?;
    for volume in volumes {
        stage_one(&base, volume)?;
    }
    Ok(())
}

/// # Errors
/// Returns an error when the managed emptyDir parent cannot be prepared.
fn prepare_empty_root(pod_root: &Path) -> Result<PathBuf> {
    let base = pod_root.join(EMPTYDIR_DIR);
    ensure_directory(&base, 0o700)?;
    Ok(base)
}

/// # Errors
/// Returns an error when a volume directory or memory mount fails.
fn stage_one(base: &Path, volume: &EmptyDir) -> Result<()> {
    let path = base.join(volume.name());
    ensure_directory(&path, 0o777)?;
    if volume.is_memory() {
        let size = volume.effective_size_bytes().unwrap_or(DEFAULT_MEMORY_SIZE);
        stage_memory(&path, size)?;
    }
    Ok(())
}

/// # Errors
/// Returns an error when the path is missing, a symlink, or not a directory.
fn require_real_directory(path: &Path, message: &'static str) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(invalid(message));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the path is unsafe or cannot be created/updated.
fn ensure_directory(path: &Path, permissions: u32) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => verify_existing_directory(&meta, "emptyDir path must be a real directory")?,
        Err(error) => directory_error(path, error)?,
    }
    set_mode(path, permissions)
}

/// # Errors
/// Returns the original metadata error unless the path is simply missing.
fn directory_error(path: &Path, error: std::io::Error) -> Result<()> {
    if error.kind() == std::io::ErrorKind::NotFound {
        create_directory(path)
    } else {
        Err(error.into())
    }
}

/// # Errors
/// Returns an error when the existing path is a symlink or not a directory.
fn verify_existing_directory(meta: &fs::Metadata, message: &'static str) -> Result<()> {
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(invalid(message));
    }
    Ok(())
}

/// # Errors
/// Returns an I/O error when the directory cannot be created.
fn create_directory(path: &Path) -> Result<()> {
    fs::create_dir(path)?;
    Ok(())
}

/// # Errors
/// Returns an error when setting directory permissions fails.
fn set_mode(path: &Path, permissions: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(permissions))?;
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn tmpfs_options(size: u64) -> String {
    format!("size={size},nosuid,nodev,mode=0777")
}

#[cfg(all(any(target_os = "linux", test), target_os = "linux"))]
type MountFlags = libc::c_ulong;
#[cfg(all(any(target_os = "linux", test), not(target_os = "linux")))]
type MountFlags = libc::c_int;
#[cfg(all(any(target_os = "linux", test), target_os = "linux"))]
const MOUNT_NOSUID: MountFlags = libc::MS_NOSUID;
#[cfg(all(any(target_os = "linux", test), target_os = "linux"))]
const MOUNT_NODEV: MountFlags = libc::MS_NODEV;
#[cfg(all(any(target_os = "linux", test), not(target_os = "linux")))]
const MOUNT_NOSUID: MountFlags = libc::MNT_NOSUID;
#[cfg(all(any(target_os = "linux", test), not(target_os = "linux")))]
const MOUNT_NODEV: MountFlags = libc::MNT_NODEV;

#[cfg(any(target_os = "linux", test))]
fn mount_flags() -> MountFlags {
    MOUNT_NOSUID | MOUNT_NODEV
}

/// # Errors
/// Returns an error when a syscall result is nonzero.
#[cfg(any(target_os = "linux", test))]
fn check_syscall(result: libc::c_int) -> Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().into())
    }
}

/// # Errors
/// Returns an error when the memory tmpfs mount check or mount fails.
fn stage_memory(path: &Path, size: u64) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        if memory_mounted(path)? {
            return Ok(());
        }
        mount_tmpfs(path, size)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (path, size);
        Err(invalid("Memory emptyDir requires Linux"))
    }
}

/// # Errors
/// Returns an error when the tmpfs mount syscall fails.
#[cfg(any(target_os = "linux", test))]
fn mount_tmpfs(path: &Path, size: u64) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::{ffi::CString, os::unix::ffi::OsStrExt};
        let target = CString::new(path.as_os_str().as_bytes()).map_err(std::io::Error::other)?;
        let options = CString::new(tmpfs_options(size)).map_err(std::io::Error::other)?;
        // SAFETY: all strings are NUL-terminated and remain live for mount;
        // path is an agent-owned real directory below the Pod root.
        check_syscall(unsafe {
            libc::mount(
                c"h3s-emptydir".as_ptr(),
                target.as_ptr(),
                c"tmpfs".as_ptr(),
                mount_flags(),
                options.as_ptr().cast(),
            )
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (path, size);
        Err(invalid("Memory emptyDir requires Linux"))
    }
}

/// # Errors
/// Returns an error when the path is non-UTF-8 or mountinfo cannot be read.
#[cfg(any(target_os = "linux", test))]
fn memory_mounted(path: &Path) -> Result<bool> {
    let target = path
        .to_str()
        .ok_or_else(|| invalid("non UTF-8 emptyDir path"))?;
    let escaped = escape_mount_path(target);
    let info = mountinfo()?;
    Ok(target_mounted(&info, &escaped))
}

/// # Errors
/// Returns an error when mountinfo cannot be read.
#[cfg(any(target_os = "linux", test))]
fn mountinfo() -> Result<String> {
    #[cfg(target_os = "linux")]
    {
        fs::read_to_string("/proc/self/mountinfo").map_err(Into::into)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(invalid("memory emptyDir mountinfo requires Linux"))
    }
}

#[cfg(any(target_os = "linux", test))]
fn target_mounted(info: &str, escaped: &str) -> bool {
    info.lines().any(|line| line_matches_memory(line, escaped))
}

#[cfg(any(target_os = "linux", test))]
fn escape_mount_path(target: &str) -> String {
    target
        .replace('\\', "\\134")
        .replace(' ', "\\040")
        .replace('\t', "\\011")
        .replace('\n', "\\012")
}

#[cfg(any(target_os = "linux", test))]
fn line_matches_memory(line: &str, escaped_target: &str) -> bool {
    let Some((before, after)) = line.split_once(" - ") else {
        return false;
    };
    let fields: Vec<_> = before.split_whitespace().collect();
    if fields.get(4) != Some(&escaped_target) {
        return false;
    }
    let mut tail = after.split_whitespace();
    tail.next() == Some("tmpfs") && tail.next() == Some(MEMORY_SOURCE)
}

/// # Errors
/// Returns an error when the unmount syscall fails.
#[cfg(any(target_os = "linux", test))]
fn unmount_tmpfs(path: &Path) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::{ffi::CString, os::unix::ffi::OsStrExt};
        let target = CString::new(path.as_os_str().as_bytes()).map_err(std::io::Error::other)?;
        // SAFETY: verified agent-owned tmpfs, with a live NUL-terminated path.
        check_syscall(unsafe { libc::umount2(target.as_ptr(), 0) })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        Err(invalid("Memory emptyDir requires Linux"))
    }
}

/// # Errors
/// Returns an error when checking or unmounting the memory tmpfs fails.
fn unmount_if_mounted(path: &Path) -> Result<()> {
    require_real_directory(path, "emptyDir entry must be a real directory")?;
    #[cfg(target_os = "linux")]
    {
        if memory_mounted(path)? {
            unmount_tmpfs(path)?;
        }
    }
    Ok(())
}

/// # Errors
/// Returns non-NotFound metadata errors.
fn existing_metadata(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// # Errors
/// Returns an error when metadata fails or the path is not a real directory.
fn existing_real_dir(path: &Path, message: &'static str) -> Result<bool> {
    let Some(meta) = existing_metadata(path)? else {
        return Ok(false);
    };
    verify_existing_directory(&meta, message)?;
    Ok(true)
}

/// # Errors
/// Returns an error for unsafe entries, unmount failures, or removal failures.
fn cleanup_dir_with<F>(root: &Path, mut unmount: F) -> Result<()>
where
    F: FnMut(&Path) -> Result<()>,
{
    if !existing_real_dir(root, "emptyDir root must be a real directory")? {
        return Ok(());
    }
    cleanup_children(root, &mut unmount)?;
    fs::remove_dir(root)?;
    Ok(())
}

/// # Errors
/// Returns an error when reading or removing a child volume fails.
fn cleanup_children<F>(root: &Path, unmount: &mut F) -> Result<()>
where
    F: FnMut(&Path) -> Result<()>,
{
    for entry in fs::read_dir(root)? {
        cleanup_entry(&entry?.path(), unmount)?;
    }
    Ok(())
}

/// # Errors
/// Returns an error when a child is unsafe, busy, or cannot be removed.
fn cleanup_entry<F>(path: &Path, unmount: &mut F) -> Result<()>
where
    F: FnMut(&Path) -> Result<()>,
{
    require_real_directory(path, "emptyDir entry must be a real directory")?;
    unmount(path)?;
    fs::remove_dir_all(path)?;
    Ok(())
}

/// Unmounts memory emptyDir mounts and removes the Pod's emptyDir directories.
///
/// # Errors
/// Returns an error for unsafe paths, unmount failures, or removal failures.
pub(crate) fn cleanup(pod_root: &Path) -> Result<()> {
    if !existing_real_dir(pod_root, "Pod root must be a real directory")? {
        return Ok(());
    }
    cleanup_dir_with(&pod_root.join(EMPTYDIR_DIR), unmount_if_mounted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    fn volume(source: Value) -> Value {
        let mut object = serde_json::Map::new();
        object.insert("name".into(), json!("scratch"));
        object.insert("emptyDir".into(), source);
        let mut pod = serde_json::Map::new();
        pod.insert("volumes".into(), Value::Array(vec![Value::Object(object)]));
        let mut spec = serde_json::Map::new();
        spec.insert("spec".into(), Value::Object(pod));
        Value::Object(spec)
    }

    fn invalid_pod(source: Value) -> bool {
        parse(&volume(source)).is_err()
    }

    /// # Panics
    /// Panics when emptyDir parsing or accessors drift.
    #[test]
    fn parse_disk_memory_and_size_limits() {
        let disk = parse(&volume(json!({}))).expect("disk");
        assert_eq!(disk.len(), 1, "one volume");
        let item = disk.first().expect("disk item");
        assert_eq!(item.name(), "scratch", "name");
        assert_eq!(item.medium(), "", "disk medium");
        assert!(!item.is_memory(), "disk is not memory");
        assert_eq!(item.size_limit_bytes(), None, "disk default limit");
        assert_eq!(item.effective_size_bytes(), None, "no disk cap");
        let memory = parse(&volume(json!({"medium": "Memory"}))).expect("memory");
        let item = memory.first().expect("memory item");
        assert_eq!(item.medium(), "Memory", "memory medium");
        assert!(item.is_memory(), "memory flag");
        assert_eq!(item.size_limit_bytes(), None, "memory default omitted");
        assert_eq!(
            item.effective_size_bytes(),
            Some(67_108_864),
            "memory default cap"
        );
        for (source, limit) in [
            (
                json!({"medium": "Memory", "sizeLimit": "128Mi"}),
                128 * 1024 * 1024,
            ),
            (json!({"sizeLimit": "512Mi"}), 512 * 1024 * 1024),
            (json!({"medium": "", "sizeLimit": "1"}), 1),
            (json!({"medium": null, "sizeLimit": null}), 0),
        ] {
            let label = source.to_string();
            let parsed = parse(&volume(source)).expect("size limit");
            let item = parsed.first().expect("item");
            assert_eq!(
                item.size_limit_bytes().unwrap_or(0),
                limit,
                "sizeLimit {label}"
            );
        }
    }

    /// # Panics
    /// Panics when invalid emptyDir fields, media, or limits are accepted.
    #[test]
    fn parse_rejects_invalid_empty_dir_sources() {
        for source in [
            json!("bad"),
            json!([]),
            json!({"medium": "HugePages-2Mi"}),
            json!({"medium": 1}),
            json!({"sizeLimit": "0"}),
            json!({"sizeLimit": "0Mi"}),
            json!({"sizeLimit": "-1"}),
            json!({"sizeLimit": "bad"}),
            json!({"sizeLimit": "513Mi"}),
            json!({"sizeLimit": "1Gi"}),
            json!({"sizeLimit": 123}),
            json!({"unknown": true}),
        ] {
            assert!(invalid_pod(source.clone()), "accepted {source}");
        }
        let none = json!({"metadata": {}, "spec": {"volumes": [{"name": "cfg", "configMap": {"name": "x"}}, {"name": "e", "emptyDir": null}]}});
        assert_eq!(parse(&none).expect("non-emptyDir skipped").len(), 0);
        let bad_list = json!({"spec": {"volumes": {}}});
        assert!(parse(&bad_list).is_err(), "non-array volumes rejected");
    }

    /// # Panics
    /// Panics when unsafe emptyDir volume names are accepted.
    #[test]
    fn parse_rejects_unsafe_volume_names() {
        for name in ["", ".", "..", ".hidden", "../escape", "a/b", "bad name"] {
            let mut source = volume(json!({}));
            if let Some(object) = source.pointer_mut("/spec/volumes/0") {
                if let Some(map) = object.as_object_mut() {
                    map.insert("name".into(), json!(name));
                }
            }
            assert!(parse(&source).is_err(), "name {name} accepted");
        }
        let missing = json!({"spec": {"volumes": [{"emptyDir": {}}]}});
        assert!(parse(&missing).is_err(), "missing name rejected");
        let valid = json!({"spec": {"volumes": [{"name": "valid-1.a", "emptyDir": {}}]}});
        assert_eq!(parse(&valid).expect("valid name").len(), 1);
    }

    /// # Panics
    /// Panics when disk staging modes or persistence drift.
    #[test]
    fn stage_disk_directories_are_private_and_persistent() {
        let pod = tempfile::tempdir().expect("pod root");
        stage(pod.path(), &[]).expect("empty volume list");
        let scratch = EmptyDir {
            name: "scratch".into(),
            memory: false,
            size_limit: None,
        };
        stage(pod.path(), std::slice::from_ref(&scratch)).expect("stage");
        let base = pod.path().join(EMPTYDIR_DIR);
        assert_eq!(
            fs::metadata(&base).expect("base").permissions().mode() & 0o777,
            0o700,
            "private parent"
        );
        let dir = base.join("scratch");
        assert_eq!(
            fs::metadata(&dir).expect("volume").permissions().mode() & 0o777,
            0o777,
            "writable volume"
        );
        fs::write(dir.join("file"), b"kept").expect("write");
        stage(pod.path(), std::slice::from_ref(&scratch)).expect("restage");
        assert_eq!(fs::read(dir.join("file")).expect("read"), b"kept");
    }

    /// # Panics
    /// Panics when staging follows symlinks or accepts non-directory targets.
    #[test]
    fn stage_rejects_symlink_and_file_targets() {
        let pod = tempfile::tempdir().expect("pod root");
        let outside = tempfile::tempdir().expect("outside");
        let scratch = EmptyDir {
            name: "scratch".into(),
            memory: false,
            size_limit: None,
        };
        let base = pod.path().join(EMPTYDIR_DIR);
        fs::create_dir(&base).expect("base");
        std::os::unix::fs::symlink(outside.path(), base.join("scratch")).expect("symlink volume");
        assert!(stage(pod.path(), std::slice::from_ref(&scratch)).is_err());
        fs::remove_file(base.join("scratch")).expect("remove link");
        fs::write(base.join("scratch"), b"file").expect("file target");
        assert!(stage(pod.path(), std::slice::from_ref(&scratch)).is_err());
        fs::remove_file(base.join("scratch")).expect("remove file");
        fs::remove_dir(&base).expect("remove base");
        std::os::unix::fs::symlink(outside.path(), &base).expect("symlink base");
        assert!(stage(pod.path(), std::slice::from_ref(&scratch)).is_err());
        fs::remove_file(&base).expect("remove base link");
        fs::write(&base, b"not-a-dir").expect("file base");
        assert!(stage(pod.path(), std::slice::from_ref(&scratch)).is_err());
        let link_root = tempfile::tempdir().expect("root parent");
        let pod_link = link_root.path().join("pod");
        std::os::unix::fs::symlink(pod.path(), &pod_link).expect("symlink pod root");
        assert!(stage(&pod_link, std::slice::from_ref(&scratch)).is_err());
        assert!(
            !outside.path().join("scratch").exists(),
            "outside untouched"
        );
    }

    /// # Panics
    /// Panics when cleanup hook order, removal, or symlink rejection drifts.
    #[test]
    fn cleanup_hook_unmounts_before_removal_and_rejects_links() {
        let pod = tempfile::tempdir().expect("pod root");
        let root = pod.path().join(EMPTYDIR_DIR);
        fs::create_dir(&root).expect("root");
        for name in ["disk", "memory"] {
            fs::create_dir(root.join(name)).expect("volume dir");
            fs::write(root.join(name).join("file"), b"x").expect("file");
        }
        let mut seen = Vec::new();
        cleanup_dir_with(&root, |path| {
            seen.push(path.to_path_buf());
            Ok(())
        })
        .expect("cleanup");
        assert_eq!(seen.len(), 2, "hook called for each volume");
        assert!(
            seen.iter()
                .all(|path| path.parent() == Some(root.as_path())),
            "hook paths under root"
        );
        assert!(!root.exists(), "root removed");
        cleanup_dir_with(&root, |_| Ok(())).expect("missing root ok");
        fs::create_dir(&root).expect("recreate root");
        let outside = tempfile::tempdir().expect("outside");
        std::os::unix::fs::symlink(outside.path(), root.join("link")).expect("symlink");
        assert!(
            cleanup_dir_with(&root, |_| Ok(())).is_err(),
            "symlink rejected"
        );
        assert!(outside.path().exists(), "outside target remains");
        fs::remove_file(root.join("link")).expect("rm link");
        cleanup_dir_with(&root, |_| Err(invalid("busy"))).expect("empty root cleanup");
    }

    /// # Panics
    /// Panics when tmpfs options, mountinfo parsing, or non-Linux memory errors drift.
    #[test]
    fn memory_options_and_mountinfo_helpers() {
        let size = 64 * 1024 * 1024;
        assert_eq!(
            tmpfs_options(size),
            "size=67108864,nosuid,nodev,mode=0777",
            "tmpfs options"
        );
        let escaped = escape_mount_path("/tmp/a b\tc\nd\\e");
        assert_eq!(escaped, "/tmp/a\\040b\\011c\\012d\\134e");
        let line = format!("1 2 0:3 / {escaped} rw,nosuid,nodev - tmpfs h3s-emptydir rw");
        assert!(line_matches_memory(&line, &escaped));
        assert!(!line_matches_memory("malformed", &escaped));
        assert!(!line_matches_memory(
            "1 2 0:3 / /tmp/x rw - tmpfs other rw",
            &escaped
        ));
        let pod = tempfile::tempdir().expect("pod root");
        let memory = EmptyDir {
            name: "mem".into(),
            memory: true,
            size_limit: None,
        };
        #[cfg(not(target_os = "linux"))]
        assert!(stage(pod.path(), std::slice::from_ref(&memory)).is_err());
        #[cfg(target_os = "linux")]
        {
            let _ = (pod, memory);
        }
    }

    /// # Panics
    /// Panics when unsafe cleanup roots or unmount hook failures are swallowed.
    #[test]
    fn cleanup_rejects_unsafe_roots_and_propagates_hook_errors() {
        let base = tempfile::tempdir().expect("temp");
        let target = tempfile::tempdir().expect("target");
        cleanup(&base.path().join("missing")).expect("missing root ok");
        let pod_link = base.path().join("pod-link");
        std::os::unix::fs::symlink(target.path(), &pod_link).expect("pod symlink");
        assert!(cleanup(&pod_link).is_err(), "symlink pod root rejected");
        let pod_file = base.path().join("pod-file");
        fs::write(&pod_file, b"x").expect("pod file");
        assert!(cleanup(&pod_file).is_err(), "file pod root rejected");
        let root = base.path().join(EMPTYDIR_DIR);
        fs::create_dir(&root).expect("root");
        fs::create_dir(root.join("vol")).expect("volume dir");
        let root_link = target.path().join("root-link");
        std::os::unix::fs::symlink(&root, &root_link).expect("root symlink");
        assert!(
            cleanup_dir_with(&root_link, |_| Ok(())).is_err(),
            "symlink root rejected"
        );
        let error = cleanup_dir_with(&root, |_| Err(invalid("busy")));
        assert!(error.is_err(), "unmount hook error propagated");
        assert!(root.join("vol").exists(), "volume kept on hook error");
        let bad = PathBuf::from(std::ffi::OsString::from("x".repeat(300)));
        assert!(
            cleanup(&bad).is_err(),
            "non-NotFound metadata error surfaced"
        );
        assert!(
            ensure_directory(&bad, 0o700).is_err(),
            "directory metadata error surfaced"
        );
        fs::remove_dir_all(&root).expect("cleanup test root");
    }

    /// # Panics
    /// Panics when memory syscall helpers or mounted checks drift.
    #[test]
    fn memory_syscall_helpers_and_mountinfo_checks() {
        assert_eq!(
            mount_flags(),
            MOUNT_NOSUID | MOUNT_NODEV,
            "tmpfs mount flags"
        );
        assert!(check_syscall(0).is_ok(), "zero syscall result ok");
        assert!(check_syscall(-1).is_err(), "nonzero syscall result err");
        let invalid = PathBuf::from(std::ffi::OsString::from("bad\0path"));
        assert!(mount_tmpfs(&invalid, 64).is_err(), "invalid mount path");
        assert!(unmount_tmpfs(&invalid).is_err(), "invalid unmount path");
        assert!(
            stage_memory(&invalid, 64).is_err(),
            "invalid memory stage path"
        );
        let nonutf8 = PathBuf::from(
            <std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(vec![0xff]),
        );
        assert!(memory_mounted(&nonutf8).is_err(), "non UTF-8 path rejected");
        let dir = tempfile::tempdir().expect("dir");
        if mount_tmpfs(dir.path(), 64).is_ok() {
            unmount_tmpfs(dir.path()).expect("unmount test tmpfs");
        }
        let result = memory_mounted(&dir.path().join("missing"));
        if cfg!(target_os = "linux") {
            assert!(
                !result.expect("Linux mountinfo available"),
                "missing not mounted"
            );
        } else {
            assert!(result.is_err(), "non-Linux mountinfo fails");
        }
        assert!(
            unmount_if_mounted(&dir.path().join("missing")).is_err(),
            "unmount hook validates real directory"
        );
        unmount_if_mounted(dir.path()).expect("real dir no-op");
    }

    /// # Panics
    /// Panics when mountinfo does not match the platform's expected source.
    #[test]
    fn mountinfo_returns_platform_source() {
        if cfg!(target_os = "linux") {
            let info = mountinfo().expect("Linux mountinfo");
            assert!(!info.is_empty(), "mountinfo non-empty");
            assert!(info.contains(" - "), "mountinfo has separators");
        } else {
            assert!(mountinfo().is_err(), "non-Linux mountinfo unsupported");
        }
    }

    /// # Panics
    /// Panics when mountinfo target matching accepts wrong source or fstype.
    #[test]
    fn mountinfo_target_matching() {
        let escaped = escape_mount_path("/tmp/x");
        let line = format!("1 2 0:3 / {escaped} rw - tmpfs h3s-emptydir rw");
        assert!(target_mounted(&line, &escaped), "matching mountinfo");
        assert!(
            !target_mounted(
                &format!("1 2 0:3 / {escaped} rw - tmpfs other rw"),
                &escaped
            ),
            "wrong tmpfs source rejected"
        );
        assert!(
            !target_mounted(
                &format!("1 2 0:3 / {escaped} rw - ext4 h3s-emptydir rw"),
                &escaped
            ),
            "wrong fstype rejected"
        );
        assert!(!target_mounted("malformed", &escaped), "malformed line");
    }

    /// # Panics
    /// Panics when directory type guards accept files or symlinks.
    #[test]
    fn directory_guards_reject_files() {
        let dir = tempfile::tempdir().expect("dir");
        let file = dir.path().join("file");
        fs::write(&file, b"x").expect("file");
        assert!(
            require_real_directory(&file, "not a directory").is_err(),
            "file rejected"
        );
        assert!(
            cleanup_dir_with(&file, |_| Ok(())).is_err(),
            "file cleanup root rejected"
        );
    }
}
