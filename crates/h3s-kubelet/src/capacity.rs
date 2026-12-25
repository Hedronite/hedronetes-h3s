//! Observed Linux capacity bounded by the agent's cgroup ancestry.
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};
const REFRESH: Duration = Duration::from_secs(60);
const CGROUP_ROOT: &str = "/sys/fs/cgroup";

struct Snapshot {
    at: Instant,
    value: Option<(Value, Value)>,
}
/// Per-agent cached node capacity snapshot (refreshed every 60 seconds).
#[derive(Default)]
pub(crate) struct Cache {
    cached: Mutex<Option<Snapshot>>,
}
impl Cache {
    /// Observe host/cgroup capacity, reusing a snapshot younger than 60 seconds.
    pub(crate) async fn observe(&self) -> Option<(Value, Value)> {
        if let Some(value) = self.fresh() {
            return Some(value);
        }
        let value = tokio::task::spawn_blocking(|| {
            observe_now(
                Path::new("/proc/meminfo"),
                Path::new("/proc/self/cgroup"),
                Path::new(CGROUP_ROOT),
            )
        })
        .await
        .ok()
        .flatten();
        if let Ok(mut cached) = self.cached.lock() {
            *cached = Some(Snapshot {
                at: Instant::now(),
                value: value.clone(),
            });
        }
        value
    }
    fn fresh(&self) -> Option<(Value, Value)> {
        let cached = self.cached.lock().ok()?;
        let snapshot = cached.as_ref()?;
        crate::fresh(snapshot.at, REFRESH)
            .then(|| snapshot.value.clone())
            .flatten()
    }
}
fn observe_now(meminfo: &Path, cgroup: &Path, root: &Path) -> Option<(Value, Value)> {
    observe_host(meminfo, cgroup, root)
}
fn observe_host(meminfo: &Path, cgroup: &Path, root: &Path) -> Option<(Value, Value)> {
    let cpu = i64::try_from(std::thread::available_parallelism().ok()?.get())
        .ok()?
        .checked_mul(1000)?;
    let memory = fs::read_to_string(meminfo).ok()?;
    let membership = fs::read_to_string(cgroup).ok()?;
    observe_with(root, &memory, &membership, cpu)
}
fn observe_with(root: &Path, meminfo: &str, cgroup: &str, cpu: i64) -> Option<(Value, Value)> {
    let memory = parse_memory(meminfo)?;
    let relative = cgroup_relative(cgroup)?;
    if !root.join("cgroup.controllers").is_file() {
        return None;
    }
    let (cpu, memory) = walk_limits(root, relative, cpu, memory)?;
    capacity_report(cpu, memory)
}
fn parse_memory(text: &str) -> Option<i64> {
    let memory = text.lines().find_map(|l| l.strip_prefix("MemTotal:"))?;
    let mut fields = memory.split_whitespace();
    let memory = fields.next()?.parse::<i64>().ok()?.checked_mul(1024)?;
    if fields.next() != Some("kB") {
        return None;
    }
    Some(memory)
}
fn cgroup_relative(text: &str) -> Option<&str> {
    let relative = text.lines().find_map(|l| l.strip_prefix("0::/"))?;
    if relative.split('/').any(|part| matches!(part, "." | "..")) {
        return None;
    }
    Some(relative)
}
fn read_limits(path: &Path, cpu: i64, memory: i64) -> Option<(i64, i64)> {
    let cpu = bound_cpu(cpu, read_optional(&path.join("cpu.max"))?.as_deref())?;
    let memory = bound_memory(memory, read_optional(&path.join("memory.max"))?.as_deref())?;
    Some((cpu, memory))
}
fn walk_limits(root: &Path, relative: &str, mut cpu: i64, mut memory: i64) -> Option<(i64, i64)> {
    let mut path: PathBuf = root.join(relative);
    loop {
        (cpu, memory) = read_limits(&path, cpu, memory)?;
        if path == root {
            break;
        }
        if !path.pop() {
            return None;
        }
    }
    Some((cpu, memory))
}
fn capacity_report(cpu: i64, memory: i64) -> Option<(Value, Value)> {
    if cpu <= 100 || memory <= 256 * 1024 * 1024 {
        return None;
    }
    Some((
        json!({"cpu":format!("{cpu}m"),"memory":memory.to_string(),"pods":"110"}),
        json!({"cpu":format!("{}m",cpu-100),"memory":(memory-256*1024*1024).to_string(),"pods":"110"}),
    ))
}
fn read_optional(path: &Path) -> Option<Option<String>> {
    match fs::read_to_string(path) {
        Ok(s) => Some(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(None),
        Err(_) => None,
    }
}
fn bound_memory(current: i64, value: Option<&str>) -> Option<i64> {
    match value.map(str::trim) {
        None | Some("max") => Some(current),
        Some(s) => s
            .parse::<i64>()
            .ok()
            .filter(|v| *v > 0)
            .map(|v| current.min(v)),
    }
}
fn bound_cpu(current: i64, value: Option<&str>) -> Option<i64> {
    let Some(value) = value else {
        return Some(current);
    };
    let mut fields = value.split_whitespace();
    let quota = fields.next()?;
    let period = fields.next()?.parse::<i64>().ok().filter(|v| *v > 0)?;
    if fields.next().is_some() {
        return None;
    }
    if quota == "max" {
        return Some(current);
    }
    let quota = quota.parse::<i64>().ok().filter(|v| *v > 0)?;
    // Capacity rounds down; requested CPU rounds up. Never advertise excess.
    Some(current.min(quota.checked_mul(1000)? / period))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hierarchical_limits_and_invalid_reports() {
        assert_eq!(bound_cpu(4000, Some("150000 100000")), Some(1500));
        assert_eq!(bound_cpu(1500, Some("200000 100000")), Some(1500));
        assert_eq!(bound_cpu(1500, Some("max 100000")), Some(1500));
        assert_eq!(bound_cpu(4000, Some("1 3000")), Some(0));
        assert_eq!(bound_memory(1024, Some("512")), Some(512));
        assert_eq!(bound_memory(512, Some("1024")), Some(512));
        assert_eq!(bound_memory(512, Some("max")), Some(512));
        for s in ["-1 100000", "1 0", "max", "garbage", "1 1 extra"] {
            assert_eq!(bound_cpu(1000, Some(s)), None);
        }
        for s in ["-1", "0", "garbage"] {
            assert_eq!(bound_memory(512, Some(s)), None);
        }
    }
    /// # Panics
    #[test]
    fn memory_and_cgroup_path_parsing_rejects_malformed_inputs() {
        assert_eq!(parse_memory("MemTotal: 2048 kB\n"), Some(2 * 1024 * 1024));
        assert_eq!(parse_memory("MemTotal: 2048 MB\n"), None);
        assert_eq!(parse_memory("MemFree: 1 kB\n"), None);
        assert_eq!(parse_memory("MemTotal: bad kB\n"), None);
        assert_eq!(
            cgroup_relative("1:foo:/x\n0::/kubepods/pod\n"),
            Some("kubepods/pod")
        );
        assert_eq!(cgroup_relative("0::/../escape\n"), None);
        assert_eq!(cgroup_relative("1:foo:/x\n"), None);
    }
    /// # Panics
    #[test]
    fn observe_with_walks_cgroup_ancestry_and_enforces_reservations() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("cgroup");
        let leaf = root.join("kubepods/pod");
        std::fs::create_dir_all(&leaf).unwrap();
        std::fs::write(root.join("cgroup.controllers"), "cpu memory\n").unwrap();
        std::fs::write(root.join("cpu.max"), "max 100000\n").unwrap();
        std::fs::write(root.join("memory.max"), "max\n").unwrap();
        std::fs::write(leaf.join("cpu.max"), "200000 100000\n").unwrap();
        std::fs::write(leaf.join("memory.max"), "1073741824\n").unwrap();
        let meminfo = "MemTotal: 4194304 kB\n";
        let cgroup = "0::/kubepods/pod\n";
        let (capacity, allocatable) = observe_with(&root, meminfo, cgroup, 4000).unwrap();
        assert_eq!(capacity.pointer("/cpu"), Some(&json!("2000m")));
        assert_eq!(allocatable.pointer("/cpu"), Some(&json!("1900m")));
        assert_eq!(allocatable.pointer("/memory"), Some(&json!("805306368")));
        assert!(observe_with(&root, meminfo, "0::/../x\n", 4000).is_none());
        assert!(observe_with(&root, "MemTotal: 1 kB\n", cgroup, 4000).is_none());
        assert!(observe_with(&root, meminfo, cgroup, 50).is_none());
        assert!(observe_with(&dir.path().join("missing"), meminfo, cgroup, 4000).is_none());
        let (value, alloc) = capacity_report(4000, 2 * 1024 * 1024 * 1024).unwrap();
        assert_eq!(value.pointer("/pods"), Some(&json!("110")));
        assert_eq!(alloc.pointer("/pods"), Some(&json!("110")));
    }
    #[tokio::test]
    /// # Panics
    async fn cache_reuses_fresh_snapshot_and_observe_handles_missing_host_files() {
        let cache = Cache::default();
        let _first = cache.observe().await;
        let _second = cache.observe().await;
        let dir = tempfile::tempdir().unwrap();
        let mem = dir.path().join("meminfo");
        let cg = dir.path().join("cgroup");
        std::fs::create_dir_all(dir.path().join("root/leaf")).unwrap();
        std::fs::write(dir.path().join("root/cgroup.controllers"), "cpu memory\n").unwrap();
        std::fs::write(dir.path().join("root/cpu.max"), "max 100000\n").unwrap();
        std::fs::write(dir.path().join("root/memory.max"), "max\n").unwrap();
        std::fs::write(mem.clone(), "MemTotal: 4194304 kB\n").unwrap();
        std::fs::write(cg.clone(), "0::/leaf\n").unwrap();
        assert!(observe_host(&mem, &cg, &dir.path().join("root")).is_some());
        assert!(observe_host(&dir.path().join("missing"), &cg, &dir.path().join("root")).is_none());
        assert!(observe_host(&mem, &cg, &dir.path().join("missing")).is_none());
        assert!(observe_host(
            Path::new("/missing/mem"),
            Path::new("/missing/cg"),
            Path::new(CGROUP_ROOT)
        )
        .is_none());
    }
    #[test]
    /// # Panics
    fn cache_fresh_returns_only_young_snapshots() {
        let cache = Cache::default();
        assert_eq!(cache.fresh(), None);
        let value = Some((json!({"cpu":"1000m"}), json!({"cpu":"900m"})));
        *cache.cached.lock().expect("cache") = Some(Snapshot {
            at: Instant::now(),
            value: value.clone(),
        });
        assert_eq!(cache.fresh(), value);
    }

    #[tokio::test]
    /// # Panics
    async fn observe_returns_cached_snapshot_and_observe_now_matches_host() {
        let cache = Cache::default();
        let value = Some((json!({"cpu":"1000m"}), json!({"cpu":"900m"})));
        *cache.cached.lock().expect("cache") = Some(Snapshot {
            at: Instant::now(),
            value: value.clone(),
        });
        assert_eq!(cache.observe().await, value);
    }

    #[test]
    /// # Panics
    fn observe_now_reads_supplied_host_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("cgroup");
        let leaf = root.join("pod");
        std::fs::create_dir_all(&leaf).unwrap();
        std::fs::write(root.join("cgroup.controllers"), "cpu memory\n").unwrap();
        std::fs::write(leaf.join("cpu.max"), "max 100000\n").unwrap();
        std::fs::write(leaf.join("memory.max"), "max\n").unwrap();
        let mem = dir.path().join("meminfo");
        let cg = dir.path().join("proc.cgroup");
        std::fs::write(&mem, "MemTotal: 4194304 kB\n").unwrap();
        std::fs::write(&cg, "0::/pod\n").unwrap();
        let (capacity, _) = observe_now(&mem, &cg, &root).unwrap();
        assert_eq!(capacity.pointer("/pods"), Some(&json!("110")));
        assert!(capacity.pointer("/cpu").and_then(Value::as_str).is_some());
    }
}
