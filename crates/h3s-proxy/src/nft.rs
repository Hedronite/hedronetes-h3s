use crate::{Error, Result, MAX_RULESET, TABLE};
use serde_json::Value;
use std::{
    path::{Path, PathBuf},
    process::{ExitStatus, Stdio},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    process::{Child, Command},
};

pub(crate) struct Backend {
    binary: PathBuf,
    table: &'static str,
    owner: String,
    applied: Option<String>,
    observed: Option<Value>,
}
fn valid_binary(binary: &Path) -> bool {
    binary.is_absolute() && binary.metadata().is_ok_and(|meta| meta.is_file())
}
fn valid_owner(owner: &str) -> bool {
    owner.len() == 64 && owner.bytes().all(|byte| byte.is_ascii_hexdigit())
}
fn valid_table_name(table: &str) -> bool {
    !table.is_empty()
        && table
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}
fn valid_owner_prefix(prefix: &str) -> bool {
    !prefix.is_empty()
        && prefix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'/' | b'-' | b'_'))
}
/// # Errors
/// Returns a proxy error.
fn table_objects<'a>(value: &'a Value, message: &'static str) -> Result<&'a [Value]> {
    value
        .get("nftables")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or(Error::Invalid(message))
}
fn find_table(objects: &[Value], table: &str, owner: Option<&str>) -> bool {
    objects.iter().any(|object| {
        object.pointer("/table/family").and_then(Value::as_str) == Some("ip")
            && object.pointer("/table/name").and_then(Value::as_str) == Some(table)
            && owner.is_none_or(|owner| {
                object.pointer("/table/comment").and_then(Value::as_str) == Some(owner)
            })
    })
}
/// # Errors
/// Returns a proxy error.
fn check_status(status: ExitStatus, stderr: &[u8]) -> Result<()> {
    if status.success() {
        Ok(())
    } else {
        Err(Error::Nft(
            String::from_utf8_lossy(stderr).chars().take(1024).collect(),
        ))
    }
}
/// # Errors
/// Returns a proxy error.
async fn exchange(mut child: Child, input: Option<&str>) -> Result<Vec<u8>> {
    let Some(mut stdin) = child.stdin.take() else {
        return Err(Error::Invalid("nft helper stdin unavailable"));
    };
    let Some(stdout) = child.stdout.take() else {
        return Err(Error::Invalid("nft helper stdout unavailable"));
    };
    let Some(stderr) = child.stderr.take() else {
        return Err(Error::Invalid("nft helper stderr unavailable"));
    };
    let write = async move {
        if let Some(input) = input {
            stdin.write_all(input.as_bytes()).await?;
        }
        drop(stdin);
        Ok::<(), Error>(())
    };
    let wait = async move { child.wait().await.map_err(Error::from) };
    let (_, output, errors, status) = tokio::try_join!(
        write,
        bounded(stdout, 4 * MAX_RULESET),
        bounded(stderr, 65536),
        wait
    )?;
    check_status(status, &errors)?;
    Ok(output)
}

impl Backend {
    /// # Errors
    /// Returns a proxy error.
    pub fn new(binary: &Path, owner: &str) -> Result<Self> {
        Self::new_for_table(binary, TABLE, "hedronetes.io/service-proxy/v1", owner)
    }
    /// # Errors
    /// Returns a proxy error when the binary, table, owner prefix, or digest is invalid.
    pub fn new_for_table(
        binary: &Path,
        table: &'static str,
        owner_prefix: &'static str,
        owner: &str,
    ) -> Result<Self> {
        if !valid_binary(binary)
            || !valid_owner(owner)
            || !valid_table_name(table)
            || !valid_owner_prefix(owner_prefix)
        {
            return Err(Error::Invalid(
                "require an absolute nft executable, table, prefix, and ownership digest",
            ));
        }
        Ok(Self {
            binary: binary.into(),
            table,
            owner: format!("{owner_prefix}:{owner}"),
            applied: None,
            observed: None,
        })
    }
    /// # Errors
    /// Returns a proxy error.
    async fn command(&self, args: &[&str], input: Option<&str>) -> Result<Vec<u8>> {
        self.command_timeout(args, input, Duration::from_secs(10))
            .await
    }
    /// # Errors
    /// Returns a proxy error.
    async fn command_timeout(
        &self,
        args: &[&str],
        input: Option<&str>,
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        let child = self.spawn(args)?;
        tokio::time::timeout(timeout, exchange(child, input))
            .await
            .map_err(|error| {
                let _ = error;
                Error::Invalid("nft helper timed out")
            })?
    }
    /// # Errors
    /// Returns a proxy error.
    fn spawn(&self, args: &[&str]) -> Result<Child> {
        Ok(Command::new(&self.binary)
            .args(args)
            .env("LC_ALL", "C")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?)
    }
    /// # Errors
    /// Returns a proxy error.
    async fn json(&self, args: &[&str]) -> Result<Value> {
        Ok(serde_json::from_slice(&self.command(args, None).await?)?)
    }
    /// # Errors
    /// Returns a proxy error.
    async fn inspect(&self) -> Result<Option<Value>> {
        let inventory = self.json(&["--json", "list", "tables"]).await?;
        let objects = table_objects(&inventory, "invalid nft table inventory")?;
        if !find_table(objects, self.table, None) {
            return Ok(None);
        }
        let table = self
            .json(&["--json", "--stateless", "list", "table", "ip", self.table])
            .await?;
        let objects = table_objects(&table, "invalid nft table state")?;
        if !find_table(objects, self.table, Some(&self.owner)) {
            return Err(Error::Invalid(
                "refusing to modify a foreign nftables table",
            ));
        }
        Ok(Some(normalize(table)))
    }
    fn clean(&self, rules: &str) -> bool {
        self.applied.as_deref() == Some(rules) && self.observed.is_some()
    }
    /// # Errors
    /// Returns a proxy error.
    async fn install(&mut self, rules: &str) -> Result<()> {
        self.command(&["--file", "-"], Some(rules)).await?;
        self.observed = self.inspect().await?;
        if self.observed.is_none() {
            return Err(Error::Invalid("applied nftables table is missing"));
        }
        self.applied = Some(rules.to_owned());
        Ok(())
    }
    /// # Errors
    /// Returns a proxy error.
    pub(crate) async fn reconcile(&mut self, rules: &str, drift: bool) -> Result<bool> {
        if rules.len() > MAX_RULESET {
            return Err(Error::Invalid("ruleset exceeds byte limit"));
        }
        if !drift && self.clean(rules) {
            return Ok(false);
        }
        let observed = self.inspect().await?;
        if self.clean(rules) && observed.is_some() && self.observed == observed {
            return Ok(false);
        }
        self.install(rules).await?;
        Ok(true)
    }
}
/// # Errors
/// Returns a proxy error.
async fn bounded<R: AsyncRead + Unpin>(reader: R, limit: usize) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    reader.take(limit as u64 + 1).read_to_end(&mut data).await?;
    if data.len() > limit {
        return Err(Error::Invalid("nft output exceeds limit"));
    }
    Ok(data)
}
fn normalize(mut value: Value) -> Value {
    match &mut value {
        Value::Object(map) => {
            for key in ["handle", "packets", "bytes", "metainfo"] {
                map.remove(key);
            }
            for item in map.values_mut() {
                *item = normalize(item.take());
            }
        }
        Value::Array(items) => {
            for item in items {
                *item = normalize(item.take());
            }
        }
        _ => {}
    }
    value
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    /// # Panics
    /// Panics when a fixture or assertion fails.
    fn kernel_comparison_ignores_counters_and_handles_but_detects_rule_drift() {
        let a = json!({"nftables":[{"metainfo":{"version":"1"}},{"rule":{"handle":1,"expr":[{"counter":{"packets":3,"bytes":50}},{"dnat":{"addr":"10.42.0.2","port":80}}]}}]});
        let mut b = a.clone();
        b["nftables"][1]["rule"]["handle"] = json!(7);
        b["nftables"][1]["rule"]["expr"][0]["counter"]["bytes"] = json!(900);
        assert_eq!(normalize(a.clone()), normalize(b.clone()));
        b["nftables"][1]["rule"]["expr"][1]["dnat"]["addr"] = json!("10.42.0.3");
        assert_ne!(normalize(a), normalize(b));
    }
    #[tokio::test]
    /// # Panics
    /// Panics when a fixture or assertion fails.
    async fn bounded_helper_output_fails_closed() {
        assert!(bounded(&b"oversized"[..], 4).await.is_err());
        assert_eq!(bounded(&b"ok"[..], 4).await.unwrap(), b"ok");
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        binary: PathBuf,
        log: PathBuf,
        tables: PathBuf,
        state: PathBuf,
        ok_state: PathBuf,
        input: PathBuf,
    }

    /// # Panics
    /// Panics when a fixture or assertion fails.
    fn state_json(owner: &str, extra: &str) -> String {
        format!(
            "{{\"nftables\":[{{\"table\":{{\"family\":\"ip\",\"name\":\"{TABLE}\",\"comment\":\"hedronetes.io/service-proxy/v1:{owner}\"}}}}{extra}]}}"
        )
    }
    fn script_for(fx: &Fixture) -> String {
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{pu}'\ncase \"$*\" in\n'--json list tables') cat '{pv}' ;;\n'--json --stateless list table ip {TABLE}') cat '{pw}' ;;\n'--file -') cat > '{px}'; if grep -q MISSING '{px}' ; then printf '%s' '{{\"nftables\":[]}}' > '{pv}' ; else printf '%s' '{{\"nftables\":[{{\"table\":{{\"family\":\"ip\",\"name\":\"{TABLE}\"}}}}]}}' > '{pv}'; cat '{po}' > '{pw}' ; fi ;;\n'fail') echo boom >&2; exit 1 ;;\n'json-invalid') echo not-json ;;\n'sleep') sleep 2 ;;\n*) cat >/dev/null; echo '{{}}' ;;\nesac\n",
            pu = fx.log.display(),
            pv = fx.tables.display(),
            pw = fx.state.display(),
            px = fx.input.display(),
            po = fx.ok_state.display(),
        )
    }
    /// # Panics
    fn fixture() -> Fixture {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let paths = |name: &str| dir.path().join(name);
        let fx = Fixture {
            binary: paths("nft"),
            log: paths("log"),
            tables: paths("tables"),
            state: paths("state"),
            ok_state: paths("ok-state"),
            input: paths("input"),
            _dir: dir,
        };
        std::fs::write(&fx.ok_state, state_json(&"a".repeat(64), "")).unwrap();
        let script = script_for(&fx);
        std::fs::write(&fx.binary, script).unwrap();
        let mut permissions = std::fs::metadata(&fx.binary).unwrap().permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&fx.binary, permissions).unwrap();
        std::fs::write(&fx.tables, "{\"nftables\":[]}").unwrap();
        std::fs::write(&fx.state, state_json(&"a".repeat(64), "")).unwrap();
        fx
    }

    #[tokio::test]
    /// # Panics
    /// Panics when a fixture or assertion fails.
    async fn backend_validates_paths_and_owner_and_bootstraps() {
        let fx = fixture();
        let owner = "a".repeat(64);
        assert!(Backend::new(Path::new("relative"), &owner).is_err());
        assert!(Backend::new(fx._dir.path(), &owner).is_err());
        assert!(Backend::new(&fx.binary, "bad").is_err());
        let mut backend = Backend::new(&fx.binary, &owner).unwrap();
        assert!(!backend.clean("rules"));
        assert!(backend
            .reconcile(&"x".repeat(MAX_RULESET + 1), false)
            .await
            .is_err());
        assert!(backend.reconcile("rules", false).await.unwrap());
        assert!(backend.clean("rules"));
        let log_before = std::fs::read_to_string(&fx.log).unwrap().lines().count();
        assert!(!backend.reconcile("rules", false).await.unwrap());
        assert_eq!(
            std::fs::read_to_string(&fx.log).unwrap().lines().count(),
            log_before,
            "unchanged rules skip nft forks"
        );
        assert!(!backend.reconcile("rules", true).await.unwrap());
        assert!(std::fs::read_to_string(&fx.log).unwrap().lines().count() > log_before);
        std::fs::write(
            &fx.state,
            format!(
                "{{\"nftables\":[{{\"table\":{{\"family\":\"ip\",\"name\":\"{TABLE}\",\"comment\":\"hedronetes.io/service-proxy/v1:{}\"}}}},{{\"rule\":{{\"dnat\":{{\"port\":81}}}}}}]}}",
                "a".repeat(64)
            ),
        )
        .unwrap();
        assert!(backend.reconcile("rules", true).await.unwrap());
        assert!(backend.reconcile("MISSING", false).await.is_err());
        assert!(std::fs::read_to_string(&fx.input)
            .unwrap()
            .contains("MISSING"));
    }

    #[tokio::test]
    /// # Panics
    /// Panics when a fixture or assertion fails.
    async fn inspect_handles_missing_malformed_foreign_and_valid_tables() {
        let fx = fixture();
        let owner = "a".repeat(64);
        let backend = Backend::new(&fx.binary, &owner).unwrap();
        assert!(backend.inspect().await.unwrap().is_none());
        std::fs::write(
            &fx.tables,
            format!("{{\"nftables\":[{{\"table\":{{\"family\":\"ip\",\"name\":\"{TABLE}\"}}}}]}}"),
        )
        .unwrap();
        assert!(backend.inspect().await.unwrap().is_some());
        std::fs::write(&fx.tables, "{}").unwrap();
        assert!(backend.inspect().await.is_err());
        std::fs::write(
            &fx.tables,
            format!("{{\"nftables\":[{{\"table\":{{\"family\":\"ip\",\"name\":\"{TABLE}\"}}}}]}}"),
        )
        .unwrap();
        std::fs::write(&fx.state, "{}").unwrap();
        assert!(backend.inspect().await.is_err());
        std::fs::write(
            &fx.state,
            format!(
                "{{\"nftables\":[{{\"table\":{{\"family\":\"ip\",\"name\":\"{TABLE}\",\"comment\":\"foreign\"}}}}]}}"
            ),
        )
        .unwrap();
        assert!(matches!(backend.inspect().await, Err(Error::Invalid(_))));
        std::fs::write(
            &fx.state,
            format!(
                "{{\"nftables\":[{{\"table\":{{\"family\":\"ip\",\"name\":\"{TABLE}\",\"comment\":\"hedronetes.io/service-proxy/v1:{owner}\"}}}}]}}"
            ),
        )
        .unwrap();
        assert!(backend.inspect().await.unwrap().is_some());
        std::fs::copy(&fx.ok_state, &fx.state).unwrap();
    }

    #[tokio::test]
    /// # Panics
    /// Panics when a fixture or assertion fails.
    async fn command_reports_failure_json_timeout_and_arguments() {
        let fx = fixture();
        let owner = "a".repeat(64);
        let backend = Backend::new(&fx.binary, &owner).unwrap();
        assert!(matches!(
            backend.command(&["fail"], None).await,
            Err(Error::Nft(_))
        ));
        assert!(matches!(
            backend.json(&["json-invalid"]).await,
            Err(Error::Json(_))
        ));
        assert!(matches!(
            backend
                .command_timeout(&["sleep"], None, Duration::from_millis(1))
                .await,
            Err(Error::Invalid("nft helper timed out"))
        ));
        assert_eq!(
            backend.command(&["echo"], Some("input")).await.unwrap(),
            b"{}\n"
        );
        assert!(backend.json(&["json-invalid"]).await.is_err());
        assert!(backend.json(&["echo"]).await.is_ok());
        std::fs::write(
            &fx.tables,
            format!("{{\"nftables\":[{{\"table\":{{\"family\":\"ip\",\"name\":\"{TABLE}\"}}}}]}}"),
        )
        .unwrap();
        assert!(backend.json(&["--json", "list", "tables"]).await.is_ok());
    }
    #[tokio::test]
    /// # Panics
    async fn reconcile_allows_exact_ruleset_limit_and_rejects_one_byte_more() {
        let fx = fixture();
        let owner = "a".repeat(64);
        let mut backend = Backend::new(&fx.binary, &owner).unwrap();
        assert!(backend
            .reconcile(&"x".repeat(MAX_RULESET), false)
            .await
            .unwrap());
        assert!(backend
            .reconcile(&"x".repeat(MAX_RULESET + 1), false)
            .await
            .is_err());
    }

    fn write_foreign_netpol_nft(dir: &Path) -> Option<PathBuf> {
        let script = dir.join("nft");
        let inv = r#"{"nftables":[{"table":{"family":"ip","name":"h3s_netpol"}}]}"#;
        let tbl =
            r#"{"nftables":[{"table":{"family":"ip","name":"h3s_netpol","comment":"foreign"}}]}"#;
        let body = format!("#!/bin/sh\ncase \"$*\" in\n'--json list tables') printf '%s' '{inv}' ;;\n'--json --stateless list table ip h3s_netpol') printf '%s' '{tbl}' ;;\n*) exit 1 ;;\nesac\n");
        std::fs::write(&script, body).ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&script).ok()?.permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&script, perms).ok()?;
        }
        Some(script)
    }

    /// # Panics
    /// Panics if `new_for_table` accepts bad table/prefix values or modifies a foreign table.
    #[tokio::test]
    async fn new_for_table_validates_inputs_and_refuses_foreign_netpol_table() {
        let Ok(dir) = tempfile::tempdir() else { return };
        let owner = "c".repeat(64);
        assert!(
            Backend::new_for_table(Path::new("/bin/sh"), "", "p/v1", &owner).is_err(),
            "empty table"
        );
        assert!(
            Backend::new_for_table(Path::new("/bin/sh"), "h3s-bad", "p/v1", &owner).is_err(),
            "hyphen table"
        );
        assert!(
            Backend::new_for_table(Path::new("/bin/sh"), "h3s_netpol", "", &owner).is_err(),
            "empty prefix"
        );
        let script = write_foreign_netpol_nft(dir.path());
        assert!(script.is_some(), "write script");
        let Some(script) = script else { return };
        let backend_res =
            Backend::new_for_table(&script, "h3s_netpol", "hedronetes.io/netpol/v1", &owner);
        assert!(backend_res.is_ok(), "backend created");
        let Ok(mut backend) = backend_res else { return };
        assert!(
            backend
                .reconcile("table ip h3s_netpol {}", false)
                .await
                .is_err(),
            "foreign table refused"
        );
    }
}
