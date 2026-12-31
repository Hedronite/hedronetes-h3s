//! Bounded resolver configuration for CRI Pod sandboxes.
use crate::{invalid, pod, Result};
use h3s_cri::v1::DnsConfig;
use serde_json::Value;
use std::{
    io::Read,
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};
const RESOLVER_REFRESH: Duration = Duration::from_secs(60);
trait ValueAt {
    fn at(&self, key: &str) -> &Value;
}
impl ValueAt for Value {
    fn at(&self, key: &str) -> &Value {
        self.get(key).unwrap_or(&Value::Null)
    }
}

#[derive(Clone, Debug)]
pub struct ClusterDns {
    server: Ipv4Addr,
    domain: String,
}
fn is_special_ipv4(server: Ipv4Addr) -> bool {
    server.is_unspecified()
        || server.is_loopback()
        || server.is_multicast()
        || server.is_link_local()
}
fn is_unicast_dns_ipv4(server: Ipv4Addr) -> bool {
    let [first, ..] = server.octets();
    !is_special_ipv4(server) && !server.is_broadcast() && first != 0 && first < 240
}
fn is_canonical_domain(domain: &str) -> bool {
    domain_name(domain) && !domain.ends_with('.')
}
impl ClusterDns {
    /// # Errors
    pub fn new(server: Ipv4Addr, domain: String) -> Result<Self> {
        if !is_unicast_dns_ipv4(server) || !is_canonical_domain(&domain) {
            return Err(invalid(
                "cluster DNS requires a unicast IPv4 address and canonical DNS domain",
            ));
        }
        // Reserve space for the longest namespace and the svc label.
        if domain.len() + 68 > 253 {
            return Err(invalid(
                "cluster domain leaves insufficient namespace search space",
            ));
        }
        Ok(Self { server, domain })
    }
}
fn label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.as_bytes()[s.len() - 1].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
fn domain_name(s: &str) -> bool {
    let s = s.strip_suffix('.').unwrap_or(s);
    s.len() <= 253 && s.split('.').all(label)
}
fn token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}
/// # Errors
fn option(name: &str, value: Option<&str>) -> Result<String> {
    let value = value.filter(|v| !v.is_empty());
    if !token(name) || value.is_some_and(|v| !token(v)) {
        return Err(invalid("invalid resolver option"));
    }
    Ok(value.map_or_else(|| name.into(), |v| format!("{name}:{v}")))
}
fn unique(values: &mut Vec<String>) {
    let mut seen = std::collections::HashSet::new();
    values.retain(|s| seen.insert(s.clone()));
}
fn set_option(options: &mut Vec<String>, value: String) {
    let name = value.split(':').next().unwrap_or("");
    if let Some(old) = options
        .iter_mut()
        .find(|v| v.split(':').next() == Some(name))
    {
        *old = value;
    } else {
        options.push(value);
    }
}
/// # Errors
fn normalize_servers(config: &mut DnsConfig) -> Result<()> {
    for server in &mut config.servers {
        let ip: IpAddr = server
            .parse()
            .map_err(|_| invalid("invalid DNS nameserver"))?;
        if ip.is_unspecified() || ip.is_multicast() {
            return Err(invalid("DNS nameserver must be unicast"));
        }
        *server = ip.to_string();
    }
    unique(&mut config.servers);
    Ok(())
}
/// # Errors
fn validate_searches(config: &mut DnsConfig) -> Result<()> {
    if config.searches.iter().any(|s| s != "." && !domain_name(s)) {
        return Err(invalid("invalid DNS search domain"));
    }
    unique(&mut config.searches);
    Ok(())
}
/// # Errors
fn within_limits(config: &DnsConfig) -> Result<()> {
    if config.servers.len() > 3
        || config.searches.len() > 32
        || config.searches.join(" ").len() > 2048
        || config.options.len() > 32
        || config.options.join(" ").len() > 4096
    {
        return Err(invalid("resolver configuration exceeds supported limits"));
    }
    Ok(())
}
/// # Errors
fn bounded(config: &mut DnsConfig) -> Result<()> {
    normalize_servers(config)?;
    validate_searches(config)?;
    within_limits(config)
}
/// # Errors
fn apply_option_item(item: &Value, target: &mut Vec<String>) -> Result<()> {
    pod::fields(item, &["name", "value"])?;
    let name = pod::text(item, "name")?;
    let value = item.at("value");
    if !value.is_null() && !value.is_string() {
        return Err(invalid("DNS option value must be a string"));
    }
    set_option(target, option(name, value.as_str())?);
    Ok(())
}
/// # Errors
fn apply_options(options: Option<&Vec<Value>>, target: &mut Vec<String>) -> Result<()> {
    if options.is_some_and(|v| v.len() > 32) {
        return Err(invalid("too many DNS options"));
    }
    for item in options.into_iter().flatten() {
        apply_option_item(item, target)?;
    }
    Ok(())
}
/// # Errors
fn overrides(config: &mut DnsConfig, value: &Value) -> Result<()> {
    if !value.is_null() && !value.is_object() {
        return Err(invalid("dnsConfig must be an object"));
    }
    pod::fields(value, &["nameservers", "searches", "options"])?;
    config
        .servers
        .extend(pod::strings(value.at("nameservers"))?);
    config.searches.extend(pod::strings(value.at("searches"))?);
    if !value.at("options").is_null() && !value.at("options").is_array() {
        return Err(invalid("DNS options must be an array"));
    }
    apply_options(value.at("options").as_array(), &mut config.options)?;
    bounded(config)
}
/// # Errors
fn push_host_option(word: &str, config: &mut DnsConfig) -> Result<()> {
    let (name, value) = word
        .split_once(':')
        .map_or((word, None), |(n, v)| (n, Some(v)));
    set_option(&mut config.options, option(name, value)?);
    Ok(())
}
/// # Errors
fn apply_nameserver(
    mut words: std::str::SplitWhitespace<'_>,
    config: &mut DnsConfig,
) -> Result<()> {
    if let Some(server) = words.next() {
        config.servers.push(server.into());
    }
    Ok(())
}
/// # Errors
fn apply_host_options(words: std::str::SplitWhitespace<'_>, config: &mut DnsConfig) -> Result<()> {
    for word in words {
        push_host_option(word, config)?;
    }
    Ok(())
}
/// # Errors
fn apply_directive(
    kind: &str,
    words: std::str::SplitWhitespace<'_>,
    config: &mut DnsConfig,
) -> Result<()> {
    if kind == "nameserver" {
        return apply_nameserver(words, config);
    }
    if kind == "search" {
        config.searches = words.map(str::to_owned).collect();
        return Ok(());
    }
    if kind == "domain" {
        config.searches = words.take(1).map(str::to_owned).collect();
        return Ok(());
    }
    if kind == "options" {
        return apply_host_options(words, config);
    }
    Ok(())
}
/// # Errors
fn apply_host_line(line: &str, config: &mut DnsConfig) -> Result<()> {
    let mut words = line
        .split(['#', ';'])
        .next()
        .unwrap_or("")
        .split_whitespace();
    let Some(kind) = words.next() else {
        return Ok(());
    };
    apply_directive(kind, words, config)
}
/// # Errors
fn host(text: &str) -> Result<DnsConfig> {
    if text.len() > 65536 {
        return Err(invalid("host resolver file exceeds limit"));
    }
    let mut config = DnsConfig::default();
    for line in text.lines() {
        apply_host_line(line, &mut config)?;
    }
    bounded(&mut config)?;
    Ok(config)
}
/// Returns `spec.subdomain` when it is a non-empty valid DNS label.
pub(crate) fn valid_subdomain(p: &Value) -> Option<&str> {
    let sub = p.at("spec").at("subdomain").as_str()?;
    label(sub).then_some(sub)
}

fn subdomain_search(p: &Value, namespace: &str, domain: &str) -> Option<String> {
    let sub = valid_subdomain(p)?;
    Some(format!("{sub}.{namespace}.svc.{domain}"))
}

/// # Errors
fn cluster_searches(
    p: &Value,
    namespace: &str,
    domain: &str,
    host_resolver: &str,
) -> Result<Vec<String>> {
    let mut searches = Vec::with_capacity(4);
    if let Some(sub_search) = subdomain_search(p, namespace, domain) {
        searches.push(sub_search);
    }
    searches.push(format!("{namespace}.svc.{domain}"));
    searches.push(format!("svc.{domain}"));
    searches.push(domain.to_owned());
    searches.extend(host(host_resolver)?.searches);
    unique(&mut searches);
    Ok(searches)
}

/// # Errors
fn cluster_first(
    p: &Value,
    cluster: Option<&ClusterDns>,
    host_resolver: &str,
) -> Result<DnsConfig> {
    let cluster = cluster.ok_or_else(|| invalid("ClusterFirst requires --cluster-dns"))?;
    let namespace = pod::text(p.at("metadata"), "namespace")?;
    if !label(namespace) {
        return Err(invalid("invalid DNS namespace"));
    }
    let searches = cluster_searches(p, namespace, &cluster.domain, host_resolver)?;
    Ok(DnsConfig {
        servers: vec![cluster.server.to_string()],
        searches,
        options: vec!["ndots:5".into()],
    })
}
/// # Errors
fn policy_config(
    policy: &str,
    p: &Value,
    cluster: Option<&ClusterDns>,
    host_resolver: &str,
) -> Result<DnsConfig> {
    match policy {
        "Default" => host(host_resolver),
        "None" => Ok(DnsConfig::default()),
        "ClusterFirst" => cluster_first(p, cluster, host_resolver),
        _ => Err(invalid("unsupported DNS policy")),
    }
}
/// # Errors
fn resolve(p: &Value, cluster: Option<&ClusterDns>, host_resolver: &str) -> Result<DnsConfig> {
    let policy = p
        .at("spec")
        .at("dnsPolicy")
        .as_str()
        .unwrap_or("ClusterFirst");
    let mut config = policy_config(policy, p, cluster, host_resolver)?;
    overrides(&mut config, p.at("spec").at("dnsConfig"))?;
    if policy == "None" && config.servers.is_empty() {
        return Err(invalid("dnsPolicy None requires at least one nameserver"));
    }
    Ok(config)
}
/// # Errors
fn read_limited(path: &Path, limit: usize) -> Result<String> {
    let mut text = String::new();
    std::fs::File::open(path)?
        .take((limit + 1) as u64)
        .read_to_string(&mut text)?;
    Ok(text)
}
const SYSTEMD_RESOLV_CONF: &str = "/run/systemd/resolve/resolv.conf";
fn is_loopback_server(server: &str) -> bool {
    server
        .parse::<IpAddr>()
        .is_ok_and(|address| address.is_loopback())
}
fn loopback_only(text: &str) -> Option<DnsConfig> {
    let config = host(text).ok()?;
    (!config.servers.is_empty()
        && config
            .servers
            .iter()
            .all(|server| is_loopback_server(server)))
    .then_some(config)
}
fn render_resolver(config: &DnsConfig) -> String {
    let mut text = String::new();
    for server in &config.servers {
        text.push_str(&format!("nameserver {server}\n"));
    }
    if !config.searches.is_empty() {
        text.push_str(&format!("search {}\n", config.searches.join(" ")));
    }
    for option in &config.options {
        text.push_str(&format!("options {option}\n"));
    }
    text
}
fn fallback_resolver(host_text: String, fallback_text: Option<&str>) -> String {
    let Some(host_config) = loopback_only(&host_text) else {
        return host_text;
    };
    let Some(upstream) = fallback_text.and_then(|text| host(text).ok()) else {
        return host_text;
    };
    let servers: Vec<String> = upstream
        .servers
        .into_iter()
        .filter(|server| !is_loopback_server(server))
        .collect();
    if servers.is_empty() {
        return host_text;
    }
    let merged = DnsConfig {
        servers,
        searches: if host_config.searches.is_empty() {
            upstream.searches
        } else {
            host_config.searches
        },
        options: if host_config.options.is_empty() {
            upstream.options
        } else {
            host_config.options
        },
    };
    render_resolver(&merged)
}
/// Cached host resolver file used by the async Pod reconciler.
pub(crate) struct HostResolver {
    path: PathBuf,
    fallback: PathBuf,
    cached: Mutex<Option<(Instant, String)>>,
}
impl HostResolver {
    pub(crate) fn new(path: impl Into<PathBuf>) -> Self {
        Self::with_fallback(path, SYSTEMD_RESOLV_CONF)
    }
    pub(crate) fn with_fallback(path: impl Into<PathBuf>, fallback: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            fallback: fallback.into(),
            cached: Mutex::new(None),
        }
    }
    pub(crate) fn system() -> Self {
        Self::new("/etc/resolv.conf")
    }
    fn fresh(&self) -> Option<String> {
        let cached = self.cached.lock().ok()?;
        let (at, text) = cached.as_ref()?;
        crate::fresh(*at, RESOLVER_REFRESH).then(|| text.clone())
    }
    fn store(&self, text: &str) {
        if let Ok(mut cached) = self.cached.lock() {
            *cached = Some((Instant::now(), text.to_owned()));
        }
    }
    /// # Errors
    async fn text(&self) -> Result<String> {
        if let Some(text) = self.fresh() {
            return Ok(text);
        }
        let path = self.path.clone();
        let fallback = self.fallback.clone();
        let text = tokio::task::spawn_blocking(move || {
            let host_text = read_limited(&path, 65536)?;
            let fallback_text =
                loopback_only(&host_text).and_then(|_| read_limited(&fallback, 65536).ok());
            Ok::<String, crate::Error>(fallback_resolver(host_text, fallback_text.as_deref()))
        })
        .await
        .map_err(std::io::Error::other)??;
        self.store(&text);
        Ok(text)
    }
}
#[cfg(test)]
/// # Errors
pub(crate) fn for_pod(p: &Value, cluster: Option<&ClusterDns>) -> Result<DnsConfig> {
    let mut text = String::new();
    if p.at("spec").at("dnsPolicy") != "None" {
        text = read_limited(Path::new("/etc/resolv.conf"), 65536)?;
    }
    resolve(p, cluster, &text)
}
/// # Errors
pub(crate) async fn for_pod_cached(
    p: &Value,
    cluster: Option<&ClusterDns>,
    resolver: &HostResolver,
) -> Result<DnsConfig> {
    let policy = p
        .at("spec")
        .at("dnsPolicy")
        .as_str()
        .unwrap_or("ClusterFirst");
    let text = if policy == "None" {
        String::new()
    } else {
        resolver.text().await?
    };
    resolve(p, cluster, &text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn cluster() -> ClusterDns {
        ClusterDns::new("10.43.0.10".parse().unwrap(), "cluster.local".into()).unwrap()
    }
    #[test]
    fn cluster_first_merges_namespace_searches_and_explicit_overrides() {
        let p = json!({"metadata":{"namespace":"apps"},"spec":{"dnsPolicy":"ClusterFirst","dnsConfig":{"nameservers":["10.43.0.10","1.1.1.1"],"searches":["apps.svc.cluster.local","example.org"],"options":[{"name":"ndots","value":"2"},{"name":"single-request-reopen"}]}}});
        let c = resolve(
            &p,
            Some(&cluster()),
            "nameserver 9.9.9.9\nsearch host.example\noptions timeout:1",
        )
        .unwrap();
        assert_eq!(c.servers, ["10.43.0.10", "1.1.1.1"]);
        assert_eq!(
            c.searches,
            [
                "apps.svc.cluster.local",
                "svc.cluster.local",
                "cluster.local",
                "host.example",
                "example.org"
            ]
        );
        assert_eq!(c.options, ["ndots:2", "single-request-reopen"]);
        assert!(resolve(&p, None, "").is_err());
        let mut implicit = p.clone();
        implicit
            .pointer_mut("/spec")
            .and_then(Value::as_object_mut)
            .unwrap()
            .remove("dnsPolicy");
        assert_eq!(
            resolve(&implicit, Some(&cluster()), "").unwrap(),
            resolve(&p, Some(&cluster()), "").unwrap()
        );
    }
    #[test]
    fn default_and_none_preserve_resolver_policy_and_option_precedence() {
        let p = json!({"spec":{"dnsPolicy":"Default","dnsConfig":{"options":[{"name":"timeout","value":"3"}]}}});
        let c=resolve(&p,None,"nameserver 127.0.0.53 # local\nsearch ignored.example\ndomain host.example\noptions timeout:1 attempts:2\noptions timeout:2 ; comment").unwrap();
        assert_eq!(c.servers, ["127.0.0.53"]);
        assert_eq!(c.searches, ["host.example"]);
        assert_eq!(c.options, ["timeout:3", "attempts:2"]);
        let p = json!({"spec":{"dnsPolicy":"None","dnsConfig":{"nameservers":["::1"],"searches":["."],"options":[{"name":"rotate"}]}}});
        let c = resolve(&p, None, "nameserver 9.9.9.9").unwrap();
        assert_eq!(c.servers, ["::1"]);
        assert_eq!(c.searches, ["."]);
        assert_eq!(c.options, ["rotate"]);
        assert!(resolve(&json!({"spec":{"dnsPolicy":"None"}}), None, "").is_err());
    }
    #[test]
    fn reject_malformed_overrides_injection_and_excessive_merged_configuration() {
        for config in [
            json!(true),
            json!({"nameservers":"1.1.1.1"}),
            json!({"searches":["ok\nnameserver 1.1.1.1"]}),
            json!({"options":{}}),
            json!({"options":[{"name":"ndots","value":2}]}),
            json!({"options":[{"name":"rotate\nsearch"}]}),
            json!({"nameservers":["0.0.0.0"]}),
            json!({"nameservers":["224.0.0.1"]}),
            json!({"extra":true}),
        ] {
            let p = json!({"metadata":{"namespace":"apps"},"spec":{"dnsPolicy":"ClusterFirst","dnsConfig":config}});
            assert!(resolve(&p, Some(&cluster()), "").is_err(), "{config}");
        }
        let p = json!({"metadata":{"namespace":"apps"},"spec":{"dnsPolicy":"ClusterFirst","dnsConfig":{"nameservers":["1.1.1.1","8.8.8.8","9.9.9.9"]}}});
        assert!(resolve(&p, Some(&cluster()), "").is_err());
        let p = json!({"metadata":{"namespace":"apps"},"spec":{"dnsPolicy":"ClusterFirst","dnsConfig":{"searches":(0..30).map(|n|format!("d{n}.example")).collect::<Vec<_>>()}}});
        assert!(resolve(&p, Some(&cluster()), "").is_err());
        assert!(host(&"x".repeat(65537)).is_err());
        assert!(host(
            "nameserver\nsearch\ndomain\noptions\noptions timeout:1\n; comment\nunknown value\n\n"
        )
        .is_ok());
        let too_many: Vec<_> = (0..33).map(|_| json!({"name":"ndots"})).collect();
        assert!(apply_options(Some(&too_many), &mut Vec::new()).is_err());
        let max: Vec<_> = (0..32).map(|n| json!({"name":format!("o{n}")})).collect();
        let mut allowed = Vec::new();
        assert!(apply_options(Some(&max), &mut allowed).is_ok());
        assert_eq!(allowed.len(), 32);
        assert!(apply_option_item(&json!({"name":"timeout","value":1}), &mut Vec::new()).is_err());
        assert!(apply_host_line("options bad=name", &mut DnsConfig::default()).is_err());
    }
    #[test]
    fn cluster_configuration_rejects_unsafe_addresses_and_domains() {
        for ip in [
            "0.0.0.0",
            "127.0.0.1",
            "169.254.1.1",
            "224.0.0.1",
            "255.255.255.255",
            "240.0.0.1",
        ] {
            assert!(ClusterDns::new(ip.parse().unwrap(), "cluster.local".into()).is_err());
        }
        for domain in [
            "",
            "cluster.local.",
            "Cluster.local",
            "a..b",
            "-a.b",
            "a.b-",
            "a\nsearch evil",
        ] {
            assert!(ClusterDns::new("10.43.0.10".parse().unwrap(), domain.into()).is_err());
        }
    }
    /// # Panics
    #[tokio::test]
    async fn host_resolver_falls_back_from_loopback_only_systemd_stub() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("resolv.conf");
        let fallback = dir.path().join("upstream-resolv.conf");
        std::fs::write(
            &fallback,
            "nameserver 9.9.9.9\nnameserver 2620:fe::fe\nsearch upstream.example\noptions attempts:1\n",
        )
        .unwrap();
        let pod = json!({"spec":{"dnsPolicy":"Default"}});
        for stub in ["127.0.0.53", "127.0.0.1", "::1"] {
            std::fs::write(
                &path,
                format!("nameserver {stub}\nsearch corp.example\noptions timeout:2\n"),
            )
            .unwrap();
            let resolver = HostResolver::with_fallback(&path, &fallback);
            let config = for_pod_cached(&pod, None, &resolver).await.unwrap();
            assert_eq!(config.servers, ["9.9.9.9", "2620:fe::fe"], "{stub}");
            assert_eq!(config.searches, ["corp.example"], "{stub}");
            assert_eq!(config.options, ["timeout:2"], "{stub}");
        }
        std::fs::write(&path, "nameserver 127.0.0.53\n").unwrap();
        std::fs::write(
            &fallback,
            "nameserver 9.9.9.9\nsearch upstream.example\noptions timeout:1\n",
        )
        .unwrap();
        let config = for_pod_cached(&pod, None, &HostResolver::with_fallback(&path, &fallback))
            .await
            .unwrap();
        assert_eq!(config.servers, ["9.9.9.9"]);
        assert_eq!(config.searches, ["upstream.example"]);
        assert_eq!(config.options, ["timeout:1"]);
    }

    /// # Panics
    #[tokio::test]
    async fn host_resolver_uses_non_loopback_or_degrades_without_failing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("resolv.conf");
        let fallback = dir.path().join("upstream-resolv.conf");
        let pod = json!({"spec":{"dnsPolicy":"Default"}});
        std::fs::write(&path, "nameserver 10.0.0.2\n").unwrap();
        std::fs::write(&fallback, "nameserver 9.9.9.9\n").unwrap();
        let config = for_pod_cached(&pod, None, &HostResolver::with_fallback(&path, &fallback))
            .await
            .unwrap();
        assert_eq!(config.servers, ["10.0.0.2"], "non-loopback host wins");
        std::fs::write(&path, "nameserver 127.0.0.53\nsearch keep.example\n").unwrap();
        let config = for_pod_cached(
            &pod,
            None,
            &HostResolver::with_fallback(&path, dir.path().join("missing")),
        )
        .await
        .unwrap();
        assert_eq!(config.servers, ["127.0.0.53"]);
        assert_eq!(config.searches, ["keep.example"]);
        std::fs::write(&fallback, "nameserver 127.0.0.1\n").unwrap();
        let config = for_pod_cached(&pod, None, &HostResolver::with_fallback(&path, &fallback))
            .await
            .unwrap();
        assert_eq!(config.servers, ["127.0.0.53"], "loopback fallback ignored");
        std::fs::write(&path, "search only.example\n").unwrap();
        let config = for_pod_cached(&pod, None, &HostResolver::with_fallback(&path, &fallback))
            .await
            .unwrap();
        assert!(config.servers.is_empty(), "no nameserver means no fallback");
    }

    /// # Panics
    #[tokio::test]
    async fn cached_host_resolver_reuses_fresh_and_refreshes_stale_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("resolv.conf");
        std::fs::write(&path, "nameserver 10.0.0.2\n").unwrap();
        let resolver = HostResolver::new(&path);
        let pod = json!({"metadata":{"namespace":"apps"},"spec":{"dnsPolicy":"Default"}});
        let first = for_pod_cached(&pod, None, &resolver).await.unwrap();
        assert_eq!(first.servers, ["10.0.0.2"]);
        std::fs::write(&path, "nameserver 10.0.0.3\n").unwrap();
        let cached = for_pod_cached(&pod, None, &resolver).await.unwrap();
        assert_eq!(cached.servers, ["10.0.0.2"]);
        if let Ok(mut guard) = resolver.cached.lock() {
            if let Some((at, _)) = guard.as_mut() {
                *at = Instant::now() - Duration::from_secs(120);
            }
        }
        let refreshed = for_pod_cached(&pod, None, &resolver).await.unwrap();
        assert_eq!(refreshed.servers, ["10.0.0.3"]);
        let none = json!({"spec":{"dnsPolicy":"None","dnsConfig":{"nameservers":["1.1.1.1"]}}});
        let none_result = for_pod_cached(&none, None, &resolver).await.unwrap();
        assert_eq!(none_result.servers, ["1.1.1.1"]);
        let sync_result = for_pod(&pod, None).unwrap();
        assert!(!sync_result.servers.is_empty());
        let bad = HostResolver::new(dir.path().join("missing"));
        assert!(for_pod_cached(&pod, None, &bad).await.is_err());
    }
    #[test]
    /// # Panics
    fn read_limited_reads_one_byte_over_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("resolv.conf");
        std::fs::write(&path, "abcdef").unwrap();
        assert_eq!(read_limited(&path, 4).unwrap(), "abcde");
    }
    /// # Panics
    /// Panics if `subdomain` search handling or deduplication diverges.
    #[test]
    fn subdomain_search_prepends_deduplicates_and_ignores_invalid() {
        let base = json!({"metadata":{"namespace":"apps"},"spec":{"subdomain":"web-svc"}});
        let cfg = resolve(
            &base,
            Some(&cluster()),
            "search web-svc.apps.svc.cluster.local apps.svc.cluster.local
",
        )
        .unwrap();
        assert_eq!(
            cfg.searches,
            [
                "web-svc.apps.svc.cluster.local",
                "apps.svc.cluster.local",
                "svc.cluster.local",
                "cluster.local",
            ]
        );
        for bad in ["", "   ", "Bad_Sub", "a..b"] {
            let p = json!({"metadata":{"namespace":"apps"},"spec":{"subdomain":bad}});
            assert!(valid_subdomain(&p).is_none(), "invalid {bad:?}");
            let c = resolve(&p, Some(&cluster()), "").unwrap();
            assert_eq!(
                c.searches.first().map(String::as_str),
                Some("apps.svc.cluster.local")
            );
        }
        let none = json!({"metadata":{"namespace":"apps"},"spec":{}});
        assert_eq!(
            resolve(&none, Some(&cluster()), "").unwrap().searches,
            [
                "apps.svc.cluster.local",
                "svc.cluster.local",
                "cluster.local"
            ]
        );
    }
}
