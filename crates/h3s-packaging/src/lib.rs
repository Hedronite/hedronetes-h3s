//! NixOS module and external runtime layout metadata for h3s packaging.
//! This crate does not embed containerd, youki, CNI plugins or pause bits.

/// Package name, for workspace inventory and later `h3s --version` assembly.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Source of the NixOS module that must replace `/run/systemd/system` units.
pub const NIXOS_MODULE: &str = include_str!("../../../integration/tower/nixos/h3s.nix");

/// DHCP overlay interfaces that must not receive dhcpcd addresses.
pub const DHCP_DENY_INTERFACES: &str = "flannel.* h3s-test0 veth*";

/// Kernel module required for reverse NAT on the Pod bridge.
pub const BRIDGE_MODULE: &str = "br_netfilter";

pub const BRIDGE_SYSCTL: &str = "net.bridge.bridge-nf-call-iptables";

pub fn required_unit_names(role: &str) -> &'static [&'static str] {
    match role {
        "server" => &[
            "h3s-containerd-runtime",
            "h3s-flannel-runtime",
            "h3s-server-runtime",
            "hedronetes-api-firewall",
            "hedronetes-vxlan-firewall",
            "hedronetes-bridge-netfilter",
            "hedronetes-pod-api-firewall",
        ],
        "worker" => &[
            "h3s-containerd-runtime",
            "h3s-flannel-runtime",
            "h3s-worker-runtime",
            "hedronetes-api-firewall",
            "hedronetes-vxlan-firewall",
            "hedronetes-bridge-netfilter",
        ],
        _ => &[],
    }
}

const REQUIRED_MODULE_MARKERS: &[&str] = &[
    DHCP_DENY_INTERFACES,
    BRIDGE_MODULE,
    BRIDGE_SYSCTL,
    "hedronetes.h3s",
    "h3s server",
    "h3s agent",
    "ExecStart",
    "--cluster-dns",
    "--container-runtime-endpoint",
];

fn module_contains_all(module: &str, items: &[&str]) -> bool {
    items.iter().all(|item| module.contains(item))
}

/// True when `module` encodes the persistence contract for server and worker units.
pub fn module_encodes_persistence(module: &str) -> bool {
    module_contains_all(module, REQUIRED_MODULE_MARKERS)
        && module_contains_all(module, required_unit_names("server"))
        && module_contains_all(module, required_unit_names("worker"))
        && !module.contains("builder")
}

/// True when the shipped NixOS module encodes the persistence contract,
/// including real ExecStart for server/agent rather than empty unit stubs.
pub fn nixos_module_encodes_persistence() -> bool {
    module_encodes_persistence(NIXOS_MODULE)
}

/// On-disk destinations that survive reboot (not `/run/systemd/system`).
pub fn persistent_unit_dir() -> &'static str {
    "/etc/systemd/system"
}

/// Portable Debian/Fedora layout for h3s plus externally installed CNI/runtime bits.
/// The runtime files themselves are installed outside this crate.
pub fn portable_install_paths() -> &'static [&'static str] {
    &[
        "bin/h3s",
        "share/hedronetes/cni-bin",
        "share/hedronetes/youki",
        "share/licenses",
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    #[test]
    fn module_encodes_persistence_rejects_missing_parts_and_builder() {
        assert!(module_contains_all("alpha beta", &["alpha", "beta"]));
        assert!(!module_contains_all("alpha beta", &["alpha", "gamma"]));
        assert!(module_encodes_persistence(NIXOS_MODULE));
        let with_builder = format!(
            "{NIXOS_MODULE}
# builder
"
        );
        assert!(!module_encodes_persistence(&with_builder));
        for missing in [
            DHCP_DENY_INTERFACES,
            "h3s-server-runtime",
            "h3s-worker-runtime",
        ] {
            let stripped = NIXOS_MODULE.replace(missing, "");
            assert!(!module_encodes_persistence(&stripped), "missing {missing}");
        }
    }
}
