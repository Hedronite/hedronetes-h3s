//! Local node name and reachable interface IP resolution for embedded server agents.

use std::net::{IpAddr, UdpSocket};

/// # Errors
fn host_node_name() -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    Ok(hostname::get()?
        .into_string()
        .map_err(|raw| format!("hostname {raw:?} is not UTF-8; set --node-name"))?
        .to_lowercase())
}

/// # Errors
fn resolve_node_name(
    explicit: Option<&str>,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let name = match explicit {
        Some(name) => name.to_owned(),
        None => host_node_name()?,
    };
    if !h3s_api::valid_node_name(&name) {
        return Err("invalid local node name; set --node-name to a lowercase DNS name".into());
    }
    Ok(name)
}

/// # Errors
fn route_source_ip() -> Result<IpAddr, Box<dyn std::error::Error + Send + Sync>> {
    // UDP connect asks the kernel for its route's source address. No datagram
    // is sent, and the documentation-only destination need not respond.
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket
        .connect("192.0.2.1:9")
        .map_err(|error| format!("cannot select a local node IP; set --node-ip: {error}"))?;
    Ok(socket.local_addr()?.ip())
}

/// # Errors
fn select_node_ip(
    explicit: Option<IpAddr>,
    bind_address: IpAddr,
) -> Result<IpAddr, Box<dyn std::error::Error + Send + Sync>> {
    if let Some(ip) = explicit {
        return Ok(ip);
    }
    if !bind_address.is_unspecified() && !bind_address.is_loopback() {
        return Ok(bind_address);
    }
    route_source_ip()
}

/// # Errors
fn validate_node_ip(ip: IpAddr) -> Result<IpAddr, Box<dyn std::error::Error + Send + Sync>> {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return Err("local node IP must identify its reachable node interface".into());
    }
    Ok(ip)
}

/// # Errors
fn resolve_node_ip(
    explicit: Option<IpAddr>,
    bind_address: IpAddr,
) -> Result<IpAddr, Box<dyn std::error::Error + Send + Sync>> {
    validate_node_ip(select_node_ip(explicit, bind_address)?)
}

/// Resolve the embedded agent's `(node_name, node_ip)` or `None` when disabled.
///
/// # Errors
/// Returns name validation, hostname lookup, route lookup, or non-reachable IP errors.
pub(crate) fn resolve(
    disable_agent: bool,
    node_name: Option<&str>,
    node_ip: Option<IpAddr>,
    bind_address: IpAddr,
) -> Result<Option<(String, IpAddr)>, Box<dyn std::error::Error + Send + Sync>> {
    if disable_agent {
        return Ok(None);
    }
    Ok(Some((
        resolve_node_name(node_name)?,
        resolve_node_ip(node_ip, bind_address)?,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics when host_node_name disagrees with the OS hostname.
    #[test]
    fn host_node_name_matches_lowercase_hostname() {
        let expected = hostname::get()
            .ok()
            .and_then(|h| h.into_string().ok())
            .map(|s| s.to_lowercase());
        assert_eq!(host_node_name().ok(), expected);
    }
}
