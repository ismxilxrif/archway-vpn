//! Full tunnel: send all DNS queries to the VPN link through systemd-resolved's D-Bus API (what
//! `resolvectl domain <if> '~.'` and `resolvectl default-route <if> yes` do). The VPN's DNS servers themselves reach the
//! system through charon's resolve plugin and resolvconf(8); this only adds the routing. resolved accepts these calls
//! from root without asking polkit, so they run before the privilege drop. Without resolved there is nothing to route:
//! resolvconf then makes the VPN servers the system's servers anyway.
//!
//! SSL VPN (openconnect) has no charon: `set_link` hands resolved the VPN's servers and search domains itself.

#[zbus::proxy(
    interface = "org.freedesktop.resolve1.Manager",
    default_service = "org.freedesktop.resolve1",
    default_path = "/org/freedesktop/resolve1"
)]
trait Manager {
    fn set_link_domains(&self, ifindex: i32, domains: &[(&str, bool)]) -> zbus::Result<()>;
    #[zbus(name = "SetLinkDNS")]
    fn set_link_dns(&self, ifindex: i32, addresses: &[(i32, &[u8])]) -> zbus::Result<()>;
    fn set_link_default_route(&self, ifindex: i32, enable: bool) -> zbus::Result<()>;
}

/// The routing-only domain "." : every query.
pub const ROUTE_ALL: [(&str, bool); 1] = [(".", true)];

fn manager() -> Result<ManagerProxyBlocking<'static>, String> {
    let conn = zbus::blocking::Connection::system().map_err(|e| format!("system D-Bus: {e}"))?;
    ManagerProxyBlocking::new(&conn).map_err(|e| format!("systemd-resolved: {e}"))
}

/// The VPN's DNS servers and search domains for interface `ifindex`; with `all_queries`, every query goes there.
pub fn set_link(
    ifindex: u32,
    servers: &[std::net::Ipv4Addr],
    search: &[crate::net::DnsName],
    all_queries: bool,
) -> Result<(), String> {
    let m = manager()?;
    let i = ifindex as i32;
    let octets: Vec<[u8; 4]> = servers.iter().map(|a| a.octets()).collect();
    let addresses: Vec<(i32, &[u8])> = octets.iter().map(|o| (libc::AF_INET, &o[..])).collect();
    m.set_link_dns(i, &addresses)
        .map_err(|e| format!("systemd-resolved SetLinkDNS: {e}"))?;
    let names: Vec<String> = search.iter().map(ToString::to_string).collect();
    let mut domains: Vec<(&str, bool)> = names.iter().map(|n| (n.as_str(), false)).collect();
    if all_queries {
        domains.extend(ROUTE_ALL);
    }
    m.set_link_domains(i, &domains)
        .map_err(|e| format!("systemd-resolved SetLinkDomains: {e}"))?;
    m.set_link_default_route(i, all_queries)
        .map_err(|e| format!("systemd-resolved SetLinkDefaultRoute: {e}"))
}

/// Route all DNS queries to interface `ifindex`.
pub fn route_all_queries(ifindex: u32) -> Result<(), String> {
    let m = manager()?;
    let i = ifindex as i32;
    m.set_link_domains(i, &ROUTE_ALL)
        .map_err(|e| format!("systemd-resolved SetLinkDomains: {e}"))?;
    m.set_link_default_route(i, true)
        .map_err(|e| format!("systemd-resolved SetLinkDefaultRoute: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_queries_route_to_the_vpn() {
        assert_eq!(ROUTE_ALL, [(".", true)]);
    }
}
