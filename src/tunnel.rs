//! Tunnel plumbing: our interface (an xfrm interface bound to charon's SAs by `IF_ID`, or for SSL VPN a tun device
//! openconnect opens), and once the VPN is up the virtual IP, routes, the IPv6 block and, in full tunnel, DNS routing.
//! Every step records how to undo it.

use crate::charon::Established;
use crate::net::{IfName, Ipv4Net, Mtu};
use crate::netlink::{self, IfIndex};
use crate::resolved;

pub struct TunnelOpts {
    pub ifname: IfName,
    pub mtu: Mtu,
    /// None = what the gateway sends: its split networks, or else its traffic selectors; Some = override (0.0.0.0/0 =
    /// full tunnel)
    pub routes: Option<Vec<Ipv4Net>>,
    pub block_ipv6: bool,
    pub set_dns: bool,
}

#[derive(Debug, PartialEq)]
enum Undo {
    Link(IfIndex),
    Route(Ipv4Net),
    Ipv6Block,
}

pub struct Tunnel {
    undo: Vec<Undo>,
    pub index: IfIndex,
    pub routes: Vec<Ipv4Net>,
    pub full: bool,
}

impl Tunnel {
    /// Create the xfrm interface. Done before the IKE negotiation, so charon can hand the VPN's DNS servers to
    /// resolvconf for this interface as soon as it gets them.
    pub fn create(o: &TunnelOpts, log: &dyn Fn(String)) -> Result<Tunnel, String> {
        log(format!(
            "creating xfrm interface {} (if_id {:#x})",
            o.ifname,
            netlink::IF_ID
        ));
        refuse_existing(&o.ifname)?;
        let index = netlink::add_xfrm_link(&o.ifname)?;
        Ok(Tunnel {
            undo: vec![Undo::Link(index)],
            index,
            routes: vec![],
            full: false,
        })
    }

    /// Create the tun device for openconnect, owned by `owner` (it runs as that user).
    pub fn create_tun(o: &TunnelOpts, owner: u32, log: &dyn Fn(String)) -> Result<Tunnel, String> {
        log(format!("creating tun device {} for uid {owner}", o.ifname));
        refuse_existing(&o.ifname)?;
        let index = netlink::add_tun_link(&o.ifname, owner)?;
        Ok(Tunnel {
            undo: vec![Undo::Link(index)],
            index,
            routes: vec![],
            full: false,
        })
    }

    /// Bring the interface up with what the gateway assigned. On error the caller runs `down`.
    pub fn configure(
        &mut self,
        est: &Established,
        o: &TunnelOpts,
        log: &dyn Fn(String),
    ) -> Result<(), String> {
        netlink::link_up(self.index, o.mtu)?;
        netlink::add_addr(self.index, est.vip)?;
        let mut routes = o.routes.clone().unwrap_or_else(|| gateway_routes(est, log));
        self.full = routes.iter().any(|r| r.prefix() == 0);
        // the IKE and ESP packets to the gateway must not go into the tunnel themselves
        if self.full || routes.iter().any(|r| r.contains_addr(est.gateway)) {
            self.keep_gateway_outside(est, log)?;
        }
        if self.full {
            // cover 0/0 with two /1 routes, more specific than the default route
            routes = Ipv4Net::HALVES.to_vec();
            if o.block_ipv6 {
                netlink::add_ipv6_block()?;
                self.undo.push(Undo::Ipv6Block);
            }
        }
        for r in &routes {
            log(format!("route {r} via {}", o.ifname));
            match netlink::add_route(*r, self.index, Some(est.vip)) {
                Ok(()) => self.undo.push(Undo::Route(*r)),
                Err(e) => log(format!("WARNING: route {r}: {e}")),
            }
        }
        self.routes = routes;
        if o.set_dns && self.full {
            // a DNS failure leaves a working tunnel: warn, don't fail
            if let Err(e) = resolved::route_all_queries(self.index.get()) {
                log(format!(
                    "WARNING: DNS queries not routed through the VPN: {e}"
                ));
            }
        }
        Ok(())
    }

    /// A host route to the gateway through the current uplink, unless one exists already.
    fn keep_gateway_outside(
        &mut self,
        est: &Established,
        log: &dyn Fn(String),
    ) -> Result<(), String> {
        let (via, oif) = netlink::route_to(est.gateway)?;
        let host = Ipv4Net::new(est.gateway, 32)?;
        if netlink::add_route_via(host, via, oif)? {
            self.undo.push(Undo::Route(host));
        } else {
            log(format!(
                "using the existing route to the gateway {}",
                est.gateway
            ));
        }
        Ok(())
    }

    /// Undo everything, newest first; each step independent.
    pub fn down(&mut self, log: &dyn Fn(String)) {
        while let Some(u) = self.undo.pop() {
            let r = match &u {
                Undo::Link(i) => netlink::del_link(*i),
                Undo::Route(n) => netlink::del_route(*n),
                Undo::Ipv6Block => netlink::del_ipv6_block(),
            };
            if let Err(e) = r {
                log(format!("cleanup {u:?}: {e}"));
            }
        }
    }
}

/// Our leftovers are purged before this runs, so an interface with the name belongs to something else. Without this
/// check the backend could take over or delete it (it runs without a password prompt, see the polkit policy).
fn refuse_existing(name: &IfName) -> Result<(), String> {
    match netlink::link_index(name)? {
        Some(_) => Err(format!(
            "interface {name} already exists and isn't Archway's: choose another interface name in the connection"
        )),
        None => Ok(()),
    }
}

/// The gateway's routes: its split networks (mode config) where the traffic selectors cover them, so a FortiGate that
/// agrees to 0.0.0.0/0 still gets a split tunnel; without split networks, the traffic selectors themselves.
fn gateway_routes(est: &Established, log: &dyn Fn(String)) -> Vec<Ipv4Net> {
    if est.split.is_empty() {
        return est.remote_ts.clone();
    }
    let mut routes: Vec<Ipv4Net> = Vec::new();
    for s in &est.split {
        let inside: Vec<Ipv4Net> = est.remote_ts.iter().filter_map(|t| t.overlap(s)).collect();
        if inside.is_empty() {
            log(format!(
                "ignoring split network {s}: outside the traffic selectors"
            ));
        }
        for n in inside {
            if !routes.contains(&n) {
                routes.push(n);
            }
        }
    }
    if routes.is_empty() {
        log(
            "no split network is inside the traffic selectors; routing the traffic selectors"
                .into(),
        );
        return est.remote_ts.clone();
    }
    routes
}

#[cfg(test)]
mod tests {
    //! Real kernel tests in a throwaway network namespace: run with `scripts/netns-test.sh`.
    use super::*;
    use std::net::Ipv4Addr;

    fn est(remote_ts: &[&str]) -> Established {
        Established {
            gateway: Ipv4Addr::new(198, 51, 100, 7),
            vip: Ipv4Addr::new(10, 98, 0, 2),
            remote_ts: remote_ts.iter().map(|t| t.parse().unwrap()).collect(),
            split: vec![],
        }
    }

    fn nets(v: &[&str]) -> Vec<Ipv4Net> {
        v.iter().map(|t| t.parse().unwrap()).collect()
    }

    #[test]
    fn split_networks_narrow_the_traffic_selectors() {
        let mut e = est(&["0.0.0.0/0"]);
        assert_eq!(
            gateway_routes(&e, &quiet),
            nets(&["0.0.0.0/0"]),
            "no split networks"
        );
        e.split = nets(&["10.0.0.0/8", "192.168.10.0/24"]);
        assert_eq!(
            gateway_routes(&e, &quiet),
            e.split,
            "FortiGate agreed to 0/0"
        );
        let mut e = est(&["10.20.0.0/16", "172.16.0.0/12"]);
        e.split = nets(&["10.0.0.0/8", "172.16.5.0/24", "192.168.0.0/16"]);
        assert_eq!(
            gateway_routes(&e, &quiet),
            nets(&["10.20.0.0/16", "172.16.5.0/24"]),
            "only what the traffic selectors cover"
        );
        e.split = nets(&["192.168.0.0/16"]);
        assert_eq!(
            gateway_routes(&e, &quiet),
            e.remote_ts,
            "nothing inside: the traffic selectors"
        );
    }

    fn opts(routes: Option<Vec<Ipv4Net>>) -> TunnelOpts {
        TunnelOpts {
            ifname: "archwaytest0".parse().unwrap(),
            mtu: Mtu::try_from(1400).unwrap(),
            routes,
            block_ipv6: true,
            set_dns: false,
        }
    }

    fn quiet(_: String) {}

    #[test]
    #[ignore]
    fn existing_interface_is_refused_and_left_alone() {
        let o = TunnelOpts {
            ifname: "lo".parse().unwrap(),
            ..opts(None)
        };
        assert!(Tunnel::create(&o, &quiet).is_err());
        assert!(Tunnel::create_tun(&o, 1000, &quiet).is_err());
        assert!(netlink::link_index(&o.ifname).unwrap().is_some());
    }

    #[test]
    #[ignore]
    fn split_tunnel_up_and_down() {
        let mut t = Tunnel::create(&opts(None), &quiet).unwrap();
        t.configure(&est(&["10.10.0.0/16", "10.20.0.0/16"]), &opts(None), &quiet)
            .unwrap();
        assert!(!t.full);
        assert_eq!(t.routes.len(), 2);
        assert!(
            netlink::link_index(&"archwaytest0".parse().unwrap())
                .unwrap()
                .is_some()
        );
        t.down(&quiet);
        assert!(
            netlink::link_index(&"archwaytest0".parse().unwrap())
                .unwrap()
                .is_none()
        );
        assert_eq!(netlink::purge().unwrap(), 0, "nothing left behind");
    }

    #[test]
    #[ignore]
    fn full_tunnel_keeps_gateway_route_and_blocks_ipv6() {
        // uplink with a default route, as on a real machine
        let up: IfName = "archwayup0".parse().unwrap();
        netlink::add_dummy_for_tests(&up, Ipv4Addr::new(192, 0, 2, 10), 24).unwrap();
        let ui = netlink::link_index(&up).unwrap().unwrap();
        netlink::add_route_via(
            "0.0.0.0/0".parse().unwrap(),
            Some(Ipv4Addr::new(192, 0, 2, 1)),
            ui,
        )
        .unwrap();

        let mut t = Tunnel::create(&opts(None), &quiet).unwrap();
        t.configure(&est(&["0.0.0.0/0"]), &opts(None), &quiet)
            .unwrap();
        assert!(t.full);
        assert_eq!(t.routes, Ipv4Net::HALVES);
        assert_eq!(
            netlink::route_to(Ipv4Addr::new(198, 51, 100, 7)).unwrap(),
            (Some(Ipv4Addr::new(192, 0, 2, 1)), ui),
            "gateway stays outside"
        );
        assert_eq!(
            netlink::route_to(Ipv4Addr::new(203, 0, 113, 9)).unwrap().1,
            t.index,
            "everything else goes in"
        );
        t.down(&quiet);
        assert_eq!(
            netlink::route_to(Ipv4Addr::new(203, 0, 113, 9)).unwrap().1,
            ui,
            "back to normal"
        );
    }

    #[test]
    #[ignore]
    fn existing_route_to_the_gateway_is_used_and_left_alone() {
        // e.g. left behind by another VPN client: full tunnel must still work, and not delete it afterwards
        let up: IfName = "archwayup0".parse().unwrap();
        netlink::add_dummy_for_tests(&up, Ipv4Addr::new(192, 0, 2, 10), 24).unwrap();
        let ui = netlink::link_index(&up).unwrap().unwrap();
        netlink::add_route_via(
            "0.0.0.0/0".parse().unwrap(),
            Some(Ipv4Addr::new(192, 0, 2, 1)),
            ui,
        )
        .unwrap();
        netlink::add_foreign_route_for_tests(
            "198.51.100.7/32".parse().unwrap(),
            Ipv4Addr::new(192, 0, 2, 1),
            ui,
        )
        .unwrap();

        let mut t = Tunnel::create(&opts(None), &quiet).unwrap();
        t.configure(&est(&["0.0.0.0/0"]), &opts(None), &quiet)
            .unwrap();
        t.down(&quiet);
        assert_eq!(
            netlink::route_to(Ipv4Addr::new(198, 51, 100, 7)).unwrap(),
            (Some(Ipv4Addr::new(192, 0, 2, 1)), ui),
            "still there"
        );
    }

    #[test]
    #[ignore]
    fn failure_midway_undoes_earlier_steps() {
        // full tunnel without any route to the gateway: route_to fails after the interface exists
        let mut t = Tunnel::create(&opts(None), &quiet).unwrap();
        let e = t
            .configure(&est(&["0.0.0.0/0"]), &opts(None), &quiet)
            .unwrap_err();
        assert!(
            e.contains("198.51.100.7") || e.contains("unreachable"),
            "{e}"
        );
        t.down(&quiet);
        assert!(
            netlink::link_index(&"archwaytest0".parse().unwrap())
                .unwrap()
                .is_none(),
            "interface removed again"
        );
    }
}
