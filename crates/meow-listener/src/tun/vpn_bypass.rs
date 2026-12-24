//! PaoPao: another VPN's own server is reached outside our TUN, always.
//!
//! [`meow_common::vpn_gateway`] says which addresses those are and why. This
//! is how they are kept out, and what is cleaned up behind a VPN client that
//! took our device for the uplink.
//!
//! macOS and Windows: the address is cut out of the TUN's own routes, so
//! what is left for it is the uplink's default route, and nothing has to be
//! taken back later. No host route is added: the client adds its own, and
//! macOS's `route add` fails on one that exists.
//!
//! Linux: a host route by the uplink ([`pins`]). AnyLink and `vpnc-script`
//! ask the kernel for the way to the server or to 8.8.8.8 and, with our TUN
//! up, add the server's host route on *our* device — which would beat any
//! gap in our routes. With ours there first theirs is refused as existing,
//! which they accept.
//!
//! A client that connected before its server was known did add its routes on
//! our device. Its connection runs through us until the TUN is turned off;
//! then those routes must go ([`sweep`]), the adapter stays and would
//! swallow the traffic.

use std::net::IpAddr;
use std::sync::Arc;

use ipnet::IpNet;
use meow_common::route_table::{RouteEntry, RouteIfaceKind, RouteTable};
use meow_common::vpn_gateway;
use parking_lot::RwLock;
use tracing::{debug, info, warn};

/// What learns from every new routing table while a TUN runs.
type OnTable = Arc<dyn Fn(&Arc<RouteTable>, &Arc<RouteTable>) + Send + Sync>;
static ON_TABLE: RwLock<Option<(u64, OnTable)>> = RwLock::new(None);
static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// The routing table was read anew and differs from `before`.
pub(super) fn table_read(before: &Arc<RouteTable>, table: &Arc<RouteTable>) {
    let learner = ON_TABLE.read().as_ref().map(|(_, f)| Arc::clone(f));
    if let Some(learner) = learner {
        learner(before, table);
    }
}

/// How another VPN's route takes `ip` to it: interface, its index, gateway.
fn vpn_way(table: &RouteTable, ip: IpAddr) -> Option<(&str, u32, Option<IpAddr>)> {
    let ip = ip.to_canonical();
    // Longest prefix first.
    let e = table.specific().find(|e| e.net.contains(&ip))?;
    (e.kind == RouteIfaceKind::OtherVpn && !super::route::is_container_like(&e.iface))
        .then_some((&*e.iface, e.index, e.gateway))
}

/// Whether another VPN came, went or connected anew between the two for `ip`.
fn moved(before: &RouteTable, now: &RouteTable, ip: IpAddr) -> bool {
    vpn_way(before, ip) != vpn_way(now, ip)
}

/// Another VPN disconnected or connected: a connection to an address whose
/// way changed is dead on our far side (or went out the wrong one), which
/// the program at the near side does not see — a browser goes on using it
/// until a timeout. Closed here, it connects anew by the route there is now.
/// Every other connection runs on.
fn close_moved(
    tunnel: &meow_tunnel::Tunnel,
    runtime: Option<&tokio::runtime::Handle>,
    before: &Arc<RouteTable>,
    now: &Arc<RouteTable>,
) {
    let vpn = |t: &RouteTable| {
        t.specific()
            .filter(|e| {
                e.kind == RouteIfaceKind::OtherVpn && !super::route::is_container_like(&e.iface)
            })
            .map(|e| (e.net, e.iface.to_string(), e.index, e.gateway))
            .collect::<Vec<_>>()
    };
    if vpn(before) == vpn(now) {
        return;
    }
    let resolver = tunnel.resolver();
    let known = |c: &meow_tunnel::statistics::ConnectionInfo| {
        c.metadata
            .dst_ip
            .filter(|ip| !resolver.in_fake_ip_range(*ip))
    };
    let closed = tunnel.statistics().close_connections_where(|c| {
        c.rule != "VpnClient" && known(c).is_some_and(|ip| moved(before, now, ip))
    });
    if closed > 0 {
        info!("another VPN's routes changed: {closed} connection(s) to its addresses closed");
    }
    // Known by name only: the name is looked up first.
    let Some(runtime) = runtime else { return };
    let mut names: Vec<_> = tunnel
        .statistics()
        .active_connections()
        .iter()
        .filter(|c| c.rule != "VpnClient" && known(c).is_none() && !c.metadata.host.is_empty())
        .map(|c| c.metadata.host.clone())
        .collect();
    names.sort_unstable();
    names.dedup();
    if names.is_empty() {
        return;
    }
    let (tunnel, before, now) = (tunnel.clone(), Arc::clone(before), Arc::clone(now));
    runtime.spawn(async move {
        let resolver = tunnel.resolver();
        for name in names {
            let Some(ip) = resolver.resolve_classification_ip(&name).await else {
                continue;
            };
            if moved(&before, &now, ip) {
                let n = tunnel.statistics().close_connections_where(|c| {
                    c.rule != "VpnClient" && c.metadata.dst_ip.is_none() && c.metadata.host == name
                });
                debug!("another VPN's routes changed: {n} connection(s) by name closed");
            }
        }
    });
}

/// Held by the running TUN.
pub(super) struct Bypass {
    id: u64,
    #[allow(dead_code, reason = "held for its Drop")]
    keep_out: vpn_gateway::KeepOutGuard,
}

impl Drop for Bypass {
    fn drop(&mut self) {
        let mut slot = ON_TABLE.write();
        if slot.as_ref().is_some_and(|(id, _)| *id == self.id) {
            *slot = None;
        }
    }
}

impl Bypass {
    /// `routes`: the TUN's own, which the addresses are cut out of.
    pub fn start(
        tunnel: &meow_tunnel::Tunnel,
        routes: std::sync::Weak<parking_lot::Mutex<super::RouteGuard>>,
    ) -> Self {
        let own = tunnel.clone();
        let keep = move |ips: &[IpAddr]| {
            for &ip in ips {
                // A connection of the client's that still runs through us
                // would break.
                if runs_through(&own, ip) || !worth_keeping_out(ip) {
                    continue;
                }
                keep_out(&routes, ip);
            }
        };
        let keep = Arc::new(keep);
        let at_once = Arc::clone(&keep);
        let tunnel = tunnel.clone();
        let runtime = tokio::runtime::Handle::try_current().ok();
        let learner = move |before: &Arc<RouteTable>, table: &Arc<RouteTable>| {
            close_moved(&tunnel, runtime.as_ref(), before, table);
            let resolver = tunnel.resolver();
            let found = vpn_gateway::learn(
                foreign_host_routes(table),
                |ip| resolver.reverse_lookup(ip).map(|n| n.to_string()),
                |ip| resolver.in_fake_ip_range(ip),
            );
            for ip in found {
                info!("another VPN's server found; it stays outside the TUN from now on");
                // macOS sends the client's connection out of the NIC from
                // now on, with our address on it. Ended here, the client
                // connects anew at once instead of waiting for a timeout.
                if cfg!(target_os = "macos") {
                    let name = resolver.reverse_lookup(ip);
                    tunnel.statistics().close_connections_where(|c| {
                        c.rule == "VpnClient"
                            && (c.metadata.dst_ip == Some(ip)
                                || name.as_ref().is_some_and(|n| *n == c.metadata.host))
                    });
                    at_once(&[ip]);
                }
            }
        };
        let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        *ON_TABLE.write() = Some((id, Arc::new(learner)));
        Self {
            id,
            keep_out: vpn_gateway::install_keep_out(move |ips| keep(ips)),
        }
    }
}

fn runs_through(tunnel: &meow_tunnel::Tunnel, ip: IpAddr) -> bool {
    tunnel
        .statistics()
        .active_connections()
        .iter()
        .any(|c| c.rule == "VpnClient" && c.metadata.dst_ip == Some(ip))
}

/// Only an address the TUN would take: not one a more specific route (the
/// LAN, another VPN's prefix) covers already.
fn worth_keeping_out(ip: IpAddr) -> bool {
    !ip.is_loopback()
        && !ip.is_unspecified()
        && meow_common::route_table::route_table().lookup(ip).is_none()
}

#[cfg(not(target_os = "linux"))]
fn keep_out(routes: &std::sync::Weak<parking_lot::Mutex<super::RouteGuard>>, ip: IpAddr) {
    if let Some(routes) = routes.upgrade() {
        if let Err(e) = routes.lock().exclude(ip) {
            warn!("a VPN server could not be kept outside the TUN: {e}");
        }
    }
}

#[cfg(target_os = "linux")]
fn keep_out(_: &std::sync::Weak<parking_lot::Mutex<super::RouteGuard>>, ip: IpAddr) {
    pins::add(&meow_common::route_table::route_table(), ip);
}

/// What the TUN's routes leave out from the start (macOS, Windows), or get
/// a host route for (Linux).
pub(super) fn known_at_start() -> Vec<IpNet> {
    let ips = vpn_gateway::learned_ips();
    if cfg!(target_os = "linux") {
        #[cfg(target_os = "linux")]
        {
            let table = meow_common::route_table::route_table();
            for ip in ips.into_iter().filter(|ip| worth_keeping_out(*ip)) {
                pins::add(&table, ip);
            }
        }
        return Vec::new();
    }
    ips.into_iter().map(IpNet::from).collect()
}

fn is_host(net: &IpNet) -> bool {
    net.prefix_len() == net.max_prefix_len()
}

/// Host routes a VPN client may have added for its server: by the uplink,
/// or on our device.
fn foreign_host_routes(table: &RouteTable) -> Vec<IpAddr> {
    table
        .specific()
        .filter(|e| e.kind != RouteIfaceKind::OtherVpn)
        .chain(table.own())
        .filter(|e| is_host(&e.net))
        .map(|e| e.net.addr())
        .collect()
}

/// Whether another VPN's tunnel has routes.
fn vpn_present(table: &RouteTable) -> bool {
    table.entries().any(|e: &RouteEntry| {
        e.kind == RouteIfaceKind::OtherVpn && !super::route::is_container_like(&e.iface)
    })
}

/// Whether a route found on our device is somebody else's. `own`: the
/// device's addresses, whose subnets are the system's.
fn is_foreign(net: &IpNet, own: &[IpAddr]) -> bool {
    let ip = net.addr();
    let link_local = match ip {
        IpAddr::V4(v4) => v4.is_link_local() || v4.is_broadcast(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    };
    let subnet = net.prefix_len() >= if ip.is_ipv4() { 24 } else { 48 };
    !ip.is_multicast() && !link_local && !(subnet && own.iter().any(|a| net.contains(a)))
}

/// The TUN was turned off, its adapter stays: routes others put on it go,
/// or they would lead nowhere. Another VPN's server gets the uplink's then.
pub(super) fn sweep(index: u32, own: &[IpAddr]) {
    let result = route_manager::RouteManager::new().and_then(|mut manager| {
        for route in manager.list()? {
            #[cfg(target_os = "linux")]
            if route.table() != 254 {
                continue;
            }
            let Ok(net) = IpNet::new(route.destination(), route.prefix()) else {
                continue;
            };
            if route.if_index() != Some(index) || !is_foreign(&net, own) {
                continue;
            }
            match manager.delete(&route) {
                Ok(()) => info!("removed a route left on the idle TUN device: {net}"),
                Err(e) => warn!("route {net} stays on the idle TUN device: {e}"),
            }
        }
        Ok(())
    });
    if let Err(e) = result {
        debug!("the idle TUN device's routes could not be read: {e}");
    }
    #[cfg(target_os = "linux")]
    pins::after_tun();
}

/// Linux: host routes of ours for VPN servers. They outlive the TUN while
/// another VPN is up — one that took all traffic needs its server's way out
/// — and follow the uplink's gateway.
#[cfg(target_os = "linux")]
pub(super) mod pins {
    use super::*;
    use parking_lot::Mutex;
    use route_manager::{Route, RouteManager};
    use std::sync::atomic::{AtomicBool, Ordering};

    static PINS: Mutex<Vec<Route>> = Mutex::new(Vec::new());
    pub static TUN_ON: AtomicBool = AtomicBool::new(false);

    /// The way to `ip` by the physical uplink; `None` without a gateway.
    pub(super) fn by_uplink(table: &RouteTable, ip: IpAddr) -> Option<Route> {
        let uplink = table.defaults().iter().find(|e| {
            e.kind == RouteIfaceKind::Physical
                && e.net.prefix_len() == 0
                && e.net.addr().is_ipv4() == ip.is_ipv4()
                && e.gateway.is_some()
        })?;
        Some(
            Route::new(ip, if ip.is_ipv4() { 32 } else { 128 })
                .with_gateway(uplink.gateway?)
                .with_if_index(uplink.index),
        )
    }

    fn put(route: &Route) -> bool {
        match RouteManager::new().and_then(|mut m| m.add(route)) {
            Ok(()) => true,
            // The client's own: as good.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
            Err(e) => {
                warn!("a VPN server could not be kept outside the TUN: {e}");
                false
            }
        }
    }

    fn drop_route(route: &Route) {
        if let Err(e) = RouteManager::new().and_then(|mut m| m.delete(route)) {
            debug!("a VPN server's route was gone already: {e}");
        }
    }

    pub fn add(table: &RouteTable, ip: IpAddr) {
        let mut pins = PINS.lock();
        if pins.iter().any(|r| r.destination() == ip) {
            return;
        }
        if let Some(route) = by_uplink(table, ip) {
            if put(&route) {
                pins.push(route);
            }
        }
    }

    /// The TUN's routes are gone and those on its device swept.
    pub(super) fn after_tun() {
        TUN_ON.store(false, Ordering::Release);
        let Ok(raw) = super::super::route::system_routes() else {
            return;
        };
        let table = RouteTable::build(
            raw,
            meow_common::route_table::is_own_tun,
            super::super::route::route_kind,
        );
        if vpn_present(&table) {
            for ip in vpn_gateway::learned_ips() {
                if table.lookup(ip).is_none() {
                    add(&table, ip);
                }
            }
        }
        settle(&table);
    }

    /// Called with every periodic read of the table.
    pub fn settle(table: &RouteTable) {
        let mut pins = PINS.lock();
        if pins.is_empty() {
            return;
        }
        if !TUN_ON.load(Ordering::Acquire) && !vpn_present(table) {
            for route in pins.drain(..) {
                drop_route(&route);
            }
            return;
        }
        for pin in pins.iter_mut() {
            let ip = pin.destination();
            // Offline a moment: the kernel drops it with the uplink, and it
            // comes back with the next one.
            let Some(want) = by_uplink(table, ip) else {
                continue;
            };
            let there = table
                .specific()
                .any(|e| is_host(&e.net) && e.net.addr() == ip);
            let moved = want.gateway() != pin.gateway() || want.if_index() != pin.if_index();
            if there && !moved {
                continue;
            }
            if there {
                drop_route(pin);
            }
            put(&want);
            *pin = want;
        }
    }

    /// The core ends: nobody is left to follow the uplink, but a VPN that is
    /// up keeps its server's route.
    pub fn close() {
        TUN_ON.store(false, Ordering::Release);
        if !vpn_present(&meow_common::route_table::route_table()) {
            for route in PINS.lock().drain(..) {
                drop_route(&route);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meow_common::route_table::RawRoute;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn table(rows: &[(&str, &str, Option<&str>)]) -> RouteTable {
        RouteTable::build(
            rows.iter().map(|(net, iface, gw)| RawRoute {
                net: net.parse().unwrap(),
                iface: (*iface).to_owned(),
                index: 3,
                gateway: gw.map(ip),
                metric: 0,
                table: None,
                scoped: false,
            }),
            |n| n == "meow-tun",
            |n| match n {
                "eth0" => RouteIfaceKind::Physical,
                _ => RouteIfaceKind::OtherVpn,
            },
        )
    }

    #[test]
    fn only_what_the_other_vpn_took_or_gave_back_moved() {
        let off = table(&[("0.0.0.0/0", "eth0", Some("192.168.1.1"))]);
        let on = |gw| {
            table(&[
                ("0.0.0.0/0", "eth0", Some("192.168.1.1")),
                ("10.7.8.9/32", "utun6", Some(gw)),
            ])
        };
        let (first, again) = (on("10.255.0.5"), on("10.255.0.6"));
        for (a, b) in [(&off, &first), (&first, &off), (&first, &again)] {
            assert!(moved(a, b, ip("10.7.8.9")));
            assert!(!moved(a, b, ip("10.7.8.10")));
            assert!(!moved(a, b, ip("93.184.216.34")));
        }
        assert!(!moved(&first, &first, ip("10.7.8.9")));
    }

    /// AnyLink on Linux, connected while our TUN was up.
    #[test]
    fn a_server_route_on_our_device_is_seen_the_vpns_own_are_not() {
        let t = table(&[
            ("0.0.0.0/0", "eth0", Some("192.168.1.1")),
            ("0.0.0.0/1", "meow-tun", None),
            ("203.0.113.9/32", "meow-tun", None),
            ("198.51.100.7/32", "eth0", Some("192.168.1.1")),
            ("10.9.0.53/32", "sslcon", None),
            ("10.0.0.0/8", "sslcon", None),
        ]);
        let mut found = foreign_host_routes(&t);
        found.sort();
        assert_eq!(found, [ip("198.51.100.7"), ip("203.0.113.9")]);
        assert!(vpn_present(&t));
        assert!(!vpn_present(&table(&[("172.17.0.0/16", "docker0", None)])));
    }

    #[test]
    fn only_others_routes_are_swept_from_the_idle_device() {
        let own = [ip("172.19.0.1"), ip("fdfe:dcba:9876::1")];
        let foreign = |n: &str| is_foreign(&n.parse().unwrap(), &own);
        assert!(foreign("203.0.113.9/32"));
        assert!(foreign("0.0.0.0/0"));
        assert!(foreign("172.16.0.0/12"));
        for system in [
            "172.19.0.0/30",
            "172.19.0.1/32",
            "fdfe:dcba:9876::/126",
            "fe80::/64",
            "224.0.0.0/4",
            "ff00::/8",
        ] {
            assert!(!foreign(system), "{system}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_server_goes_by_the_physical_gateway_even_behind_a_full_tunnel() {
        let t = table(&[
            ("0.0.0.0/0", "sslcon", None),
            ("0.0.0.0/0", "eth0", Some("192.168.1.1")),
        ]);
        let r = pins::by_uplink(&t, ip("203.0.113.9")).unwrap();
        assert_eq!(r.gateway(), Some(ip("192.168.1.1")));
        assert_eq!(r.prefix(), 32);
        assert!(pins::by_uplink(&t, ip("2001:db8::1")).is_none());
        // PPP uplink without a gateway: left as it was.
        let t = table(&[("0.0.0.0/0", "eth0", None)]);
        assert!(pins::by_uplink(&t, ip("203.0.113.9")).is_none());
    }
}
