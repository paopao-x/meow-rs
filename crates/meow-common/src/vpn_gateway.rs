//! PaoPao: the servers of the other VPNs on this machine, learned.
//!
//! A VPN client that connects while our TUN is up has its connection made
//! *through* it. Right after, the client adds a host route for its server by
//! the uplink it found, and the connection it just made no longer fits: its
//! source is our device's address. macOS then sends it out of the NIC and it
//! is dead; elsewhere it lasts until our TUN is turned off. So the client's
//! connection must not enter the TUN in the first place, which takes knowing
//! the server beforehand.
//!
//! What tells a server is exact: a destination the client itself connected
//! to ([`note_client_flow`]) for which a host route then appears
//! ([`learn`]). It is kept across restarts. From then on its name is
//! answered with its real address, and that address stays outside the TUN —
//! before the answer is given out ([`answered`]) and from the moment the TUN
//! comes up ([`learned_ips`]).

use std::collections::VecDeque;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};

/// Servers kept, the latest used first. Each address costs a TUN up to 31
/// more routes, so few.
const MAX_GATEWAYS: usize = 8;
/// Addresses kept per server.
const MAX_IPS: usize = 2;
/// Client destinations remembered while waiting for their host route.
const MAX_FLOWS: usize = 64;

/// One VPN server. `host` is empty when only its address was ever seen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gateway {
    pub host: String,
    pub ips: Vec<IpAddr>,
}

static GATEWAYS: RwLock<Option<Vec<Gateway>>> = RwLock::new(None);
static FLOWS: Mutex<VecDeque<(String, Option<IpAddr>)>> = Mutex::new(VecDeque::new());

type Keep = Arc<dyn Fn(&[IpAddr]) + Send + Sync>;
/// How the running TUN keeps an address outside itself.
static KEEP_OUT: RwLock<Option<(u64, Keep)>> = RwLock::new(None);
static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn path() -> PathBuf {
    crate::resolved_home_dir().join("vpn-gateways.json")
}

fn normal(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn with<T>(f: impl FnOnce(&[Gateway]) -> T) -> T {
    if let Some(list) = GATEWAYS.read().as_ref() {
        return f(list);
    }
    let mut slot = GATEWAYS.write();
    let list = slot.get_or_insert_with(|| {
        // Absent or unreadable: nothing learned yet.
        std::fs::read(path())
            .ok()
            .and_then(|b| serde_json::from_slice::<Vec<Gateway>>(&b).ok())
            .unwrap_or_default()
    });
    f(list)
}

fn save(list: &[Gateway]) {
    let path = path();
    let temp = path.with_extension("json.tmp");
    let done = serde_json::to_vec(list)
        .map_err(std::io::Error::other)
        .and_then(|b| std::fs::write(&temp, b))
        .and_then(|()| std::fs::rename(&temp, &path));
    if let Err(e) = done {
        tracing::debug!("vpn gateways not saved: {e}");
    }
}

/// `list` with `host`/`ip` at its front; `None` when that changes nothing.
fn remembered(list: &[Gateway], host: &str, ip: Option<IpAddr>) -> Option<Vec<Gateway>> {
    let same = |g: &Gateway| {
        if host.is_empty() {
            ip.is_some_and(|ip| g.ips.contains(&ip))
        } else {
            g.host == host || g.host.is_empty() && ip.is_some_and(|ip| g.ips.contains(&ip))
        }
    };
    let mut list = list.to_vec();
    let before = list.clone();
    let mut entry = match list.iter().position(same) {
        Some(at) => list.remove(at),
        None => Gateway {
            host: String::new(),
            ips: Vec::new(),
        },
    };
    if !host.is_empty() {
        entry.host = host.to_owned();
    }
    if let Some(ip) = ip {
        entry.ips.retain(|had| *had != ip);
        entry.ips.insert(0, ip);
        entry.ips.truncate(MAX_IPS);
    }
    list.insert(0, entry);
    list.truncate(MAX_GATEWAYS);
    (list != before).then_some(list)
}

fn remember(host: &str, ip: Option<IpAddr>) {
    if let Some(list) = with(|l| remembered(l, host, ip)) {
        save(&list);
        *GATEWAYS.write() = Some(list);
    }
}

/// Whether `host` is a learned VPN server.
pub fn is_learned(host: &str) -> bool {
    let host = normal(host);
    !host.is_empty() && with(|l| l.iter().any(|g| g.host == host))
}

/// The learned servers' addresses.
pub fn learned_ips() -> Vec<IpAddr> {
    with(|l| l.iter().flat_map(|g| g.ips.iter().copied()).collect())
}

/// A VPN client's own connection came through the TUN.
pub fn note_client_flow(host: &str, ip: Option<IpAddr>) {
    let flow = (normal(host), ip.map(|ip| ip.to_canonical()));
    let mut flows = FLOWS.lock();
    if flows.contains(&flow) {
        return;
    }
    if flows.len() >= MAX_FLOWS {
        flows.pop_front();
    }
    flows.push_back(flow);
}

/// Host routes somebody else holds (`routed`), compared with what the VPN
/// clients connected to: each match is that VPN's server. `name` gives the
/// name an address was answered for (a fake address stands for one;
/// `is_fake` says so). Returns the addresses found for the first time.
pub fn learn(
    routed: impl IntoIterator<Item = IpAddr>,
    name: impl Fn(IpAddr) -> Option<String>,
    is_fake: impl Fn(IpAddr) -> bool,
) -> Vec<IpAddr> {
    let flows: Vec<_> = FLOWS.lock().iter().cloned().collect();
    if flows.is_empty() {
        return Vec::new();
    }
    let mut found = Vec::new();
    for ip in routed {
        let named = name(ip).map(|n| normal(&n)).unwrap_or_default();
        let Some((host, _)) = flows
            .iter()
            .find(|(h, to)| *to == Some(ip) || !named.is_empty() && *h == named)
        else {
            continue;
        };
        let host = if host.is_empty() { &named } else { host };
        let real = (!is_fake(ip)).then_some(ip);
        if host.is_empty() && real.is_none() {
            continue;
        }
        let known = with(|l| {
            l.iter().any(|g| {
                (host.is_empty() || g.host == *host) && real.is_none_or(|r| g.ips.contains(&r))
            })
        });
        if !known {
            remember(host, real);
            found.push(ip);
        }
    }
    found
}

/// A VPN server's name is about to be answered with `ip`: it is kept
/// outside the TUN first. Blocks (routing table).
pub fn answered(host: &str, ip: IpAddr) {
    if is_learned(host) {
        remember(&normal(host), Some(ip));
    }
    let keep = KEEP_OUT.read().as_ref().map(|(_, k)| Arc::clone(k));
    if let Some(keep) = keep {
        keep(&[ip]);
    }
}

/// Gives the running TUN's way back when dropped, unless a newer TUN has
/// set its own.
#[derive(Debug)]
pub struct KeepOutGuard(u64);

impl Drop for KeepOutGuard {
    fn drop(&mut self) {
        let mut slot = KEEP_OUT.write();
        if slot.as_ref().is_some_and(|(id, _)| *id == self.0) {
            *slot = None;
        }
    }
}

pub fn install_keep_out(keep: impl Fn(&[IpAddr]) + Send + Sync + 'static) -> KeepOutGuard {
    let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    *KEEP_OUT.write() = Some((id, Arc::new(keep)));
    KeepOutGuard(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn a_server_is_remembered_once_with_its_latest_address() {
        let one = remembered(&[], "vpn.corp.example", Some(ip("203.0.113.9"))).unwrap();
        assert!(remembered(&one, "vpn.corp.example", Some(ip("203.0.113.9"))).is_none());
        assert!(remembered(&one, "", Some(ip("203.0.113.9"))).is_none());
        let moved = remembered(&one, "vpn.corp.example", Some(ip("203.0.113.10"))).unwrap();
        assert_eq!(moved.len(), 1);
        assert_eq!(moved[0].ips, [ip("203.0.113.10"), ip("203.0.113.9")]);
        // An address known alone takes its name when that is seen.
        let bare = remembered(&[], "", Some(ip("198.51.100.1"))).unwrap();
        let named = remembered(&bare, "gw.example", Some(ip("198.51.100.1"))).unwrap();
        assert_eq!(named.len(), 1);
        assert_eq!(named[0].host, "gw.example");
        let mut list = Vec::new();
        for i in 0..20 {
            list = remembered(&list, &format!("v{i}.example"), None).unwrap();
        }
        assert_eq!(list.len(), MAX_GATEWAYS);
        assert_eq!(list[0].host, "v19.example");
    }

    /// One test: the lists are process-wide.
    #[test]
    fn only_a_client_destination_with_a_host_route_is_a_server() {
        *GATEWAYS.write() = Some(Vec::new());
        crate::set_home_dir(std::env::temp_dir().join(format!("vpn-gw-{}", std::process::id())));
        let fake = ip("198.18.0.7");
        let names = |a: IpAddr| (a == fake).then(|| "VPN.corp.example.".to_owned());
        let is_fake = |a: IpAddr| a == fake;
        // Nobody connected yet: a host route says nothing.
        assert!(learn([ip("203.0.113.9")], names, is_fake).is_empty());
        note_client_flow("vpn.corp.example", None);
        note_client_flow("", Some(ip("203.0.113.9")));
        note_client_flow("ocsp.example", Some(ip("192.0.2.1")));
        // The fake address stands for the name; its real one comes later.
        assert_eq!(learn([fake], names, is_fake), [fake]);
        assert!(is_learned("vpn.CORP.example."));
        assert!(learned_ips().is_empty());
        assert!(learn([fake], names, is_fake).is_empty());
        assert_eq!(
            learn([ip("203.0.113.9"), ip("10.0.0.1")], names, is_fake),
            [ip("203.0.113.9")]
        );
        assert!(!is_learned("ocsp.example"));

        // Its name answered: outside the TUN first, and kept.
        let kept = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&kept);
        let guard = install_keep_out(move |ips| seen.lock().extend_from_slice(ips));
        answered("vpn.corp.example", ip("203.0.113.20"));
        assert_eq!(*kept.lock(), [ip("203.0.113.20")]);
        assert_eq!(learned_ips(), [ip("203.0.113.20"), ip("203.0.113.9")]);
        drop(guard);
        answered("vpn.corp.example", ip("203.0.113.20"));
        assert_eq!(kept.lock().len(), 1);
    }
}
