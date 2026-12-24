//! The TUN adapter, made once and kept for the life of the core.
//!
//! Creating an adapter is the slow and fragile part of turning TUN on (a
//! driver on Windows, name and address conflicts, retries). Turning it off
//! therefore takes back only what makes traffic enter it — its routes, the
//! DNS capture, the outbound binding — and leaves the adapter itself in a
//! process-wide slot, from which the next listener with the same name,
//! addresses and MTU takes it. With [`prepare`] it is there before the first
//! switch-on too.
//!
//! An idle adapter carries nothing: no route but its own /30 leads to it. On
//! Windows it is also disconnected while idle, or broadcasts (the discovery
//! of games, printers, TVs) could be sent into it instead of the LAN: an
//! adapter this fast has the lowest automatic metric.
//!
//! An adapter whose listener failed is destroyed as before, so a broken one
//! is never handed on. A platform's own device (`file-descriptor`) is never
//! kept.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use parking_lot::Mutex;

/// What must be equal for an adapter to serve another listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Key {
    pub device: Option<String>,
    pub mtu: u16,
    pub inet4: ipnet::Ipv4Net,
    pub inet6: Option<ipnet::Ipv6Net>,
}

/// One idle `T`, kept until it is asked for.
pub(super) struct Standby<T> {
    slot: Mutex<Slot<T>>,
    /// Puts one out of use; `false`: it cannot be kept.
    rest: fn(&T) -> bool,
}

struct Slot<T> {
    idle: Option<(Key, T)>,
    closed: bool,
}

impl<T> Standby<T> {
    pub const fn new(rest: fn(&T) -> bool) -> Self {
        Self {
            slot: Mutex::new(Slot {
                idle: None,
                closed: false,
            }),
            rest,
        }
    }

    /// Keeps `value`; an older idle one, and any after [`Self::close`], is
    /// dropped.
    pub fn keep(&self, key: Key, value: T) {
        let rests = (self.rest)(&value);
        let dropped = {
            let mut slot = self.slot.lock();
            if slot.closed || !rests {
                Some((key, value))
            } else {
                slot.idle.replace((key, value))
            }
        };
        drop(dropped);
    }

    /// The idle one: `Ok` when it fits `key`, else `Err` with it, for the
    /// caller to destroy before making its own.
    pub fn take(&self, key: &Key) -> Option<Result<T, T>> {
        let (had, value) = self.slot.lock().idle.take()?;
        Some(if had == *key { Ok(value) } else { Err(value) })
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn has_idle(&self) -> bool {
        self.slot.lock().idle.is_some()
    }

    /// The process ends: destroys the idle one and keeps none from now on.
    pub fn close(&self) {
        let idle = {
            let mut slot = self.slot.lock();
            slot.closed = true;
            slot.idle.take()
        };
        drop(idle);
    }
}

/// `T` in use. Dropped, it goes to `standby` when the listener ran and did
/// not fail ([`Self::reusable`]), else it is destroyed.
pub(super) struct Held<T: 'static> {
    value: Option<(Key, T)>,
    reusable: Arc<AtomicBool>,
    standby: &'static Standby<T>,
}

impl<T> Held<T> {
    pub fn new(key: Key, value: T, standby: &'static Standby<T>) -> Self {
        Self {
            value: Some((key, value)),
            reusable: Arc::new(AtomicBool::new(false)),
            standby,
        }
    }

    /// Set once the listener is up, cleared when it fails.
    pub fn reusable(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.reusable)
    }
}

impl<T> std::ops::Deref for Held<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.value.as_ref().expect("held until dropped").1
    }
}

impl<T> Drop for Held<T> {
    fn drop(&mut self) {
        if let Some((key, value)) = self.value.take() {
            if self.reusable.load(Ordering::Acquire) {
                self.standby.keep(key, value);
            }
        }
    }
}

/// An adapter and the mark that it is ours: while it exists, idle too, the
/// route snapshot must not take it for another VPN.
pub(super) struct Adapter {
    pub device: tun_rs::AsyncDevice,
    pub name: String,
    /// The address it got (a retry may have moved on from the configured
    /// one).
    pub addr: std::net::Ipv4Addr,
    #[allow(dead_code, reason = "held for its Drop")]
    pub own_tun: meow_common::route_table::OwnTunGuard,
}

impl Adapter {
    pub fn new(device: tun_rs::AsyncDevice, name: String, addr: std::net::Ipv4Addr) -> Self {
        let own_tun = meow_common::route_table::register_own_tun(&name);
        Self {
            device,
            name,
            addr,
            own_tun,
        }
    }
}

pub(super) static STANDBY: Standby<Adapter> = Standby::new(|adapter| {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    if let Ok(index) = adapter.device.if_index() {
        let own = adapter
            .device
            .addresses()
            .unwrap_or_else(|_| vec![adapter.addr.into()]);
        super::vpn_bypass::sweep(index, &own);
    }
    // See the module docs; the other systems need nothing.
    #[cfg(windows)]
    if let Err(e) = adapter.device.enabled(false) {
        tracing::warn!("TUN device '{}' is not kept: {e}", adapter.name);
        return false;
    }
    let _ = adapter;
    true
});

/// Destroys the idle adapter and keeps none any more. Called as the core
/// ends: a Windows adapter is only removed by closing it.
pub fn close_standby() {
    STANDBY.close();
    #[cfg(target_os = "linux")]
    super::vpn_bypass::pins::close();
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(super) use desktop::acquire;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub use desktop::prepare;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod desktop {
    use std::io;
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use tracing::{debug, info, warn};

    use super::{Adapter, Held, Key, STANDBY};
    use crate::tun::{device_name_for_attempt, TunListenerConfig};

    /// One at a time: a listener that starts while [`prepare`] is still
    /// making the adapter waits for that one instead of making a second.
    static MAKING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// Adapters handed to listeners so far.
    static HANDED_OUT: AtomicUsize = AtomicUsize::new(0);

    impl Key {
        fn of(cfg: &TunListenerConfig) -> Self {
            Self {
                device: cfg.device.clone(),
                mtu: cfg.mtu,
                inet4: cfg.inet4_address,
                inet6: cfg.inet6_address,
            }
        }
    }

    /// The kept adapter when it fits and still works, else a new one.
    pub(in crate::tun) async fn acquire(cfg: &TunListenerConfig) -> io::Result<Held<Adapter>> {
        let _making = MAKING.lock().await;
        HANDED_OUT.fetch_add(1, Ordering::Relaxed);
        let key = Key::of(cfg);
        if let Some(kept) = STANDBY.take(&key) {
            let v6 = cfg.inet6_address.map(|n| IpAddr::V6(n.addr()));
            match kept {
                Ok(adapter) => match wake(adapter, v6).await {
                    Ok(adapter) => {
                        info!("TUN device '{}' taken up again", adapter.name);
                        return Ok(Held::new(key, adapter, &STANDBY));
                    }
                    Err(e) => {
                        warn!("the kept TUN device is no longer usable, making a new one: {e}")
                    }
                },
                Err(other) => {
                    debug!("the kept TUN device '{}' has other settings", other.name);
                    // Closing one blocks on Windows.
                    let _ = tokio::task::spawn_blocking(move || drop(other)).await;
                }
            }
        }
        let adapter = create(cfg).await?;
        Ok(Held::new(key, adapter, &STANDBY))
    }

    /// Makes the adapter ahead of the first switch-on, unless a listener has
    /// one already. Needs the same rights as TUN itself.
    pub async fn prepare(cfg: &TunListenerConfig) -> io::Result<()> {
        let _making = MAKING.lock().await;
        if HANDED_OUT.load(Ordering::Relaxed) > 0 || STANDBY.has_idle() {
            return Ok(());
        }
        let adapter = create(cfg).await?;
        STANDBY.keep(Key::of(cfg), adapter);
        Ok(())
    }

    /// Checks that the adapter is still what it was — somebody may have
    /// removed it or its addresses — and empties its queue: what was sent
    /// into it while idle must not reach the new stack.
    async fn wake(adapter: Adapter, v6: Option<IpAddr>) -> io::Result<Adapter> {
        let mut addresses = vec![IpAddr::V4(adapter.addr)];
        addresses.extend(v6);
        let adapter = tokio::task::spawn_blocking(move || {
            let index = adapter.device.if_index()?;
            if index == 0 {
                return Err(io::Error::other("it was removed"));
            }
            adapter.device.enabled(true)?;
            #[cfg(windows)]
            meow_common::outbound_iface::wait_preferred_addresses(index, &addresses)?;
            #[cfg(not(windows))]
            {
                let has = adapter.device.addresses()?;
                if let Some(gone) = addresses.iter().find(|a| !has.contains(a)) {
                    return Err(io::Error::other(format!("it lost its address {gone}")));
                }
            }
            Ok(adapter)
        })
        .await
        .map_err(io::Error::other)??;
        let mut buf = vec![0u8; 65535];
        // Windows: the read left open when it was disabled ends with an
        // error, which belongs to the past as well.
        #[cfg(windows)]
        for _ in 0..1024 {
            if tokio::time::timeout(Duration::from_millis(20), adapter.device.recv(&mut buf))
                .await
                .is_err()
            {
                break;
            }
        }
        #[cfg(not(windows))]
        loop {
            match adapter.device.try_recv(&mut buf) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
        Ok(adapter)
    }

    /// Tries up to 5 device names and addresses in case the previous
    /// instance left a stale adapter that hasn't been cleaned up yet (common
    /// on Windows after an unclean shutdown). After the first retry fails,
    /// the address rotates too, to work around address conflicts.
    ///
    /// Each attempt runs on a blocking thread; the caller's
    /// `TUN_STARTUP_TIMEOUT` guards the overall time spent here.
    async fn create(cfg: &TunListenerConfig) -> io::Result<Adapter> {
        const MAX_TUN_RETRIES: u32 = 5;
        // The point of retrying is to outlast an asynchronously closing
        // stale adapter — back-to-back attempts would race ahead of the
        // cleanup they exist to wait for (issue #641).
        const TUN_CREATE_RETRY_DELAY: Duration = Duration::from_millis(500);

        // Windows: sidecar wintun.dll next to the exe / in cwd, else extract
        // the official DLL embedded in this binary. Fail before the retry
        // loop so a missing library is not a generic device-create error.
        #[cfg(target_os = "windows")]
        let wintun_file = {
            let path = crate::tun::wintun::resolve_wintun_dll()?;
            info!("using Wintun library {}", path.display());
            path.to_string_lossy().into_owned()
        };

        let t0 = Instant::now();
        let base_addr = cfg.inet4_address.addr();
        let prefix = cfg.inet4_address.prefix_len();
        let mut last_err = String::new();
        for attempt in 0..MAX_TUN_RETRIES {
            if attempt > 0 {
                tokio::time::sleep(TUN_CREATE_RETRY_DELAY).await;
            }
            let name = device_name_for_attempt(cfg.device.as_deref(), attempt);
            // Each /30 subnet spans 4 addresses, so we step by 4.
            let addr = if attempt >= 2 {
                std::net::Ipv4Addr::from(u32::from(base_addr).wrapping_add((attempt - 1) * 4))
            } else {
                base_addr
            };
            let mtu = cfg.mtu;
            let inet6 = cfg.inet6_address;
            let name_for_closure = name.clone();
            #[cfg(target_os = "windows")]
            let wintun_file = wintun_file.clone();
            let display_name = name.as_deref().unwrap_or("<platform default>");
            info!(
                "creating TUN device '{display_name}' with {addr}/{prefix} \
                 (attempt {}/{MAX_TUN_RETRIES})...",
                attempt + 1,
            );
            let made = tokio::task::spawn_blocking(move || {
                let mut builder = tun_rs::DeviceBuilder::new()
                    .mtu(mtu)
                    .ipv4(addr, prefix, None);
                if let Some(v6) = inet6 {
                    builder = builder.ipv6(v6.addr(), v6.prefix_len());
                }
                if let Some(n) = &name_for_closure {
                    builder = builder.name(n);
                }
                // Pin the Wintun DLL we resolved above so tun-rs does not
                // walk the process DLL search path.
                #[cfg(target_os = "windows")]
                {
                    builder = builder.wintun_file(wintun_file).wintun_log(true);
                }
                let device = builder.build_async()?;
                #[cfg(target_os = "windows")]
                {
                    let mut addresses = vec![IpAddr::V4(addr)];
                    addresses.extend(inet6.map(|v6| IpAddr::V6(v6.addr())));
                    meow_common::outbound_iface::wait_preferred_addresses(
                        device.if_index()?,
                        &addresses,
                    )?;
                }
                Ok::<_, io::Error>(device)
            })
            .await;
            match made {
                Ok(Ok(device)) => {
                    let name = device.name().unwrap_or_else(|_| name.unwrap_or_default());
                    info!(
                        "TUN device '{name}' created in {:.0}ms",
                        t0.elapsed().as_secs_f64() * 1000.0
                    );
                    return Ok(Adapter::new(device, name, addr));
                }
                Ok(Err(e)) => {
                    // Missing rights do not come with waiting.
                    if cfg!(unix) && e.kind() == io::ErrorKind::PermissionDenied {
                        return Err(io::Error::new(
                            e.kind(),
                            format!("failed to create TUN device: {e}"),
                        ));
                    }
                    warn!("failed to create TUN device '{display_name}': {e}");
                    last_err = e.to_string();
                }
                Err(e) => {
                    warn!("creating TUN device '{display_name}' panicked: {e}");
                    last_err = e.to_string();
                }
            }
        }
        Err(io::Error::other(format!(
            "failed to create TUN device after {MAX_TUN_RETRIES} attempts: {last_err}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(mtu: u16) -> Key {
        Key {
            device: None,
            mtu,
            inet4: "172.19.0.1/30".parse().unwrap(),
            inet6: None,
        }
    }

    struct Probe(Arc<Mutex<Vec<&'static str>>>, &'static str);
    impl Drop for Probe {
        fn drop(&mut self) {
            self.0.lock().push(self.1);
        }
    }

    #[test]
    fn an_adapter_is_made_once_and_taken_again() {
        static KEPT: Standby<Probe> = Standby::new(|_| true);
        let gone = Arc::new(Mutex::new(Vec::new()));
        for _ in 0..3 {
            let probe = match KEPT.take(&key(1500)) {
                Some(Ok(p)) => p,
                _ => Probe(Arc::clone(&gone), "adapter"),
            };
            let held = Held::new(key(1500), probe, &KEPT);
            held.reusable().store(true, Ordering::Release);
        }
        assert!(gone.lock().is_empty(), "off never destroys it");
        // Other settings: not handed out, the caller destroys it.
        assert!(matches!(KEPT.take(&key(9000)), Some(Err(_))));
        assert_eq!(*gone.lock(), ["adapter"]);
        assert!(KEPT.take(&key(1500)).is_none());
    }

    #[test]
    fn a_failed_listener_destroys_its_adapter() {
        static KEPT: Standby<Probe> = Standby::new(|_| true);
        let gone = Arc::new(Mutex::new(Vec::new()));
        // Never got ready.
        drop(Held::new(
            key(1500),
            Probe(Arc::clone(&gone), "setup"),
            &KEPT,
        ));
        // Ran, then broke.
        let held = Held::new(key(1500), Probe(Arc::clone(&gone), "pump"), &KEPT);
        held.reusable().store(true, Ordering::Release);
        held.reusable().store(false, Ordering::Release);
        drop(held);
        assert_eq!(*gone.lock(), ["setup", "pump"]);
        assert!(!KEPT.has_idle());
    }

    #[test]
    fn nothing_is_kept_once_the_core_ends() {
        static KEPT: Standby<Probe> = Standby::new(|_| true);
        let gone = Arc::new(Mutex::new(Vec::new()));
        KEPT.keep(key(1500), Probe(Arc::clone(&gone), "idle"));
        KEPT.close();
        assert_eq!(*gone.lock(), ["idle"]);
        // The running listener goes down with the runtime, after that.
        let held = Held::new(key(1500), Probe(Arc::clone(&gone), "running"), &KEPT);
        held.reusable().store(true, Ordering::Release);
        drop(held);
        assert_eq!(*gone.lock(), ["idle", "running"]);
    }
}
