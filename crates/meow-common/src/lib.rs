//! Core traits and types for the meow-rs proxy kernel.
//!
//! This is the workspace contract crate: [`ProxyAdapter`], [`Rule`],
//! [`Metadata`], connection types, and shared error values used by every
//! other meow crate.

/// Largest `u64` seconds value a config field may carry into
/// `Duration::from_secs` + `Instant`/`tokio`-timer arithmetic. Beyond a few
/// hundred years `Instant + Duration` overflows and panics, and the release
/// profile's `panic = "abort"` turns that into a process crash — provider or
/// subscription-controlled interval/timeout fields must never reach it
/// (issue #648). Ten years is far beyond any meaningful value while staying
/// representable on every supported platform.
pub const MAX_DURATION_SECS: u64 = 10 * 365 * 24 * 60 * 60;

pub mod adapter;
pub mod adapter_type;
pub mod atomic;
pub mod auth;
pub mod backoff;
pub mod conn;
pub mod dial;
pub mod dns_mode;
// Shared std-only OS boundary; meow-manager remains independently buildable
// when embedded in the desktop tray, like its shared data-directory module.
#[path = "../../meow-manager/src/dns_cache.rs"]
pub mod dns_cache;
pub mod error;
pub mod fs_util;
pub mod home_dir;
pub mod host_addrs;
pub mod iface_counters;
pub mod memory;
pub mod metadata;
pub mod network;
pub mod outbound_balance;
pub mod outbound_iface;
pub mod process_lookup;
pub mod public_only;
// Android: the host app tells which app owns a VPN connection.
#[cfg(any(target_os = "android", test))]
pub mod app_owner;
pub mod replay_window;
pub mod route_table;
pub mod rule;
pub mod sniffer;
pub mod socket_protect;
pub mod tunnel_mode;
pub mod vpn_gateway;
#[cfg(any(target_os = "windows", test))]
pub mod windows_dns;

pub use adapter::{
    reset_sessions_reachable, DelayHistory, ProviderSlot, Proxy, ProxyAdapter, ProxyHealth,
    ProxySelection, ProxyState,
};
pub use adapter_type::{AdapterType, ConnType};
pub use auth::{AuthConfig, Credentials};
pub use backoff::ErrorBackoff;
pub use conn::{ProxyConn, ProxyPacketConn, UdpPacket};
pub use dial::{with_dial_timeout, DIAL_TIMEOUT};
pub use dns_mode::DnsMode;
pub use error::{MeowError, Result};
pub use fs_util::{sweep_scratch_siblings, SCRATCH_STALE_AGE};
pub use home_dir::{meow_home_dir, resolved_home_dir, set_home_dir, xdg_home_dir};
pub use metadata::{metadata_ip_literal, AddrDisplay, Metadata};
pub use network::Network;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub use outbound_iface::{apply_outbound_interface, apply_outbound_interface_for};
pub use outbound_iface::{bind_udp_on, connect_tcp_on};
pub use outbound_iface::{
    install_outbound_interface, outbound_interface, set_rebind_hook, OutboundIfaceGuard,
};
pub use process_lookup::{
    disable_socket_table_cache, find_process, find_process_async, note_tun_flow, running_programs,
    ProcessInfo,
};
pub use replay_window::ReplayWindow;

pub use rule::{Rule, RuleMatchHelper, RuleType, TargetCheck, TargetProbe};
pub use sniffer::SnifferConfig;
pub use socket_protect::{
    bind_udp, bind_udp_to, connect_tcp, connect_tcp_host, resolve_host, resolve_host_all,
};
// Host-resolver hook is cross-platform (iOS installs it without a protector).
pub use socket_protect::{clear_host_resolver, host_resolver, set_host_resolver, HostResolver};
// Socket protector is Android-only (raw-fd `VpnService.protect`).
#[cfg(target_os = "android")]
pub use socket_protect::{
    clear_socket_protector, set_socket_protector, socket_protector, SocketProtector,
};
pub use tunnel_mode::TunnelMode;

pub mod health_check;
pub use health_check::HealthCheckSpec;

/// The TUN inbound's name (`Metadata::in_name` of everything that came in
/// through the TUN), so `IN-NAME,meow-tun` tells it from the local ports.
/// PaoPao's generated config relies on it (meow-paopao `own_app_rule`).
pub const TUN_INBOUND_NAME: &str = "meow-tun";
