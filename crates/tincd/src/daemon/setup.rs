//! Daemon boot path: device open, listener bind, event-loop wiring,
//! and the giant `Daemon` struct literal. Everything here runs once.
//! `SetupError` lives in the parent so `settings.rs` and this file
//! both reach it via `super::` without a sibling cycle.

use crate::node_id::NodeId6;
use nix::sys::signal::{SigHandler, Signal, signal};
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::os::fd::AsFd;
#[cfg(unix)]
use std::os::fd::{FromRawFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::io::RawFd;
use std::path::Path;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use super::gossip::GraphDirty;
use crate::event::{EventLoop, Io, SelfPipe, TimerHandle, Timers};
use crate::graph::Graph;
use slotmap::SlotMap;
use tinc_conf::HostDirs;
use tinc_crypto::sign::SigningKey;
use tinc_device::{Device, DeviceArena, GroBucket};
use tinc_proto::Subnet;

use crate::clock;
use crate::compress;
use crate::control::{ControlSocket, generate_cookie, write_pidfile};
use crate::dispatch::{ConnOptions, myself_options_from_config};
#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
use crate::egress::Portable;
use crate::egress::UdpEgress;
use crate::icmp;
use crate::inthash::IntHashMap;
use crate::invitation_serve;
use crate::keys::{PrivKeyError, read_ecdsa_private_key};
use crate::listen::{
    AddrFamily, Listener, MAXSOCKETS, SockOpts, Tarpit, open_listener_pair, open_listeners,
    pidfile_addr,
};
use crate::mac_lease;
use crate::node_id::NodeId6Table;
use crate::seen::SeenRequests;
use crate::shard::runtime::{ShardRuntime, resolve as resolve_shards};
use crate::subnet_tree::SubnetTree;

use super::DataPlane;
use super::dns_forward::DnsForward;
use super::dormant::Doorbells;
use super::intervals::HOUSEKEEP_SWEEP;
use super::intervals::PERIODIC_TICK;
use super::ondemand::OnDemand;
use super::settings::{
    DaemonSettings, RoutingMode, load_settings, parse_bind_addr, parse_connect_to_from_config,
    parse_subnets_from_config,
};
use super::{Daemon, IoWhat, ListenerSlot, SetupError, SignalWhat, TimerWhat, net};
use crate::bgresolve::DnsWorker;
use crate::control::BindError;
use crate::daemon::Bound;
use crate::dns::{self, DnsConfig};
use crate::egress::TxBatch;
#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::egress::linux::Fast;
#[cfg(target_os = "macos")]
use crate::egress::macos::Fast;
use crate::keys;
use crate::listen;
use crate::outgoing::OutOrigin;
use crate::portmap::Portmapper;
use crate::portmap::UpnpMode;
use crate::scriptworker::ScriptWorker;
use crate::sd_notify;
use crate::shard::TxSnapshot;
#[cfg(target_os = "linux")]
use crate::shard::runtime;
use crate::tunnel::MTU;
use std::env;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::sync::Arc;

/// For each `BindToAddress` then each `ListenAddress` line, resolve and open
/// listener pairs; with neither, fall back to the wildcard `open_listeners`.
/// The first listener's ephemeral port (with `Port=0`) is reused by the rest so
/// one port is advertised. `BindToAddress` listeners double as outgoing source
/// addresses; `ListenAddress` ones don't.
fn build_listeners(
    config: &tinc_conf::Config,
    port: u16,
    family: AddrFamily,
    opts: &SockOpts,
) -> Vec<Listener> {
    let mut listeners: Vec<Listener> = Vec::new();
    // None until the first successful bind.
    let mut reuse_port: Option<u16> = if port == 0 { None } else { Some(port) };
    let mut cfgs = 0usize;
    // Dedup tracks the requested (pre-bind) addrs, not `l.local`
    // (that's post-bind with ephemeral filled in).
    let mut requested: Vec<SocketAddr> = Vec::new();

    let mut try_addr = |addr: SocketAddr, bindto: bool| {
        if requested.contains(&addr) {
            return;
        }
        requested.push(addr);
        if listeners.len() >= MAXSOCKETS {
            log::error!(target: "tincd::net", "Too many listening sockets");
            return;
        }
        if let Some(l) = open_listener_pair(addr, opts, reuse_port, bindto) {
            // First successful bind seeds the reuse port (only
            // meaningful when Port=0).
            if reuse_port.is_none() {
                reuse_port = Some(l.local.port());
            }
            listeners.push(l);
        }
    };

    for (key, bindto) in [("BindToAddress", true), ("ListenAddress", false)] {
        for e in config.lookup(key) {
            cfgs += 1;
            let s = e.get_str();
            let (host, p) = parse_bind_addr(s, port);
            // Synthesize wildcard addrs directly; skips the resolver.
            if host == "*" {
                if family.try_v4() {
                    try_addr((Ipv4Addr::UNSPECIFIED, p).into(), bindto);
                }
                if family.try_v6() {
                    try_addr((Ipv6Addr::UNSPECIFIED, p).into(), bindto);
                }
                continue;
            }
            // A hostname may resolve to multiple addrs (v4+v6); bind
            // each. to_socket_addrs doesn't take a family hint, so
            // filter post-resolve.
            match (host, p).to_socket_addrs() {
                Ok(iter) => {
                    for addr in iter {
                        let ok = match family {
                            AddrFamily::Any => true,
                            AddrFamily::Ipv4 => addr.is_ipv4(),
                            AddrFamily::Ipv6 => addr.is_ipv6(),
                        };
                        if ok {
                            try_addr(addr, bindto);
                        }
                    }
                }
                Err(e) => {
                    // Lenient: skip this entry, try the rest. If all
                    // fail, the empty-listeners check below catches it.
                    log::error!(target: "tincd::net",
                                "{key} = {s}: {e}");
                }
            }
        }
    }

    // No config → wildcard default.
    if cfgs == 0 {
        return open_listeners(port, family, opts);
    }

    listeners
}

/// `Name = $FOO` reads env var `FOO`. `Name = $HOST` falls back to
/// `gethostname(2)`. Thin wrapper over the shared implementation in
/// `tinc_conf::name` so the daemon and `tinc` CLI agree on the result
/// (previously they didn't — the CLI kept the domain part, the daemon
/// truncated at `.`, and exchanged host files mismatched).
fn expand_name(name: &str) -> Result<String, String> {
    tinc_conf::name::expand_name(
        name,
        |k| env::var(k).ok(),
        || {
            nix::unistd::gethostname()
                .map(|h| h.to_string_lossy().into_owned())
                .map_err(|e| format!("gethostname failed: {e}"))
        },
    )
}

/// `setup()`: pure config→Device, no daemon state.
/// Extra TUN queue fds for the shard workers (empty unless
/// `shards > 1` on a Linux multi-queue TUN).
type ShardTuns = Vec<Box<dyn Device + Send>>;

/// The clone device a kernel TUN/TAP is opened through (`Device`, else
/// `/dev/net/tun`). `None` for device types that open nothing by path at
/// runtime.
pub(super) fn device_node(config: &tinc_conf::Config) -> Option<PathBuf> {
    if !cfg!(any(target_os = "linux", target_os = "android")) {
        return None;
    }
    let ty = config
        .lookup("DeviceType")
        .next()?
        .get_str()
        .to_ascii_lowercase();
    matches!(ty.as_str(), "tun" | "tap").then(|| {
        config.lookup("Device").next().map_or_else(
            || PathBuf::from("/dev/net/tun"),
            |e| PathBuf::from(e.get_str()),
        )
    })
}

#[cfg_attr(
    not(any(target_os = "linux", target_os = "android")),
    expect(unused_variables)
)]
fn open_device(
    config: &tinc_conf::Config,
    shards: usize,
    shards_explicit: bool,
) -> Result<(Box<dyn Device>, ShardTuns), SetupError> {
    let device_type = config
        .lookup("DeviceType")
        .next()
        .map(|e| e.get_str().to_ascii_lowercase());
    let device: Box<dyn Device> = match device_type.as_deref() {
        None => {
            // Default is `dummy` so the integration-test suite (and
            // `tinc fsck`/CI dry-runs) can boot the daemon unprivileged
            // without `/dev/net/tun`. But a fresh `tinc init` + `tincd`
            // then "works" with peers connected and zero packets
            // flowing, which is a baffling failure mode — so shout
            // about it. `warn!` lands in the default log output; users
            // following the quickstart will see it.
            log::warn!(target: "tincd",
                       "DeviceType not set; using dummy device — NO packets will flow. \
                        Set `DeviceType = tun` (or tap) in tinc.conf for a real tunnel.");
            Box::new(tinc_device::Dummy)
        }
        Some("dummy") => Box::new(tinc_device::Dummy),
        #[cfg(unix)]
        Some("fd") => {
            // `Device` = fd number, or socket path (`@` =
            // abstract) for SCM_RIGHTS handover.
            let dev_str = config
                .lookup("Device")
                .next()
                .map(tinc_conf::Entry::get_str)
                .ok_or_else(|| {
                    SetupError::Config("DeviceType=fd requires Device = <fd or socket path>".into())
                })?;
            let tun = if let Ok(raw) = dev_str.parse::<RawFd>() {
                if raw < 0 {
                    return Err(SetupError::Config(format!(
                        "Device = {raw}: inherited fd is negative"
                    )));
                }
                // SAFETY: the parent dup2'd an open tun fd to this
                // number before exec. Wrapping now means later `?`
                // closes it instead of leaking the bare int.
                #[expect(unsafe_code)]
                let fd = unsafe { OwnedFd::from_raw_fd(raw) };
                tinc_device::FdTun::open(tinc_device::FdSource::Inherited(fd))
                    .map_err(|e| SetupError::io(format!("open inherited device fd {raw}"), e))?
            } else {
                tinc_device::FdTun::open(tinc_device::FdSource::UnixSocket(PathBuf::from(dev_str)))
                    .map_err(|e| SetupError::io(format!("receive device fd from {dev_str}"), e))?
            };
            Box::new(tun)
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        Some("tun") => {
            let node = device_node(config).unwrap_or_default();
            // Real kernel TUN via `/dev/net/tun` + TUNSETIFF; needs `CAP_NET_ADMIN` (the
            // netns harness grants it in a userns via bwrap). `Interface = NAME` attaches
            // to a precreated persistent device, which the netns test then moves into a
            // child netns (the fd binding survives); unset lets the kernel pick.
            let cfg = tinc_device::DeviceConfig {
                device: Some(node.display().to_string()),
                iface: config
                    .lookup("Interface")
                    .next()
                    .map(|e| e.get_str().to_owned()),
                ..Default::default()
            };
            if shards > 1 {
                // A precreated persistent single-queue TUN rejects
                // IFF_MULTI_QUEUE with EINVAL; auto mode falls back.
                match tinc_device::Tun::open_mq(&cfg, shards) {
                    Ok(mut queues) => {
                        let main = queues.remove(0);
                        let workers = queues
                            .into_iter()
                            .map(|t| Box::new(t) as Box<dyn Device + Send>)
                            .collect();
                        return Ok((Box::new(main), workers));
                    }
                    Err(e) if !shards_explicit => {
                        log::info!(target: "tincd",
                            "multi-queue TUN unavailable ({e}); running single-threaded");
                    }
                    Err(e) => {
                        return Err(SetupError::io("open multi-queue TUN device", e));
                    }
                }
            }
            let tun = tinc_device::Tun::open(&cfg)
                .map_err(|e| SetupError::io(format!("open TUN device {}", node.display()), e))?;
            Box::new(tun)
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        Some("tap") => {
            // TODO: auto-derive tap when Mode != router and
            // DeviceType is unset. We only handle the explicit
            // form here; the cross-impl test sets it explicitly.
            let node = device_node(config).unwrap_or_default();
            let cfg = tinc_device::DeviceConfig {
                device: Some(node.display().to_string()),
                iface: config
                    .lookup("Interface")
                    .next()
                    .map(|e| e.get_str().to_owned()),
                mode: tinc_device::Mode::Tap,
            };
            let tun = tinc_device::Tun::open(&cfg)
                .map_err(|e| SetupError::io(format!("open TAP device {}", node.display()), e))?;
            Box::new(tun)
        }
        #[cfg(target_os = "macos")]
        Some("tun" | "utun") => {
            // C tinc's `DeviceType=utun` reads the unit number from
            // `Device` (e.g. `Device=utun10` or `/dev/utun10`); on
            // macOS `Interface` is the user-visible name and may be
            // unrelated (e.g. `tinc.retiolum`). Accept either field
            // for the unit, preferring `Device` to match C behaviour.
            // Unset/unparseable → None → kernel picks the next free
            // utun.
            let parse_utun = |s: &str| {
                s.rsplit_once("utun")
                    .and_then(|(_, n)| n.parse::<u32>().ok())
            };
            let unit = config
                .lookup("Device")
                .next()
                .map(tinc_conf::Entry::get_str)
                .and_then(parse_utun)
                .or_else(|| {
                    config
                        .lookup("Interface")
                        .next()
                        .map(tinc_conf::Entry::get_str)
                        .and_then(parse_utun)
                });
            let tun = tinc_device::BsdTun::open_utun(unit)
                .map_err(|e| SetupError::io("open utun device", e))?;
            Box::new(tun)
        }
        #[cfg(target_os = "macos")]
        Some("tap") => {
            return Err(SetupError::Config(
                "DeviceType=tap is not supported on macOS (no vmnet backend). \
                 Use DeviceType=tun (utun) instead."
                    .into(),
            ));
        }
        Some(other) => {
            return Err(SetupError::Config(format!(
                "DeviceType={other} not supported yet; use dummy or fd"
            )));
        }
    };
    Ok((device, Vec::new()))
}

/// Register each listener pair on the event loop and wrap into
/// `ListenerSlot`s. Factored from `setup()`: consumes the bare
/// `Listener`s and yields the daemon-side slots.
fn register_listeners(
    listeners: Vec<Listener>,
    ev: &mut EventLoop<IoWhat>,
) -> Result<Vec<ListenerSlot>, SetupError> {
    let mut listener_slots = Vec::with_capacity(listeners.len());
    for (i, l) in listeners.into_iter().enumerate() {
        #[expect(clippy::expect_used, reason = "at most MAXSOCKETS listeners")]
        let i = u8::try_from(i).expect("MAXSOCKETS fits u8");
        listener_slots.push(register_listener(i, l, ev)?);
    }
    Ok(listener_slots)
}

/// Register listener `i` on the event loop and wrap it into a `ListenerSlot`.
pub(super) fn register_listener(
    i: u8,
    l: Listener,
    ev: &mut EventLoop<IoWhat>,
) -> Result<ListenerSlot, SetupError> {
    if let Some(tcp) = l.tcp_fd() {
        ev.add(tcp, Io::Read, IoWhat::Tcp(i))
            .map_err(|e| SetupError::io("register TCP listener with event loop", e))?;
    }
    ev.add(l.udp_fd(), Io::Read, IoWhat::Udp(i))
        .map_err(|e| SetupError::io("register UDP listener with event loop", e))?;
    // Linux: dup into `linux::Fast` (UDP_SEGMENT cmsg, one sendmsg per batch;
    // kernel ≥4.18 assumed, ENOPROTOOPT panics with a clear message in
    // `egress/linux.rs`). Elsewhere `Portable`. The listener keeps its fd for
    // `recvmmsg`; the dup shares the file description, so bound addr and TOS carry
    // over.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let egress: Box<dyn UdpEgress> =
        Box::new(Fast::new(&l.udp).map_err(|e| SetupError::io("dup UDP socket for egress", e))?);
    #[cfg(target_os = "macos")]
    let egress: Box<dyn UdpEgress> =
        Box::new(Fast::new(&l.udp).map_err(|e| SetupError::io("dup UDP socket for egress", e))?);
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    let egress: Box<dyn UdpEgress> = Box::new(
        Portable::new(&l.udp).map_err(|e| SetupError::io("dup UDP socket for egress", e))?,
    );
    Ok(ListenerSlot {
        listener: l,
        last_tos: 0,
        egress,
    })
}

/// Parse `DNSAddress`/`DNSSuffix` into `DnsConfig`. Rust-only
/// extension. Off (returns `Ok(None)`) unless both are set.
/// `Alias =` lines from hosts/ files, lowercased. Node names win over
/// aliases. A duplicate alias goes to the first host in sorted order.
/// Merged tinc.conf, `-o` overrides and hosts/NAME, plus the expanded name
/// and the host dirs, which are needed to locate hosts/NAME at all.
pub(super) fn read_daemon_config(
    confbase: &Path,
    cmdline_conf: &tinc_conf::Config,
) -> Result<(tinc_conf::Config, String, HostDirs), SetupError> {
    let mut config =
        tinc_conf::read_server_config(confbase).map_err(|e| SetupError::Config(format!("{e}")))?;
    // `NAME.KEY` entries belong to host configs.
    config.merge(
        cmdline_conf
            .entries()
            .iter()
            .filter(|e| !e.variable.contains('.'))
            .cloned(),
    );
    let name = config
        .lookup("Name")
        .next()
        .map(tinc_conf::Entry::get_str)
        .ok_or_else(|| SetupError::Config("Name for tinc daemon required!".into()))?;
    let name = expand_name(name).map_err(SetupError::Config)?;
    let hosts = HostDirs::from_config(confbase, &config).with_overrides(cmdline_conf);
    let overridden = hosts.overridden();
    if let Some(o) = hosts.overlay()
        && !overridden.is_empty()
    {
        log::warn!(target: "tincd", "{} overrides hosts/ for: {}", o.display(), overridden.join(" "));
    }
    let host = keys::read_host_config(&hosts, &name);
    if host.entries().is_empty() {
        log::warn!(target: "tincd", "hosts/{name} empty or unreadable, using defaults");
    }
    // Per-link settings: as global defaults they break C tinc peers.
    config.merge(
        host.entries()
            .iter()
            .filter(|e| !e.variable.eq_ignore_ascii_case("SPTPSKex"))
            .filter(|e| !e.variable.eq_ignore_ascii_case("SPTPSCipher"))
            .cloned(),
    );
    Ok((config, name, hosts))
}

/// What the DNS stub reads from hosts/: `Alias =` lines (lowercased alias →
/// node) and host-prefix `Subnet =` lines (lowercased node → subnets).
pub(super) type HostNames = (HashMap<String, String>, HashMap<String, Vec<Subnet>>);

pub(super) fn load_host_names(hosts: &HostDirs) -> HostNames {
    let nodes = hosts.names().unwrap_or_default();
    let mut aliases = HashMap::new();
    let mut subnets = HashMap::new();
    for node in &nodes {
        let host = keys::read_host_config(hosts, node);
        let own: Vec<Subnet> = host
            .lookup("Subnet")
            .filter_map(|e| e.get_str().parse().ok())
            .filter(|s| {
                matches!(
                    s,
                    Subnet::V4 { prefix: 32, .. } | Subnet::V6 { prefix: 128, .. }
                )
            })
            .collect();
        if !own.is_empty() {
            subnets.insert(node.to_ascii_lowercase(), own);
        }
        for e in host.lookup("Alias") {
            let alias = e.value.trim_matches('.').to_ascii_lowercase();
            let problem = if !dns::valid_alias(&alias) {
                "invalid"
            } else if nodes.iter().any(|n| n.eq_ignore_ascii_case(&alias)) {
                "shadows a node name"
            } else {
                match aliases.entry(alias) {
                    Entry::Occupied(_) => "already claimed",
                    Entry::Vacant(v) => {
                        v.insert(node.clone());
                        continue;
                    }
                }
            };
            log::warn!(target: "tincd::dns",
                       "hosts/{node}: Alias = {}: {problem}, ignored", e.value);
        }
    }
    (aliases, subnets)
}

fn load_dns_config(
    config: &tinc_conf::Config,
    hosts: &HostDirs,
) -> Result<Option<DnsConfig>, SetupError> {
    let mut a4 = None;
    let mut a6 = None;
    for e in config.lookup("DNSAddress") {
        match e.get_str().parse::<IpAddr>() {
            Ok(IpAddr::V4(v)) => a4 = Some(v),
            Ok(IpAddr::V6(v)) => a6 = Some(v),
            Err(_) => {
                return Err(SetupError::Config(format!(
                    "DNSAddress = {}: not a valid IP address",
                    e.get_str()
                )));
            }
        }
    }
    let suffix = config
        .lookup("DNSSuffix")
        .next()
        .map(|e| e.get_str().trim_matches('.').to_owned());
    match (a4.is_some() || a6.is_some(), suffix) {
        (true, Some(suffix)) => {
            log::info!(target: "tincd::dns",
                       "DNS stub enabled: {} for *.{suffix}",
                       a4.map(|a| a.to_string())
                         .into_iter()
                         .chain(a6.map(|a| a.to_string()))
                         .collect::<Vec<_>>()
                         .join(" + "));
            let (aliases, host_subnets) = load_host_names(hosts);
            if !aliases.is_empty() {
                log::info!(target: "tincd::dns", "{} aliases loaded", aliases.len());
            }
            let mut cfg = DnsConfig {
                dns_addr4: a4,
                dns_addr6: a6,
                suffix,
                aliases,
                forward: Vec::new(),
                hosts: host_subnets,
            };
            let forward: Vec<&str> = config
                .lookup("DNSForward")
                .map(tinc_conf::Entry::get_str)
                .collect();
            cfg.set_forward(&forward).map_err(|bad| {
                SetupError::Config(format!(
                    "DNSForward = {bad}: not an IP[:port] other than DNSAddress"
                ))
            })?;
            Ok(Some(cfg))
        }
        (true, None) => Err(SetupError::Config(
            "DNSAddress set but DNSSuffix missing".into(),
        )),
        (false, Some(_)) => Err(SetupError::Config(
            "DNSSuffix set but DNSAddress missing".into(),
        )),
        (false, None) => Ok(None),
    }
}

/// Register the four daemon-wide timers. Returns the handles in the
/// order `setup()` needs them for the `Daemon` struct literal.
fn register_timers(
    timers: &mut Timers<TimerWhat>,
    settings: &DaemonSettings,
) -> (TimerHandle, TimerHandle, TimerHandle, TimerHandle) {
    let ping = Duration::from_secs(u64::from(settings.pingtimeout));
    let keyexpire = Duration::from_secs(u64::from(settings.keylifetime));
    (
        timers.add_after(TimerWhat::Ping, ping),
        timers.add_after(TimerWhat::AgePastRequests, HOUSEKEEP_SWEEP),
        timers.add_after(TimerWhat::Periodic, PERIODIC_TICK),
        timers.add_after(TimerWhat::KeyExpire, keyexpire),
    )
}

/// Register the signal handlers and the self-pipe read end on `ev`.
/// TERM/QUIT/INT all map to Exit. HUP → Reload, ALRM → Retry.
fn register_signals(
    signals: &mut SelfPipe<SignalWhat>,
    ev: &mut EventLoop<IoWhat>,
) -> Result<(), io::Error> {
    signals.add(
        Signal::SIGTERM as i32,
        SignalWhat::Exit(Signal::SIGTERM as i32),
    )?;
    signals.add(
        Signal::SIGINT as i32,
        SignalWhat::Exit(Signal::SIGINT as i32),
    )?;
    signals.add(
        Signal::SIGQUIT as i32,
        SignalWhat::Exit(Signal::SIGQUIT as i32),
    )?;
    signals.add(Signal::SIGHUP as i32, SignalWhat::Reload)?;
    signals.add(Signal::SIGALRM as i32, SignalWhat::Retry)?;

    // USR1/USR2/WINCH: ignore. tinc 1.0 dumped state on USR1/2; at default
    // disposition a stray `kill -USR1` from an old monitoring script would
    // terminate us. SAFETY: `SigIgn` installs no handler fn, and we are still
    // single-threaded here.
    #[expect(unsafe_code)]
    unsafe {
        let _ = signal(Signal::SIGUSR1, SigHandler::SigIgn);
        let _ = signal(Signal::SIGUSR2, SigHandler::SigIgn);
        let _ = signal(Signal::SIGWINCH, SigHandler::SigIgn);
    }

    // Register the self-pipe read end.
    ev.add(signals.read_fd(), Io::Read, IoWhat::Signal)?;
    Ok(())
}

/// Add the hard-coded multicast/broadcast subnets and any from
/// `BroadcastSubnet=` config. Ownerless → `route_broadcast`. Without
/// these, kernel multicast (mDNS, NDP, DHCP) read from TUN hit
/// Unreachable and we ICMP-bounce our own kernel. Silent breakage —
/// mDNS doesn't surface ICMP. (`Mode = switch` unaffected: `route_mac`
/// floods on miss anyway.)
fn add_broadcast_subnets(subnets: &mut SubnetTree, config: &tinc_conf::Config) {
    for s in [
        "ff:ff:ff:ff:ff:ff",
        "255.255.255.255",
        "224.0.0.0/4",
        "ff00::/8",
    ] {
        #[expect(clippy::expect_used, reason = "static literals")]
        subnets.add_broadcast(s.parse().expect("hard-coded broadcast subnet"));
    }
    for e in config.lookup("BroadcastSubnet") {
        match e.get_str().parse::<Subnet>() {
            Ok(s) => subnets.add_broadcast(s),
            Err(_) => {
                log::error!(target: "tincd",
                            "Invalid BroadcastSubnet = {}", e.get_str());
            }
        }
    }
}

/// Missing key is fatal: legacy RSA is not supported, so there is no
/// fallback. The hint tells the user how to create one.
fn load_private_key(config: &tinc_conf::Config, confbase: &Path) -> Result<SigningKey, SetupError> {
    read_ecdsa_private_key(config, confbase).map_err(|e| {
        let hint = if matches!(e, PrivKeyError::Missing(_)) {
            "\n  (Create a key pair with `tinc generate-ed25519-keys`)"
        } else {
            ""
        };
        SetupError::Config(format!("{e}{hint}"))
    })
}

/// The daemon looks up specific names and never consults the VARS table,
/// so a typo'd key would otherwise be silently inert. Warn once at startup.
fn warn_unknown_vars(config: &tinc_conf::Config) {
    for e in config.entries() {
        if tinc_conf::lookup_var(&e.variable).is_none() {
            log::warn!(target: "tincd",
                       "Unknown configuration variable `{}' {}",
                       e.variable, e.source);
        }
    }
}

/// Socket activation bypasses `BindToAddress`/`ListenAddress` (the .socket
/// unit is the bind config); otherwise [`build_listeners`]. Never returns an
/// empty vec: no listener is a hard error.
fn open_all_listeners(
    config: &tinc_conf::Config,
    settings: &DaemonSettings,
    socket_activation: Option<usize>,
) -> Result<Vec<Listener>, SetupError> {
    let listeners = if let Some(n) = socket_activation {
        listen::adopt_listeners(n, &settings.sockopts)
            .map_err(|e| SetupError::Config(format!("socket activation: {e}")))?
    } else {
        build_listeners(
            config,
            settings.port,
            settings.addressfamily,
            &settings.sockopts,
        )
    };
    if listeners.is_empty() {
        return Err(SetupError::Config(
            "Unable to create any listening socket!".into(),
        ));
    }
    Ok(listeners)
}

/// Bind the control socket (the already-running check) before writing the
/// pidfile, so a second tincd fails before clobbering the live cookie.
fn init_control(
    socket: &Path,
    pidfile: &Path,
    address: &str,
    ev: &mut EventLoop<IoWhat>,
) -> Result<(ControlSocket, String), SetupError> {
    let control = ControlSocket::bind(socket).map_err(|e| match e {
        BindError::AlreadyRunning => SetupError::Config(format!(
            "Control socket {} already in use",
            socket.display()
        )),
        BindError::Io(err) => {
            SetupError::io(format!("bind control socket {}", socket.display()), err)
        }
    })?;
    let cookie = generate_cookie();
    write_pidfile(pidfile, &cookie, address)
        .map_err(|e| SetupError::io(format!("write pidfile {}", pidfile.display()), e))?;
    ev.add(control.as_fd(), Io::Read, IoWhat::UnixListener)
        .map_err(|e| SetupError::io("register control socket with event loop", e))?;
    Ok((control, cookie))
}

impl DataPlane {
    fn new(supports_super: bool) -> Self {
        Self {
            tunnels: IntHashMap::default(),
            choose_udp_x: 0,
            send_fresh: false,
            compressor: compress::Compressor::new(),
            tx_priority: 0,
            tx_scratch: Vec::with_capacity(12 + usize::from(MTU) + tinc_sptps::DATAGRAM_OVERHEAD),
            rx_scratch: Vec::with_capacity(14 + usize::from(MTU)),
            rx_fast_scratch: Vec::with_capacity(14 + usize::from(MTU)),
            udp_rx_batch: Some(net::UdpRxBatch::new()),
            gro_bucket: None,
            gro_bucket_spare: Some(GroBucket::new()),
            gro_enabled: supports_super,
            device_arena: Some(DeviceArena::new(net::DEVICE_DRAIN_CAP)),
            // Lazy: only allocated on first `DrainResult::Super`.
            // TAP and non-Linux backends never produce Super,
            // never spend the 100KB.
            tso_scratch: None,
            tso_lens: vec![0usize; net::DEVICE_DRAIN_CAP].into_boxed_slice(),
            // ~64KB once. The stage gate is `tx_batch_live`.
            tx_batch: TxBatch::default(),
            tx_batch_live: false,
        }
    }
}

impl Daemon {
    /// Bring the daemon up from `confbase` (`-c`) and the runtime paths.
    ///
    /// # Errors
    /// tinc.conf/`Name` missing, or device, pidfile or control socket failed.
    ///
    /// # Panics
    /// If a `SelfPipe` already exists; setup runs once per process.
    pub fn setup(
        netname: Option<&str>,
        confbase: &Path,
        pidfile: &Path,
        socket: &Path,
        cmdline_conf: &tinc_conf::Config,
        socket_activation: Option<usize>,
    ) -> Result<Bound, SetupError> {
        let (config, name, hosts) = read_daemon_config(confbase, cmdline_conf)?;
        log::info!(target: "tincd", "tincd starting, name={name}");
        let mykey = load_private_key(&config, confbase)?;
        warn_unknown_vars(&config);

        let mut settings = load_settings(&config)?;

        let n_shards = resolve_shards(&settings, &config);
        settings.sockopts.shard_group = n_shards > 1;

        // device
        let clone_node = device_node(&config);
        let (device, shard_tuns) = open_device(&config, n_shards, settings.shards.is_some())?;
        // open_device may have fallen back to a single queue.
        #[cfg_attr(not(target_os = "linux"), expect(unused_variables))]
        let n_shards = if shard_tuns.is_empty() {
            1
        } else {
            shard_tuns.len() + 1
        };
        // Captured before the Box goes into the Daemon struct: the
        // `&dyn` trait borrow makes `&mut self` script call sites
        // awkward.
        let iface = device.iface().to_owned();
        let device_mode = device.mode();
        let supports_super = device.supports_super();
        log::info!(target: "tincd",
                   "Device mode: {device_mode:?}, interface: {iface}");

        // TAP-ish device + Mode=router → kernel emits/expects eth
        // frames but our routing layer ignores MACs. The stamp writes
        // a valid dst-MAC on the way to the device.
        let overwrite_mac =
            device_mode == tinc_device::Mode::Tap && settings.routing_mode == RoutingMode::Router;
        // Locally-administered placeholder; SIOCGIFHWADDR seeds from
        // the kernel, the ARP/NDP snatch then keeps it fresh.
        let mymac = device.mac().unwrap_or([0xFE, 0xFD, 0, 0, 0, 0]);

        // event loop scaffolding
        // tinc-event constructors. EventLoop::new can fail (epoll_
        // create); the others can't (BTreeMap, pipe).
        let mut ev = EventLoop::new().map_err(|e| SetupError::io("create event loop", e))?;
        let mut timers = Timers::new();
        let mut signals =
            SelfPipe::new().map_err(|e| SetupError::io("create signal self-pipe", e))?;

        // signals
        register_signals(&mut signals, &mut ev)
            .map_err(|e| SetupError::io("register signal handlers", e))?;

        // device fd
        // Dummy returns None; Tun/Fd/Raw/Bsd return Some(BorrowedFd).
        if let Some(fd) = device.fd() {
            ev.add(fd, Io::Read, IoWhat::Device)
                .map_err(|e| SetupError::io("register device fd with event loop", e))?;
        }

        // timers (ping, age_past_requests, periodic, keyexpire)
        let (pingtimer, age_timer, periodictimer, keyexpire_timer) =
            register_timers(&mut timers, &settings);

        // sd_notify watchdog timer
        // Driven from the event loop, not a free thread: a hung
        // loop must stop pinging so systemd's WatchdogSec actually
        // catches a wedge. No-op when WATCHDOG_USEC unset.
        let watchdog = sd_notify::watchdog_interval()
            .map(|iv| (timers.add_after(TimerWhat::Watchdog, iv), iv));

        let listeners = open_all_listeners(&config, &settings, socket_activation)?;
        #[expect(
            clippy::indexing_slicing,
            reason = "open_all_listeners errors when empty"
        )]
        let my_udp_port = listeners[0].udp_port();
        // Computed before `listeners` is consumed into `ListenerSlot`s.
        let address = pidfile_addr(&listeners);
        let listener_slots = register_listeners(listeners, &mut ev)?;

        #[cfg(target_os = "linux")]
        let shard_runtime = if n_shards > 1 {
            runtime::prepare_all(
                n_shards,
                shard_tuns,
                &listener_slots,
                &settings.sockopts,
                &mut ev,
            )
            .map_err(|e| SetupError::io("set up shard workers", e))?
        } else {
            ShardRuntime::default()
        };
        #[cfg(not(target_os = "linux"))]
        let shard_runtime = {
            let _ = shard_tuns;
            ShardRuntime::default()
        };

        let (control, cookie) = init_control(socket, pidfile, &address, &mut ev)?;

        // graph: add myself
        // `Graph::add_node` defaults `reachable = true`.
        let mut graph = Graph::new();
        let myself = graph.add_node(&name);
        let mut node_ids = HashMap::new();
        node_ids.insert(name.clone(), myself);
        let mut id6_table = NodeId6Table::new();
        id6_table.add(&name, myself);

        // Subnet
        // Our subnets from `hosts/NAME` (HOST-tagged). `route()`
        // needs these to recognize packets destined for us. Parse
        // failures are logged + skipped (the bad subnet just isn't
        // routable).
        let mut subnets = SubnetTree::new();
        let config_subnets = parse_subnets_from_config(&config, &name);
        for s in &config_subnets {
            subnets.add(*s, name.clone());
        }

        // DNS stub (Rust-only)
        // Tailscale-style TUN intercept. Off unless both
        // `DNSAddress=` and `DNSSuffix=` are set. The magic IP must
        // also be added to the TUN in `tinc-up`. `DNSAddress` can be
        // repeated for v4+v6.
        let dns = load_dns_config(&config, &hosts)?;

        // BroadcastSubnet
        add_broadcast_subnets(&mut subnets, &config);

        // ConnectTo
        // Collect names here; the actual connect is done below (it
        // needs `&mut self`). The mark-sweep (terminate connections
        // whose ConnectTo was removed) only matters on SIGHUP-reload.
        let connect_to = parse_connect_to_from_config(&config, &name);

        // invitation key
        // `Ok(None)` if the file doesn't exist - not an error, just
        // no invites issued yet. `Err` for corrupt PEM.
        let invitation_key = invitation_serve::read_invitation_key(confbase)
            .map_err(|e| SetupError::Config(format!("{e}")))?;
        if invitation_key.is_some() {
            log::info!(target: "tincd", "Invitation key loaded");
        }

        let ondemand = settings.on_demand.then(|| OnDemand::new(&mut timers));
        let doorbells = Doorbells::new(&mut timers);

        log::info!(target: "tincd", "Ready");

        let mut daemon = Self {
            conns: SlotMap::with_key(),
            device,
            control,
            listeners: listener_slots,
            // Seed with now: a zero seed would tarpit the first burst
            // window from epoch.
            tarpit: Tarpit::new(timers.now(), settings.max_connection_burst),
            pending_meta: 0,
            pending_meta_warned_at: None,
            cookie,
            pidfile: pidfile.to_path_buf(),
            name,
            mykey,
            confbase: confbase.to_path_buf(),
            hosts,
            cmdline_conf: cmdline_conf.clone(),
            // Every router-mode node can hold doorbells, except an
            // `OnDemand` one: it closes its connections when it sleeps.
            myself_options: if settings.on_demand || settings.routing_mode != RoutingMode::Router {
                myself_options_from_config(&config)
            } else {
                myself_options_from_config(&config) | ConnOptions::DOORBELL
            },
            my_udp_port,
            graph,
            node_ids,
            myself,
            subnets,
            seen: SeenRequests::new(),
            nodes: IntHashMap::default(),
            edge_addrs: HashMap::new(),
            dp: DataPlane::new(supports_super),
            id6_table,
            contradicting_add_edge: 0,
            contradicting_del_edge: 0,
            graph_dirty: GraphDirty::default(),
            sleeptime: 10,
            started_at: timers.now(),
            icmp_ratelimit: icmp::IcmpRateLimit::new(),
            // Seed with now: the first `on_ping_tick` (after
            // `pingtimeout` seconds) sees a delta of `pingtimeout`,
            // well under the `2*30` suspend-detect threshold.
            last_periodic_run_time: clock::boottime(),
            iface,
            script_worker: ScriptWorker::new(),
            overwrite_mac,
            mymac,
            device_errors: 0,
            outgoings: SlotMap::with_key(),
            has_address: HashSet::new(),
            punches: HashMap::new(),
            punch_dials: HashMap::new(),
            punch_redials: HashMap::new(),
            shortcut_backoff: HashMap::new(),
            last_autoconnect_tick: None,
            last_routes: Arc::new(Vec::new()),
            last_mst: Vec::new(),
            mac_table: HashMap::new(),
            mac_leases: mac_lease::MacLeases::default(),
            config_subnets,
            device_node: clone_node,
            netname: netname.map(str::to_owned),
            mac_cap_warned: false,
            age_subnets_timer: None,
            dns,
            dns_fwd: DnsForward::default(),
            settings,
            // Set true by `device_enable()` after this struct is
            // built (when `!device_standby`); else false until the
            // first BecameReachable.
            device_enabled: false,
            invitation_key,
            // First SIGHUP compares against this. The delta to "end
            // of setup" is one event-loop turn (~ms).
            last_config_check: SystemTime::now(),
            ev,
            timers,
            signals,
            pingtimer,
            age_timer,
            periodictimer,
            keyexpire_timer,
            watchdog,
            running: true,
            any_pcap: false,
            dns_worker: DnsWorker::new(),
            dns_hints: HashMap::new(),
            addr_owners: HashMap::new(),
            state_changed: HashMap::new(),
            proxy_addrs: Vec::new(),
            portmapper: None,
            tx_snap: None,
            shards: shard_runtime,
            tunnel_handles: IntHashMap::default(),
            ondemand,
            doorbells,
        };

        // proxy host pre-resolve. Non-blocking; literal IPs
        // short-circuit so `Proxy = socks5 127.0.0.1 9050` works on
        // the very first dial without waiting one tick.
        daemon.request_proxy_resolve();

        // Asleep from the start: `add_outgoing` below only registers.
        if daemon.ondemand.is_some() {
            daemon.ondemand_disarm_timers();
        }
        for peer in connect_to {
            daemon.add_outgoing(peer, OutOrigin::ConfigConnectTo);
        }
        daemon.load_all_nodes();
        // Reachable from outside right away: park a doorbell without waking.
        if daemon.ondemand.is_some() {
            daemon.ondemand_doorbell_race();
        }

        // tinc-up
        // The script typically does `ip addr add` / `ip link set up`
        // on the TUN. Base env only (no NODE/SUBNET). When standby,
        // the first BecameReachable in `run_graph_and_log` fires it
        // instead.
        if !daemon.settings.device_standby {
            daemon.device_enable();
        }

        // Fire subnet-up for our own configured subnets, after
        // tinc-up: subnet-up scripts (which add routes) assume the
        // iface is configured. Same loop shape as the BecameReachable
        // arm in gossip.rs.
        for s in &daemon.subnets.owned_by(&daemon.name) {
            daemon.run_subnet_script_sync(true, &daemon.name, s);
        }

        // Built after load_all_nodes so `subnets` and `id6_table` are seeded;
        // routes/ns/tunnels fill on the first run_graph_and_log.
        daemon.tx_snap = Some(daemon.initial_tx_snapshot());

        Ok(Bound(daemon))
    }
}

impl Daemon {
    /// PCP/UPnP portmapper; needs the resolved port.
    pub(super) fn spawn_portmapper(&mut self) {
        if self.settings.upnp == UpnpMode::No {
            return;
        }
        log::info!(target: "tincd::portmap",
                   "PCP/UPnP port mapping enabled \
                    (port {}, mode {:?}, refresh {}s)",
                   self.my_udp_port, self.settings.upnp,
                   self.settings.upnp_refresh_period);
        self.portmapper = Some(Portmapper::spawn(
            self.my_udp_port,
            self.settings.upnp,
            Duration::from_secs(u64::from(self.settings.upnp_refresh_period)),
            Duration::from_secs(u64::from(self.settings.upnp_discover_wait)),
        ));
    }

    /// TX fast-path snapshot. routes/ns/tunnels start empty, so `tx_probe`
    /// returns `None` until the first `run_graph_and_log`, which happens on
    /// the first ACK/`ADD_EDGE`, well before a TUN read can produce a Super.
    fn initial_tx_snapshot(&self) -> TxSnapshot {
        let src_id6 = self.id6_table.id_of(self.myself).unwrap_or(NodeId6::NULL);
        let mut id6_prefix = [0u8; 12];
        id6_prefix[..6].copy_from_slice(NodeId6::NULL.as_bytes());
        id6_prefix[6..].copy_from_slice(src_id6.as_bytes());

        TxSnapshot {
            slowpath_all: self.slowpath_gate(),
            myself: self.myself,
            myself_options: self.myself_options.bits(),
            id6_prefix,
            myself_name: self.name.clone().into_boxed_str(),
            // load_all_nodes ran above; ConnectTo + hosts/ names
            // are already in id6_table. tx_snap_refresh_graph
            // re-clones on every BFS, so this initial clone is
            // mostly for symmetry — first packet doesn't arrive
            // until handshake done, by which time refresh_graph
            // has run at least once.
            id6: Arc::new(self.id6_table.clone()),
            routes: Arc::clone(&self.last_routes),
            subnets: Arc::new(self.subnets.clone()),
            ns: Arc::default(),
            tunnels: IntHashMap::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};
    use std::env;
    use std::fs;
    #[cfg(unix)]
    use std::io::IoSlice;
    #[cfg(unix)]
    use std::os::fd::AsRawFd;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    use std::os::linux::net::SocketAddrExt;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    use std::os::unix::net;
    #[cfg(unix)]
    use std::os::unix::net::UnixListener;
    use std::thread;
    use std::thread::JoinHandle;

    /// Construct a Config from `key = value` lines. Test-only.
    fn cfg_from(lines: &[&str]) -> tinc_conf::Config {
        let mut c = tinc_conf::Config::new();
        let entries: Vec<_> = lines
            .iter()
            .filter_map(|l| tinc_conf::parse_line(l, tinc_conf::Source::Cmdline { line: 0 }))
            .map(Result::unwrap)
            .collect();
        c.merge(entries);
        c
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn device_node_honours_device() {
        let tun = Some(PathBuf::from("/dev/net/tun"));
        for (lines, want) in [
            (&["DeviceType = tun"][..], tun.clone()),
            (&["DeviceType = TAP"], tun),
            (
                &["DeviceType = tun", "Device = /dev/tun"],
                Some("/dev/tun".into()),
            ),
            (&["DeviceType = fd", "Device = 3"], None),
            (&[], None),
        ] {
            assert_eq!(device_node(&cfg_from(lines)), want, "{lines:?}");
        }
    }

    /// Own host file SPTPS modes must not become defaults for other peers.
    #[test]
    fn own_host_sptps_modes_are_not_global_defaults() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("hosts")).unwrap();
        fs::write(dir.path().join("tinc.conf"), "Name = me\n").unwrap();
        fs::write(
            dir.path().join("hosts/me"),
            "SPTPSKex = x25519-mlkem768\nSPTPSCipher = aes-256-gcm\nWeight = 5\n",
        )
        .unwrap();

        let (config, _, _) = read_daemon_config(dir.path(), &tinc_conf::Config::new()).unwrap();
        assert!(config.lookup("SPTPSKex").next().is_none());
        assert!(config.lookup("SPTPSCipher").next().is_none());
        // Other own-host keys are still merged.
        assert!(config.lookup("Weight").next().is_some());
    }

    #[test]
    fn aliases_collisions() {
        let dir = tempfile::tempdir().unwrap();
        let hosts = dir.path().join("hosts");
        fs::create_dir(&hosts).unwrap();
        fs::write(
            hosts.join("alice"),
            "Alias = web\nAlias = bob\nAlias = Db\n",
        )
        .unwrap();
        fs::write(
            hosts.join("bob"),
            "Alias = db\nAlias = mail\nAlias = Cache.Bob.\nAlias = no..pe\n",
        )
        .unwrap();

        let (a, _) = load_host_names(&HostDirs::new(dir.path(), None));
        // node name wins, duplicate goes to sorted-first alice
        assert_eq!(a.get("web").unwrap(), "alice");
        assert_eq!(a.get("db").unwrap(), "alice");
        assert_eq!(a.get("mail").unwrap(), "bob");
        // dotted, lowercased and trimmed; an empty label is rejected
        assert_eq!(a.get("cache.bob").unwrap(), "bob");
        assert!(!a.contains_key("bob"));
        assert_eq!(a.len(), 4);
    }

    /// Serve one fd via `SCM_RIGHTS`, like the app after `establish()`.
    #[cfg(unix)]
    fn serve_fd_once(listener: UnixListener) -> JoinHandle<()> {
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let (_keep, give) = nix::unistd::pipe().unwrap();
            let iov = [IoSlice::new(b"X")];
            let fds = [give.as_raw_fd()];
            let cmsg = ControlMessage::ScmRights(&fds);
            sendmsg::<()>(stream.as_raw_fd(), &iov, &[cmsg], MsgFlags::empty(), None).unwrap();
        })
    }

    /// `Device = /path`: receive the tun fd over the socket.
    #[test]
    #[cfg(unix)]
    fn device_fd_from_unix_socket_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tun.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let srv = serve_fd_once(listener);

        let cfg = cfg_from(&["DeviceType = fd", &format!("Device = {}", path.display())]);
        let (dev, shard_tuns) = open_device(&cfg, 1, false).unwrap();
        assert_eq!(dev.mode(), tinc_device::Mode::Tun);
        assert!(shard_tuns.is_empty());
        srv.join().unwrap();
    }

    /// `Device = @name`: abstract-namespace variant.
    #[test]
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn device_fd_from_abstract_socket() {
        let name = format!("tincr-test-{}", std::process::id());
        let addr = net::SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let listener = UnixListener::bind_addr(&addr).unwrap();
        let srv = serve_fd_once(listener);

        let cfg = cfg_from(&["DeviceType = fd", &format!("Device = @{name}")]);
        let (dev, _) = open_device(&cfg, 1, false).unwrap();
        assert_eq!(dev.mode(), tinc_device::Mode::Tun);
        srv.join().unwrap();
    }

    /// Non-numeric `Device` that isn't a live socket fails.
    #[test]
    #[cfg(unix)]
    fn device_fd_missing_socket_fails() {
        let cfg = cfg_from(&["DeviceType = fd", "Device = /nonexistent/tun.sock"]);
        assert!(open_device(&cfg, 1, false).is_err());
    }

    /// `build_listeners` no-config default = `open_listeners`.
    #[test]
    fn build_listeners_no_config_is_wildcard() {
        let cfg = cfg_from(&[]);
        let ls = build_listeners(&cfg, 0, AddrFamily::Ipv4, &SockOpts::default());
        assert_eq!(ls.len(), 1);
        assert!(ls[0].local.ip().is_unspecified());
        assert!(!ls[0].bindto, "wildcard default is bindto=false");
    }

    /// Two `BindToAddress` lines → two listener pairs. Port reuse:
    /// with `Port=0`, the second pair gets the first pair's port.
    #[test]
    fn build_listeners_two_bindto_shares_port() {
        // Two distinct loopback addrs. Use v4 + v6 loopback so this
        // is portable (macOS only has 127.0.0.1 on lo, not the full
        // 127/8). Different families also guarantees the second bind
        // on the reused port can't EADDRINUSE against the first.
        let cfg = cfg_from(&["BindToAddress = 127.0.0.1", "BindToAddress = ::1"]);
        let ls = build_listeners(&cfg, 0, AddrFamily::Any, &SockOpts::default());
        assert_eq!(ls.len(), 2, "two BindToAddress → two pairs");
        assert!(ls[0].bindto && ls[1].bindto);
        assert_eq!(ls[0].local.ip().to_string(), "127.0.0.1");
        assert_eq!(ls[1].local.ip().to_string(), "::1");

        let p = ls[0].local.port();
        assert_ne!(p, 0, "kernel assigned ephemeral");
        // The whole point of bind_reusing_port: every socket
        // converges on the first listener's port.
        assert_eq!(ls[0].udp_port(), p, "pair 0 UDP reused TCP");
        assert_eq!(ls[1].local.port(), p, "pair 1 TCP reused pair 0");
        assert_eq!(ls[1].udp_port(), p, "pair 1 UDP too");
    }

    /// `BindToAddress` vs `ListenAddress`: same plumbing, different
    /// `bindto` flag.
    #[test]
    fn build_listeners_bindto_vs_listen() {
        let cfg = cfg_from(&["BindToAddress = 127.0.0.1", "ListenAddress = ::1"]);
        let ls = build_listeners(&cfg, 0, AddrFamily::Any, &SockOpts::default());
        assert_eq!(ls.len(), 2);
        // BindToAddress walked first.
        assert!(ls[0].bindto, "BindToAddress → bindto=true");
        assert!(!ls[1].bindto, "ListenAddress → bindto=false");
    }

    /// `BindToAddress = *` → wildcard.
    #[test]
    fn build_listeners_wildcard_host() {
        let cfg = cfg_from(&["BindToAddress = *"]);
        let ls = build_listeners(&cfg, 0, AddrFamily::Ipv4, &SockOpts::default());
        assert_eq!(ls.len(), 1);
        assert!(ls[0].local.ip().is_unspecified());
        // `*` via BindToAddress still gets bindto=true (vs the
        // no-config default which is false).
        assert!(ls[0].bindto);
    }

    /// Duplicate addresses skipped.
    #[test]
    fn build_listeners_dedups() {
        let cfg = cfg_from(&[
            "BindToAddress = 127.0.0.1",
            "BindToAddress = 127.0.0.1", // duplicate
        ]);
        let ls = build_listeners(&cfg, 0, AddrFamily::Ipv4, &SockOpts::default());
        assert_eq!(ls.len(), 1, "duplicate skipped");
    }

    /// `expand_name` $-expansion + sanitize.
    #[test]
    fn expand_name_passthrough() {
        // No `$` prefix → validated with check_id, returned as-is.
        assert_eq!(expand_name("node1").unwrap(), "node1");
        assert!(expand_name("my-host").is_err());
        assert!(expand_name("").is_err());
    }

    #[test]
    fn expand_name_envvar() {
        // `Name = $FOO` → getenv("FOO"). Non-alnum sanitized to `_`.
        // SAFETY: nextest runs each test in its own process by
        // default, so no concurrent env readers.
        #[expect(unsafe_code)]
        unsafe {
            env::set_var("TINC_TEST_NAME_PLAIN", "alpha42");
            env::set_var("TINC_TEST_NAME_DOTTED", "host.local");
            env::set_var("TINC_TEST_NAME_DASHED", "my-host");
        }
        assert_eq!(expand_name("$TINC_TEST_NAME_PLAIN").unwrap(), "alpha42");
        // Dot truncated (domain stripped); dash squashed to `_`.
        assert_eq!(expand_name("$TINC_TEST_NAME_DOTTED").unwrap(), "host");
        assert_eq!(expand_name("$TINC_TEST_NAME_DASHED").unwrap(), "my_host");
    }

    #[test]
    fn expand_name_unset_var_errors() {
        // Any unset var that isn't $HOST is fatal.
        let e = expand_name("$TINC_TEST_DEFINITELY_UNSET_XYZ").unwrap_err();
        assert!(e.contains("TINC_TEST_DEFINITELY_UNSET_XYZ"));
    }

    #[test]
    fn expand_name_host_fallback() {
        // `$HOST` falls back to gethostname(), which we can't control, so assert the
        // postconditions: succeeds, non-empty, fully alphanumeric (truncated at the
        // first `.` then sanitised). A set `$HOST` exercises the env path with the
        // same postconditions.
        let n = expand_name("$HOST").unwrap();
        assert_ne!(n, "");
        assert!(n.chars().all(|c| c.is_alphanumeric() || c == '_'));
    }
}
