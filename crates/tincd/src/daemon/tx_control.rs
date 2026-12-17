//! Per-peer UDP tunnel improvement: probe send/receive, PMTU ticks,
//! UDP address selection. State machines live in `crate::pmtu`; this
//! is the daemon-side I/O around them.

#![forbid(unsafe_code)]

use super::net::TunnelSendOutcome;
use super::{ConnId, Daemon, PKT_PROBE, setup};
use crate::listen::{self, Listener};
use crate::underlay::UnderlayAddr;

use std::net::SocketAddr;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use crate::dispatch::ConnOptions;
use crate::graph::{NodeId, Route};
use crate::packet::len_u16;
use crate::pmtu::PmtuAction;
use crate::tunnel::{MTU, Via};
use crate::{local_addr, pmtu};
use rand_core::Rng;
use tinc_crypto::os_rng;
use tinc_proto::msg::MtuInfo;

use super::intervals::REQ_KEY_RETRY;
#[cfg(any(target_os = "linux", target_os = "android"))]
use nix::sys::socket::{
    AddressFamily, SockFlag, SockType, SockaddrStorage, connect, getsockopt, socket, sockopt,
};
use std::mem;

/// Ask the kernel's PMTU cache for this peer and subtract our encapsulation
/// overhead, so the first probe goes out at the likely-correct maxmtu and PMTU
/// converges in one RTT instead of ~3s of probing. That window matters: with
/// `via.mtu == 0` the frag-needed check would claim 576 and the kernel pins TCP
/// flows to MSS 536 for 10 minutes. Falls back to `MTU` on any error.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn choose_initial_maxmtu(_peer: SocketAddr) -> u16 {
    // macOS has no IP_MTU sockopt to query the kernel's PMTU cache.
    // Fall back to default MTU; the PMTU probing loop in pmtu.rs will
    // converge to the real path MTU within ~10 probes × 333ms. This
    // costs one extra RTT vs Linux where we seed from the kernel cache.
    MTU
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn choose_initial_maxmtu(peer: SocketAddr) -> u16 {
    // Ephemeral DGRAM socket, only for the kernel's route+PMTU
    // lookup. Never sends.
    let af = match peer {
        SocketAddr::V4(_) => AddressFamily::Inet,
        SocketAddr::V6(_) => AddressFamily::Inet6,
    };
    let Ok(sock) = socket(af, SockType::Datagram, SockFlag::SOCK_CLOEXEC, None) else {
        return MTU;
    };
    // connect() makes the kernel resolve the route. UDP connect is
    // just a route lookup + dst association — no packets.
    let ss = SockaddrStorage::from(peer);
    if connect(sock.as_raw_fd(), &ss).is_err() {
        return MTU;
    }
    // IP_MTU is the kernel's PMTU cache for this route. On lo it's
    // 65536 (clamped below). On real interfaces it's the link MTU
    // minus any cached PMTUD reductions.
    let Ok(ip_mtu) = getsockopt(&sock, sockopt::IpMtu) else {
        return MTU;
    };
    // Sanity floor. Kernel returns i32; <0 is impossible from a
    // successful getsockopt but the type allows it.
    if ip_mtu < i32::from(pmtu::MINMTU) {
        return MTU;
    }
    // On lo IP_MTU is 65536 — doesn't fit u16. We're going to clamp
    // to MTU=1518 anyway so saturate at u16::MAX; the min() catches it.
    let ip_mtu = u16::try_from(ip_mtu).unwrap_or(u16::MAX);
    // Peel off encapsulation layers. We're SPTPS-only, protocol
    // minor ≥4 always.
    //   IP header: 20 (v4) or 40 (v6)
    //   UDP header: 8
    //   [dst_id6][src_id6]: 12
    //   SPTPS datagram overhead: 21 (seqno+type+tag)
    let ip_hdr: u16 = if peer.is_ipv6() { 40 } else { 20 };
    debug_assert_eq!(tinc_sptps::DATAGRAM_OVERHEAD, 21);
    let tinc_mtu = ip_mtu.saturating_sub(ip_hdr + 8 + 12 + 21);
    tinc_mtu.min(MTU)
}

impl Daemon {
    /// One probe record arrived: byte[0] == 0 is a request (echo it),
    /// otherwise a type 1/2 reply for `pmtu.on_probe_reply`.
    pub(super) fn udp_probe_h(
        &mut self,
        peer: NodeId,
        peer_name: &str,
        body: &[u8],
        via: Via,
    ) -> bool {
        let Some(&kind) = body.first() else {
            return false;
        };
        if kind == 0 {
            log::debug!(target: "tincd::net",
                        "Got UDP probe request {} from {peer_name}",
                        body.len());
            let body_len = len_u16(body.len());
            // Acked over meta in case `peer`'s inbound UDP is filtered.
            if matches!(via, Via::Udp(_)) {
                let t = self.dp.tunnels.entry(peer).or_default();
                t.udp_rx_maxlen = t.udp_rx_maxlen.max(body_len);
            }
            return self.send_udp_probe_reply(peer, peer_name, body_len);
        }

        // Type 2 carries the probed length in bytes [1..3]. The reply
        // itself is MIN_PROBE_SIZE on the wire.
        let len: u16 = match body {
            [2, hi, lo, ..] => u16::from_be_bytes([*hi, *lo]),
            _ => len_u16(body.len()),
        };
        log::debug!(target: "tincd::net",
                    "Got type {kind} UDP probe reply {len} from {peer_name}");
        if !matches!(via, Via::Udp(_)) {
            return false;
        }

        // Fresh Instant::now() — RTT measurement needs sub-ms accuracy;
        // self.timers.now() is cached once per event-loop turn and can be
        // a full epoll batch stale (yielding rtt=0 when probe-send and an
        // unrelated reply land in the same batch).
        let now = Instant::now();
        let tunnel = self.dp.tunnels.entry(peer).or_default();
        let was_confirmed = tunnel.path.confirmed();
        let actions = tunnel.path.on_probe_reply(len, now);
        if !was_confirmed {
            log::debug!(target: "tincd::net",
                        "UDP address of {peer_name} confirmed: {:?}", tunnel.path.addr());
        }
        for a in &actions {
            Self::log_pmtu_action(peer_name, a);
        }
        self.publish_path(peer);
        !was_confirmed && self.advertise_udp_edge_addr(peer)
    }

    /// Type-2 reply: length in bytes [1..3], wire packet is
    /// `MIN_PROBE_SIZE`. The receive path stashed `udp_addr` already, so
    /// `choose_udp_address` sends the reply back the way it came.
    pub(super) fn send_udp_probe_reply(&mut self, peer: NodeId, peer_name: &str, len: u16) -> bool {
        let [hi, lo] = len.to_be_bytes();
        let mut body = vec![2, hi, lo];
        body.resize(usize::from(pmtu::MIN_PROBE_SIZE), 0);

        log::debug!(target: "tincd::net",
                    "Sending type 2 probe reply length {len} to {peer_name}");

        self.send_probe_record(peer, peer_name, &body).needs_write
    }

    /// Build and send a probe request of `len` bytes. byte[0]=0
    /// (request), bytes[1..14]=zero, bytes[14..len]=random.
    fn send_udp_probe(&mut self, peer: NodeId, peer_name: &str, len: u16) -> TunnelSendOutcome {
        let len = len.max(pmtu::MIN_PROBE_SIZE);
        let mut body = vec![0u8; usize::from(len)];
        // body[0] = 0 marks a request. The 14-byte zero prefix is
        // convention only.
        if let Some(random) = body.get_mut(14..) {
            os_rng().fill_bytes(random);
        }

        log::debug!(target: "tincd::net",
                    "Sending UDP probe length {len} to {peer_name}");
        self.send_probe_record(peer, peer_name, &body)
    }

    /// Shared path for probe requests and replies.
    pub(super) fn send_probe_record(
        &mut self,
        peer: NodeId,
        peer_name: &str,
        body: &[u8],
    ) -> TunnelSendOutcome {
        let tunnel = self.dp.tunnels.entry(peer).or_default();
        if !tunnel.status.validkey {
            return TunnelSendOutcome::default();
        }
        let Some(sptps) = tunnel.sptps.as_deref_mut() else {
            return TunnelSendOutcome::default();
        };
        let outs = match sptps.send_record(PKT_PROBE, body) {
            Ok(outs) => outs,
            Err(e) => {
                log::debug!(target: "tincd::net",
                            "Probe send_record for {peer_name}: {e:?}");
                return TunnelSendOutcome::default();
            }
        };
        // relay decision always prefers `via` for PKT_PROBE.
        self.dispatch_tunnel_outputs(peer, peer_name, outs, Via::Tcp)
    }

    /// The improve-the-tunnel tick: from `on_ping_tick` per active conn with
    /// `mtu=false` (UDP keepalive against NAT timeouts) and from `forward_packet`
    /// per packet with `mtu=true` (PMTU discovery). `REQ_KEY` if needed → via deref
    /// → `try_udp` → `try_mtu`. Recurses on the relay when `via != target`; finite
    /// because the via chain follows the acyclic sssp tree.
    pub(super) fn try_tx(&mut self, target: NodeId, mtu: bool) -> bool {
        // TCPONLY + direct meta conn ⇒ skip UDP.
        {
            let target_options = self.route_of(target).map_or(ConnOptions::empty(), |r| {
                ConnOptions::from_bits_retain(r.options)
            });
            let tcponly = (self.myself_options | target_options).contains(ConnOptions::TCPONLY);
            if tcponly {
                let has_direct_conn = self.nodes.get(&target).is_some_and(|ns| ns.conn.is_some());
                if has_direct_conn {
                    return true;
                }
            }
        }

        // send_sptps_packet sends the first REQ_KEY; this catches the
        // 10-second restart.
        let now = self.timers.now();
        {
            let tunnel = self.dp.tunnels.entry(target).or_default();
            if !tunnel.status.validkey {
                if !tunnel.status.waitingforkey {
                    return self.send_req_key(target);
                }
                // REQ_KEY_RETRY debounce.
                if tunnel
                    .last_req_key
                    .is_some_and(|l| now.duration_since(l) >= REQ_KEY_RETRY)
                {
                    log::debug!(target: "tincd::net",
                                "No key after 10 seconds, restarting SPTPS");
                    tunnel.sptps = None;
                    tunnel.status.waitingforkey = false;
                    return self.send_req_key(target);
                }
                return false;
            }
        }

        // Static-relay recursion. Two-phase borrow: copy NodeId,
        // drop, recurse.
        {
            let route = self.route_of(target);
            // Unreachable: pretend direct.
            let via_nid = route.map_or(target, |r| {
                if r.via == self.myself {
                    r.nexthop
                } else {
                    r.via
                }
            });
            if via_nid != target {
                // minor <4 lacks relay support. Our default is
                // 7<<24; gate matters for old-C interop.
                let via_options = self.route_of(via_nid).map_or(0, |r| r.options);
                if (via_options >> 24) < 4 {
                    return false;
                }
                return self.try_tx(via_nid, mtu);
            }
        }

        // `target` from caller; nodes never deleted in tincd.
        let target_name = self.node_log_name(target).to_owned();

        let mut nw = self.try_udp(target, &target_name, now);

        if mtu {
            nw |= self.try_mtu(target, &target_name, now);
        }

        // Nexthop dynamic-relay recursion. Warm the relay's tunnel
        // while trying direct UDP, so send_sptps_data's b64-TCP
        // fallback can reach.
        let udp_confirmed = self
            .dp
            .tunnels
            .get(&target)
            .is_some_and(|t| t.path.confirmed());
        if !udp_confirmed {
            let nexthop = self.route_of(target).map(|r| r.nexthop);
            if let Some(nh) = nexthop
                && nh != target
            {
                let nh_options = self.route_of(nh).map_or(0, |r| r.options);
                if (nh_options >> 24) >= 4 {
                    nw |= self.try_tx(nh, mtu);
                }
            }
        }

        nw
    }

    fn pmtu_policy(&self, target: NodeId) -> (u16, bool) {
        let cap = self
            .nodes
            .get(&target)
            .and_then(|ns| ns.conn)
            .and_then(|c| self.conns.get(c))
            .and_then(|c| c.pmtu_cap)
            .or(self.settings.global_pmtu)
            .unwrap_or(MTU);
        let options = self.route_of(target).map_or(self.myself_options, |r| {
            ConnOptions::from_bits_retain(r.options)
        });
        (cap, options.contains(ConnOptions::PMTU_DISCOVERY))
    }

    fn try_mtu(&mut self, target: NodeId, target_name: &str, now: Instant) -> bool {
        let (cap, discovery) = self.pmtu_policy(target);
        let needs_seed = self
            .dp
            .tunnels
            .get(&target)
            .and_then(|t| t.path.pmtu())
            .is_none_or(|p| p.phase.is_discovery_start());
        let initial_maxmtu = if needs_seed {
            self.choose_udp_address(target)
                .map_or(MTU, |(addr, _)| choose_initial_maxmtu(addr))
        } else {
            MTU
        };

        let tunnel = self.dp.tunnels.entry(target).or_default();
        tunnel.path.set_policy(cap, discovery, now);
        let confirmed = tunnel.path.confirmed();
        let p = tunnel.path.pmtu_mut(now);
        if p.phase.is_discovery_start() {
            p.maxmtu = initial_maxmtu.min(p.cap);
        }
        let actions = if confirmed {
            let pinginterval = Duration::from_secs(u64::from(self.settings.pinginterval));
            p.tick(now, pinginterval)
        } else {
            Vec::new()
        };
        self.publish_path(target);

        let mut nw = false;
        for a in actions {
            Self::log_pmtu_action(target_name, &a);
            if let PmtuAction::SendProbe { len, counts_miss } = a {
                let outcome = self.send_udp_probe(target, target_name, len);
                nw |= outcome.needs_write;
                // Only sent or EMSGSIZE'd probes are evidence about the
                // path. ENETUNREACH etc. must not walk Steady towards Lost.
                if counts_miss
                    && (outcome.udp_sent || outcome.udp_emsgsize)
                    && let Some(t) = self.dp.tunnels.get_mut(&target)
                {
                    t.path.pmtu_mut(now).on_counted_probe_sent();
                }
            }
        }
        nw
    }

    /// Probe-request send + gratuitous-reply keepalive. New and
    /// timed-out paths probe immediately; retries use 2s when not
    /// confirmed and 10s when confirmed (NAT keepalive).
    pub(super) fn try_udp(&mut self, target: NodeId, target_name: &str, now: Instant) -> bool {
        if !self.settings.udp_discovery {
            return false;
        }

        let tunnel = self.dp.tunnels.entry(target).or_default();

        // Revalidate before carrying data when either an outstanding
        // keepalive timed out or the last authenticated UDP evidence
        // predates one timeout window. The latter catches a stale NAT
        // mapping on the first packet after a data-driven idle gap.
        let timeout = Duration::from_secs(u64::from(self.settings.udp_discovery_timeout));
        let (timed_out, cold_stale) = tunnel.path.pmtu().map_or((false, false), |p| {
            (
                p.udp_timed_out(now, timeout),
                p.udp_needs_cold_revalidation(now, timeout),
            )
        });
        if timed_out || cold_stale {
            if cold_stale {
                log::info!(target: "tincd::net",
                           "UDP path to {target_name} is idle; revalidating before data");
            } else {
                log::info!(target: "tincd::net",
                           "Too much time has elapsed since last UDP ping response from {target_name}, stopping UDP communication");
            }
            tunnel.path.on_timeout();
            self.publish_path(target);
            // Fall through: discovery starts immediately, while data
            // uses the existing TCP path until UDP is authenticated.
        }

        let tunnel = self.dp.tunnels.entry(target).or_default();
        let stuck = tunnel.path.unanswered_for(now, timeout);
        if let Some(addr) = tunnel.path.release_unanswered_seen(now, timeout) {
            log::info!(target: "tincd::net",
                       "UDP probes to {target_name} at {addr} went unanswered; trying other addresses");
        }
        let udp_confirmed = tunnel.path.confirmed();

        // Gratuitous keepalive: a type-2 reply at the largest
        // recently-seen size tells the peer their PMTU still holds
        // (rewinds their revalidation to Steady).
        let mut nw = false;
        if udp_confirmed {
            let keepalive =
                Duration::from_secs(u64::from(self.settings.udp_discovery_keepalive_interval));
            let due = tunnel
                .udp_reply_sent
                .is_none_or(|last| now.duration_since(last) >= keepalive);
            if due {
                tunnel.udp_reply_sent = Some(now);
                let maxrecentlen = tunnel.path.take_recent_len();
                if maxrecentlen > 0 {
                    nw |= self.send_udp_probe_reply(target, target_name, maxrecentlen);
                }
            }
        }

        // Drain `udp_rx_maxlen` into an MTU_INFO 4th-field ack.
        // Deferred from `udp_probe_h` (no meta-send on the UDP rx
        // path). Separate from `send_mtu_info`: that gates on
        // `!to_directly_connected`, but the asymmetric-filter case
        // is precisely a direct peer whose UDP reply can't reach us
        // — so we need a path that does send to direct peers.
        nw |= self.send_udp_rx_ack(target, target_name, now);

        // Probe request. Seed pmtu if needed (we read udp_ping_sent).
        let tunnel = self.dp.tunnels.entry(target).or_default();
        let p = tunnel.path.pmtu_mut(now);
        let interval = if p.udp_confirmed {
            self.settings.udp_discovery_keepalive_interval
        } else {
            self.settings.udp_discovery_interval
        };
        if p.udp_probe_due(now, Duration::from_secs(u64::from(interval))) {
            // Fresh clock only for a submitted probe's RTT stamp; the
            // cadence gate uses the cached loop clock.
            let attempted_at = Instant::now();
            let outcome = self.send_udp_probe(target, target_name, pmtu::MIN_PROBE_SIZE);
            nw |= outcome.needs_write;
            let mut sent = outcome.udp_sent;

            // send_locally is a side-channel to choose_udp_address;
            // no early-return between set/clear.
            if self.settings.local_discovery {
                let confirmed = self
                    .dp
                    .tunnels
                    .get(&target)
                    .is_some_and(|t| t.path.confirmed());
                let has_prevedge = self.route_of(target).and_then(|r| r.prevedge).is_some();
                if !confirmed && has_prevedge {
                    if let Some(t) = self.dp.tunnels.get_mut(&target) {
                        t.status.send_locally = true;
                    }
                    let local = self.send_udp_probe(target, target_name, pmtu::MIN_PROBE_SIZE);
                    nw |= local.needs_write;
                    sent |= local.udp_sent;
                    if let Some(t) = self.dp.tunnels.get_mut(&target) {
                        t.status.send_locally = false;
                    }
                }
            }
            // Unanswered for a whole timeout: whoever gets what our port's
            // NAT mappings towards the peer carry (a stale mapping, another
            // node behind either NAT on the same port), it isn't the peer.
            // A fresh source port gets fresh mappings on every NAT.
            if stuck && self.open_fresh_udp() {
                self.dp.send_fresh = true;
                let fresh = self.send_udp_probe(target, target_name, pmtu::MIN_PROBE_SIZE);
                self.dp.send_fresh = false;
                nw |= fresh.needs_write;
                sent |= fresh.udp_sent;
            }
            if let Some(t) = self.dp.tunnels.get_mut(&target) {
                t.path
                    .pmtu_mut(now)
                    .on_udp_probe_attempt(attempted_at, sent);
            }
        }

        nw
    }

    /// Drain `udp_rx_maxlen` into an `MTU_INFO` 4th-field ack toward
    /// `target`. Debounced by `mtu_info_sent` (shared with
    /// `send_mtu_info`: same payload plus one field). Bypasses the
    /// `to_directly_connected` gate on purpose: the asymmetric-filter
    /// peer is directly connected.
    fn send_udp_rx_ack(&mut self, target: NodeId, target_name: &str, now: Instant) -> bool {
        let interval = Duration::from_secs(u64::from(self.settings.mtu_info_interval));
        let Some(tunnel) = self.dp.tunnels.get_mut(&target) else {
            return false;
        };
        if tunnel.udp_rx_maxlen == 0 {
            return false;
        }
        if tunnel
            .mtu_info_sent
            .is_some_and(|l| now.saturating_duration_since(l) < interval)
        {
            return false;
        }
        let udp_rx_len = mem::take(&mut tunnel.udp_rx_maxlen);
        tunnel.mtu_info_sent = Some(now);

        let Some(conn_id) = self.conn_for_nexthop(target) else {
            return false;
        };
        let Some(conn) = self.conns.get_mut(conn_id) else {
            return false;
        };
        let msg = MtuInfo {
            from: self.name.clone(),
            to: target_name.to_owned(),
            mtu: i32::from(MTU),
            udp_rx_len,
        };
        log::debug!(target: "tincd::net",
                    "meta-ack UDP rx {udp_rx_len} to {target_name}");
        conn.send(format_args!("{}", msg.format()))
    }

    /// Dispatch the `Log*` PMTU actions. The `SendProbe` actions
    /// are dispatched by the caller (they need `&mut self`).
    pub(super) fn log_pmtu_action(name: &str, a: &PmtuAction) {
        match a {
            PmtuAction::SendProbe { .. } => {} // caller dispatches
            PmtuAction::LogFixed { mtu, probes } => {
                log::info!(target: "tincd::net",
                           "Fixing MTU of {name} to {mtu} after {probes} probes");
            }
            PmtuAction::LogReset => {
                log::info!(target: "tincd::net",
                           "Decrease in PMTU to {name} detected, restarting discovery");
            }
            PmtuAction::LogIncrease => {
                log::info!(target: "tincd::net",
                           "Increase in PMTU to {name} detected, restarting discovery");
            }
        }
    }

    /// Meta conn for routing toward `to`.
    pub(super) fn conn_for_nexthop(&self, to_nid: NodeId) -> Option<ConnId> {
        let nexthop = self.route_of(to_nid)?.nexthop;
        self.nodes.get(&nexthop)?.conn
    }

    /// `Route` lookup. Reads cached `last_routes` (not a fresh sssp).
    ///
    /// By-value: `Route` is `Copy` (32 bytes, all-Copy fields). The
    /// `Arc` deref is transparent — same codegen as `&Vec`.
    #[inline]
    pub(super) fn route_of(&self, nid: NodeId) -> Option<Route> {
        *self.last_routes.get(nid.0 as usize)?
    }

    /// [`Self::choose_path_address`], sent from the fresh-port socket of
    /// the address's family while `dp.send_fresh` is set.
    pub(super) fn choose_udp_address(&mut self, to_nid: NodeId) -> Option<(SocketAddr, u8)> {
        let (addr, sock) = self.choose_path_address(to_nid)?;
        let fresh = self
            .dp
            .send_fresh
            .then(|| {
                self.listeners.iter().position(|s| {
                    s.listener.tcp.is_none() && s.listener.local.is_ipv4() == addr.is_ipv4()
                })
            })
            .flatten()
            .and_then(|i| u8::try_from(i).ok());
        Some((addr, fresh.unwrap_or(sock)))
    }

    /// Opens a fresh-port UDP socket per listener address family, once.
    /// Returns whether any is open.
    fn open_fresh_udp(&mut self) -> bool {
        if self.listeners.iter().any(|s| s.listener.tcp.is_none()) {
            return true;
        }
        let mut opened: Vec<Listener> = Vec::new();
        for slot in &self.listeners {
            let v4 = slot.listener.local.is_ipv4();
            if opened.iter().any(|l| l.local.is_ipv4() == v4) {
                continue;
            }
            match listen::open_fresh_udp(&slot.listener, &self.settings.sockopts) {
                Ok(l) => opened.push(l),
                Err(e) => log::warn!(target: "tincd::net",
                                     "Fresh UDP port on {}: {e}", slot.listener.local.ip()),
            }
        }
        for l in opened {
            let Ok(i) = u8::try_from(self.listeners.len()) else {
                break;
            };
            let local = l.local;
            match setup::register_listener(i, l, &mut self.ev) {
                Ok(slot) => {
                    log::info!(target: "tincd::net",
                               "Probing unanswered peers from fresh UDP port {local}");
                    self.listeners.push(slot);
                }
                Err(e) => log::warn!(target: "tincd::net", "Fresh UDP port {local}: {e}"),
            }
        }
        self.listeners.iter().any(|s| s.listener.tcp.is_none())
    }

    /// Three modes: `send_locally` → `choose_local` from `edge_addrs`
    /// [2,3]; `udp_confirmed` → stashed addr; otherwise 1-in-3 cycle:
    /// 2 of 3 calls explore an edge addr, 3rd uses reflexive — probes
    /// both even when `udp_addr` is set but unconfirmed (NAT hairpin).
    ///
    /// `adapt_socket` folded in (dual-stack: v6 target needs v6 socket).
    /// `&mut self` for the cycle counter.
    fn choose_path_address(&mut self, to_nid: NodeId) -> Option<(SocketAddr, u8)> {
        let listener_addrs: Vec<SocketAddr> =
            self.listeners.iter().map(|s| s.listener.local).collect();
        // Fresh-port sockets come last. Only the path they confirmed uses them.
        let n_listen = self
            .listeners
            .iter()
            .take_while(|s| s.listener.tcp.is_some())
            .count();

        let send_locally = self
            .dp
            .tunnels
            .get(&to_nid)
            .is_some_and(|t| t.status.send_locally);
        if send_locally {
            // Edge local addrs (positions 2,3); filter_map skips "unspec".
            let candidates: Vec<SocketAddr> = self
                .graph
                .node_edges(to_nid)
                .iter()
                .filter_map(|&eid| self.edge_local_addr(eid))
                .map(UnderlayAddr::get)
                .collect();
            let listen_addrs = listener_addrs.get(..n_listen).unwrap_or_default();
            if let Some((addr, sock)) =
                local_addr::choose_local(&candidates, &mut os_rng(), listen_addrs)
            {
                return Some((addr, sock));
            }
            // Fall through if no local address found.
        }

        // Replies go back the way requests came.
        if let Some(t) = self.dp.tunnels.get(&to_nid)
            && let Some(addr) = t.path.addr()
        {
            if t.path.confirmed() || t.path.addr_seen() {
                let sock = local_addr::adapt_socket(&addr, t.path.rx_sock(), &listener_addrs);
                return Some((addr, sock));
            }
            // 1-of-3 returns early with stashed addr; other 2 fall
            // through to edge exploration.
            self.dp.choose_udp_x = self.dp.choose_udp_x.wrapping_add(1);
            if self.dp.choose_udp_x >= 3 {
                self.dp.choose_udp_x = 0;
                let sock = local_addr::adapt_socket(&addr, t.path.rx_sock(), &listener_addrs);
                return Some((addr, sock));
            }
        }

        // Direct-neighbor fast path first (NodeState.edge_addr is
        // the peer-ACK addr); else walk node_edges → reverse →
        // edge_addrs. Without the walk a transitive non-indirect
        // node (`via == target` in try_tx, so no relay recursion)
        // returns None and the probe is silently dropped.
        let addr = self
            .nodes
            .get(&to_nid)
            .and_then(|ns| ns.edge_addr)
            .or_else(|| {
                let mut cands: Vec<UnderlayAddr> = self
                    .graph
                    .node_edges(to_nid)
                    .iter()
                    .filter_map(|&eid| self.graph.edge(eid)?.reverse)
                    .filter_map(|rev| self.edge_addr(rev))
                    .collect();
                if cands.is_empty() {
                    return None;
                }
                // Spread probes when multiple neighbors report
                // different addrs (NAT).
                let i = (os_rng().next_u32() as usize) % cands.len();
                Some(cands.swap_remove(i))
            })?
            .get();
        // Exploring: any listener may be the one the peer can reach.
        #[expect(clippy::cast_possible_truncation)] // ≤ MAXSOCKETS
        let any = (os_rng().next_u32() as usize % n_listen.max(1)) as u8;
        let sock = local_addr::adapt_socket(&addr, any, &listener_addrs);
        Some((addr, sock))
    }
}
