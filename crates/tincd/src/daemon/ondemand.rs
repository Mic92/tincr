//! `OnDemand = yes`: no meta connections and no armed timers until the device
//! has a packet for the VPN. That packet races all `ConnectTo` candidates and
//! keeps the first to ACK (the closest); data then goes direct over UDP as usual.
//! Packets without a route or key yet are held and replayed. After `IdleTimeout`
//! seconds without directed unicast in either direction, everything is closed
//! and `epoll_wait` blocks. Peers dialling in while asleep are refused: a peer
//! with an outgoing slot to us redials the moment we close it, which would
//! otherwise wake us again right after every sleep.
//!
//! One connection may survive the sleep as a doorbell
//! (`docs/design/ondemand.md`, relay side in `dormant.rs`): the meta
//! connection to a peer that announced `ConnOptions::DOORBELL` gets `DORMANT`
//! instead of a close; without one, the capable `ConnectTo` peers race for it
//! and the first to answer the handshake gets `DORMANT` in place of becoming
//! active. The relay's `WAKE` wakes us; `AWAKE` turns the doorbell back into
//! our meta connection without a handshake. `REQ_RETRY` (network change)
//! races for a new doorbell without waking, and `REQ_KEEPALIVE` pings it.
//!
//! Wake, sleep and refusal lines log under [`LOG_TARGET`] so an embedder
//! running at `warn` can still enable just these.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::mem;
use std::time::{Duration, Instant};

use super::dormant::DORMANT_HELD;
use super::intervals::{HOUSEKEEP_SWEEP, PERIODIC_TICK, PING_SWEEP};
use super::{ConnId, Daemon, TimerWhat};
use crate::clock;
use crate::conn::Dormant;
use crate::dispatch::ConnOptions;
use crate::event::{TimerHandle, Timers};
use crate::graph::NodeId;
use crate::outgoing::{OutOrigin, OutState, Outgoing, OutgoingId};
use crate::packet::{ETH_P_IP, ETH_P_IPV6, ethertype};
use crate::route_decide::RouteResult;
use crate::subnet_tree::SubnetTree;
use crate::tunnel::TunnelState;
use slotmap::SlotMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::Range;
use tinc_proto::{Request, Subnet};

/// Log target of the sleep/wake lines.
pub(crate) const LOG_TARGET: &str = "tincd::ondemand";

/// How long a packet waits for its route and tunnel key. Covers a meta
/// handshake plus `REQ_KEY` over a slow mobile link; past it the packet
/// takes the normal path (ICMP unreachable or drop).
pub(crate) const HOLD_TIMEOUT: Duration = Duration::from_secs(10);

/// Held-packet cap; beyond it packets take the normal path.
const HOLD_MAX: usize = 128;

struct Held {
    deadline: Instant,
    frame: Box<[u8]>,
}

/// Sleep/wake state. `Some` on the daemon iff `OnDemand = yes`.
#[expect(clippy::struct_excessive_bools)] // independent flags, not a state enum
pub(crate) struct OnDemand {
    pub(crate) asleep: bool,
    idle_timer: TimerHandle,
    hold_timer: TimerHandle,
    /// Set by a directed unicast packet in either direction ([`unicast`]),
    /// cleared by the idle check; `last_active` is when it was last seen.
    activity: bool,
    last_active: Instant,
    /// Start of the window in which unroutable packets are held.
    woke_at: Instant,
    held: VecDeque<Held>,
    /// Our doorbell (`Dormant::Mine`) while asleep.
    doorbell: Option<ConnId>,
    /// Asleep and after a (new) doorbell: the next capable `ConnectTo`
    /// peer to answer our handshake gets `DORMANT`.
    racing: bool,
    /// Peers that refused our doorbell since the last network change.
    refused: HashSet<String>,
    /// Whether a peer's last `ACK` to us announced `DOORBELL`; beats
    /// what the graph says.
    capable: HashMap<String, bool>,
    /// A doorbell died since the last `REQ_KEEPALIVE`.
    lost: bool,
    /// `PONG` deadline of the keepalive `PING` on the doorbell.
    pong_timer: TimerHandle,
}

impl OnDemand {
    pub(crate) fn new(timers: &mut Timers<TimerWhat>) -> Self {
        let now = timers.now();
        Self {
            asleep: true,
            idle_timer: timers.add(TimerWhat::OnDemandIdle),
            hold_timer: timers.add(TimerWhat::OnDemandHold),
            activity: false,
            last_active: now,
            woke_at: now,
            held: VecDeque::new(),
            doorbell: None,
            racing: false,
            refused: HashSet::new(),
            capable: HashMap::new(),
            lost: false,
            pong_timer: timers.add(TimerWhat::OnDemandPong),
        }
    }

    pub(crate) fn has_held(&self) -> bool {
        !self.held.is_empty()
    }

    /// Directed unicast passed through ([`unicast`]); keeps it awake.
    pub(crate) fn note_activity(&mut self) {
        self.activity = true;
    }

    /// A peer's `ACK` told whether it can hold our doorbell.
    pub(crate) fn learn(&mut self, name: &str, capable: bool) {
        if self.capable.get(name) != Some(&capable) {
            self.capable.insert(name.to_owned(), capable);
        }
    }
}

/// Whether a router-mode frame has a directed unicast destination: not
/// multicast (`224/4`, `ff00::/8`), `255.255.255.255`, the broadcast address of
/// a known IPv4 subnet, or IPv6 link-local. Only these wake an `OnDemand`
/// daemon or keep it awake, in either direction, so multicast discovery
/// (SSDP, MLD, LAN sync beacons) on a busy mesh cannot.
pub(crate) fn unicast(data: &[u8], subnets: &SubnetTree) -> bool {
    match ethertype(data) {
        Some(ETH_P_IP) => {
            let Some(&[a, b, c, d]) = data.get(30..34) else {
                return false;
            };
            let dst = Ipv4Addr::new(a, b, c, d);
            // 224/4 multicast and above (240/4, 255.255.255.255); an
            // ownerless subnet is a `BroadcastSubnet`.
            a < 224
                && !subnets.lookup_ipv4(dst, |_| true).is_some_and(|(s, owner)| {
                    owner.is_none()
                        || matches!(*s, Subnet::V4 { addr, prefix, .. }
                            if prefix <= 30 && dst.to_bits() == addr.to_bits() | (u32::MAX >> prefix))
                })
        }
        // ff00::/8 multicast, fe80::/10 link-local.
        Some(ETH_P_IPV6) => {
            matches!(data.get(38..40), Some(&[a, b]) if a != 0xff && !(a == 0xfe && b & 0xc0 == 0x80))
        }
        _ => false,
    }
}

/// `TCP 10.0.0.1:40000 -> 10.0.0.2:22` for the wake log: what woke the daemon.
pub(crate) fn describe(data: &[u8]) -> String {
    let v6 = |r: Range<usize>| {
        let b: [u8; 16] = data.get(r)?.try_into().ok()?;
        Some(IpAddr::from(b))
    };
    let (src, dst, proto, l4) = match (ethertype(data), data.get(14..)) {
        (
            Some(ETH_P_IP),
            Some(
                &[
                    vihl,
                    _,
                    _,
                    _,
                    _,
                    _,
                    _,
                    _,
                    _,
                    proto,
                    _,
                    _,
                    s0,
                    s1,
                    s2,
                    s3,
                    d0,
                    d1,
                    d2,
                    d3,
                    ..,
                ],
            ),
        ) => (
            IpAddr::from([s0, s1, s2, s3]),
            IpAddr::from([d0, d1, d2, d3]),
            proto,
            14 + usize::from(vihl & 0x0f) * 4,
        ),
        (Some(ETH_P_IPV6), _) => match (data.get(20), v6(22..38), v6(38..54)) {
            (Some(&nh), Some(src), Some(dst)) => (src, dst, nh, 54),
            _ => return "truncated IPv6 frame".into(),
        },
        (other, _) => return format!("non-IP or truncated frame (ethertype {other:04x?})"),
    };
    let name = match proto {
        1 => "ICMP",
        6 => "TCP",
        17 => "UDP",
        58 => "ICMPv6",
        _ => return format!("IP proto {proto} {src} -> {dst}"),
    };
    match data.get(l4..l4 + 4) {
        Some(&[a, b, c, d]) if proto == 6 || proto == 17 => {
            let sport = u16::from_be_bytes([a, b]);
            let dport = u16::from_be_bytes([c, d]);
            format!(
                "{name} {} -> {}",
                SocketAddr::new(src, sport),
                SocketAddr::new(dst, dport)
            )
        }
        Some(&[t, ..]) if proto == 1 || proto == 58 => format!("{name} {src} -> {dst} type {t}"),
        _ => format!("{name} {src} -> {dst}"),
    }
}

impl Daemon {
    /// Disarm the timers that would wake an idle daemon.
    pub(super) fn ondemand_disarm_timers(&mut self) {
        self.timers.del(&self.pingtimer);
        self.timers.del(&self.age_timer);
        self.timers.del(&self.periodictimer);
        self.timers.del(&self.keyexpire_timer);
    }

    /// Arm the periodic timers, then turn the doorbell back into our meta
    /// connection (`AWAKE`, no handshake) or, without one, dial every
    /// outgoing slot.
    pub(super) fn ondemand_wake(&mut self, why: &str) {
        let now = self.timers.now();
        let Some(od) = self.ondemand.as_mut() else {
            return;
        };
        if !od.asleep {
            return;
        }
        log::info!(target: LOG_TARGET, "Waking up: {why}");
        od.asleep = false;
        od.woke_at = now;
        od.last_active = now;
        od.activity = false;
        od.racing = false;
        let doorbell = od.doorbell.take();
        let check = self.idle_check_interval();
        if let Some(od) = &self.ondemand {
            self.timers.set(&od.idle_timer, check);
            self.timers.del(&od.pong_timer);
        }
        // The ping sweep reads a long gap as host suspend and would
        // close the conns we are about to open.
        self.last_periodic_run_time = clock::boottime();
        self.timers.set(&self.pingtimer, PING_SWEEP);
        self.timers.set(&self.age_timer, HOUSEKEEP_SWEEP);
        self.timers.set(&self.periodictimer, PERIODIC_TICK);
        self.timers.set(
            &self.keyexpire_timer,
            Duration::from_secs(u64::from(self.settings.keylifetime)),
        );
        match doorbell.filter(|&id| {
            self.conns
                .get(id)
                .is_some_and(|c| c.dormant == Dormant::Mine)
        }) {
            Some(id) => {
                let conn = self.conn_mut(id);
                conn.dormant = Dormant::No;
                conn.last_ping_time = now;
                let mut nw = conn.send(format_args!("{}", Request::Awake));
                nw |= self.activate(id);
                if nw {
                    self.maybe_set_write_any();
                }
            }
            None => self.ondemand_race(),
        }
    }

    /// Dial every idle `ConnectTo` slot at once. The first to reach
    /// ACK is the closest by handshake RTT (a LAN peer beats a far
    /// hub) and `ondemand_race_won` cancels the rest.
    fn ondemand_race(&mut self) {
        let oids: Vec<_> = self
            .outgoings
            .iter()
            .filter(|(_, o)| o.origin == OutOrigin::ConfigConnectTo)
            .map(|(oid, _)| oid)
            .collect();
        for oid in oids {
            if let Some(o) = self.outgoings.get_mut(oid) {
                o.timeout = 0;
            }
            self.setup_outgoing_connection(oid);
        }
    }

    /// `id` (a `ConnectTo` conn) just reached ACK: drop the other
    /// candidates, dialling or connected, and park their slots. One
    /// meta connection is enough; data goes direct over UDP.
    pub(super) fn ondemand_race_won(&mut self, id: ConnId) {
        if self.ondemand.as_ref().is_none_or(|od| od.asleep) {
            return;
        }
        let is_connect_to = |o: Option<OutgoingId>, outgoings: &SlotMap<OutgoingId, Outgoing>| {
            o.and_then(|oid| outgoings.get(oid))
                .is_some_and(|o| o.origin == OutOrigin::ConfigConnectTo)
        };
        if !self
            .conns
            .get(id)
            .is_some_and(|c| is_connect_to(c.outgoing, &self.outgoings))
        {
            return;
        }
        let losers: Vec<ConnId> = self
            .conns
            .iter()
            .filter(|&(cid, c)| cid != id && is_connect_to(c.outgoing, &self.outgoings))
            .map(|(cid, _)| cid)
            .collect();
        for o in self.outgoings.values_mut() {
            if o.origin == OutOrigin::ConfigConnectTo && o.state.conn() != Some(id) {
                o.state = OutState::Idle;
            }
        }
        for cid in losers {
            // Cleared so `terminate` does not redial the slot.
            if let Some(c) = self.conns.get_mut(cid) {
                c.outgoing = None;
            }
            self.terminate(cid);
        }
        if let Some(c) = self.conns.get(id) {
            log::info!(target: LOG_TARGET, "Using {} for meta traffic", c.name);
        }
    }

    /// The last `ConnectTo` conn died while awake: race all candidates
    /// again instead of retrying only the one that failed.
    pub(super) fn ondemand_conn_lost(&mut self) {
        if self.ondemand.as_ref().is_none_or(|od| od.asleep) {
            return;
        }
        // Only an ACKed conn counts: `terminate` may have redialled
        // the failed slot, which must not stop the race.
        let any_left = self.conns.values().any(|c| {
            c.active
                && c.outgoing
                    .and_then(|oid| self.outgoings.get(oid))
                    .is_some_and(|o| o.origin == OutOrigin::ConfigConnectTo)
        });
        if !any_left {
            self.ondemand_race();
        }
    }

    /// Close every peer connection but the doorbell, park the outgoing
    /// slots and disarm all timers. Control connections stay. The meta
    /// connection to a peer that can hold our doorbell (the `ConnectTo`
    /// race winner first) gets `DORMANT` instead of a close; without one,
    /// the capable candidates race for it.
    fn ondemand_sleep(&mut self) {
        log::info!(target: LOG_TARGET,
                   "No traffic for {} seconds, going to sleep", self.settings.idle_timeout);
        let keep = self
            .conns
            .iter()
            .filter(|(_, c)| c.active && c.peer_doorbell)
            .max_by_key(|(_, c)| c.outgoing.is_some())
            .map(|(id, _)| id);
        // Asleep first: `terminate` must not re-race. Idle slots do
        // not redial; dropping a `Backoff` handle cancels its timer.
        if let Some(od) = self.ondemand.as_mut() {
            od.asleep = true;
            od.doorbell = None;
            od.racing = false;
            od.refused.clear();
        }
        for o in self.outgoings.values_mut() {
            if keep.is_none() || o.state.conn() != keep {
                o.state = OutState::Idle;
            }
        }
        let peers: Vec<ConnId> = self
            .conns
            .iter()
            .filter(|&(id, c)| !c.control && Some(id) != keep)
            .map(|(id, _)| id)
            .collect();
        for id in peers {
            self.terminate(id);
        }
        self.ondemand_disarm_timers();
        if let Some(od) = self.ondemand.as_mut() {
            od.held.clear();
            self.timers.del(&od.idle_timer);
            self.timers.del(&od.hold_timer);
        }
        match keep {
            Some(id) => self.ondemand_ring_on(id),
            None => self.ondemand_doorbell_race(),
        }
    }

    /// Park the live meta conn `id` as our doorbell.
    fn ondemand_ring_on(&mut self, id: ConnId) {
        let conn = self.conn_mut(id);
        let name = conn.name.clone();
        let nw = conn.send(format_args!("{}", Request::Dormant));
        self.park(id, Dormant::Mine);
        if let Some(od) = self.ondemand.as_mut() {
            od.doorbell = Some(id);
            od.racing = false;
        }
        log::info!(target: LOG_TARGET, "Asking {name} to hold our doorbell");
        if nw {
            self.maybe_set_write_any();
        }
    }

    /// Whether `name` can hold our doorbell: its last `ACK` to us says
    /// so, or an edge pair in the graph carries `DOORBELL` both ways
    /// (which only two capable ends produce, see `ConnOptions::DOORBELL`),
    /// or we know nothing about it yet.
    fn can_ring(&self, name: &str) -> bool {
        if let Some(&known) = self.ondemand.as_ref().and_then(|od| od.capable.get(name)) {
            return known;
        }
        // Not in the graph (we just started, or have only slept since):
        // worth a dial, its ACK tells. In the graph, a capable node has an
        // edge pair carrying `DOORBELL` both ways.
        let Some(nid) = self
            .node_ids
            .get(name)
            .copied()
            .filter(|&n| !self.graph.node_edges(n).is_empty())
        else {
            return true;
        };
        let bit = ConnOptions::DOORBELL.bits();
        self.graph
            .node_edges(nid)
            .iter()
            .filter_map(|&e| self.graph.edge(e))
            .any(|e| {
                e.options & bit != 0
                    && e.reverse
                        .and_then(|r| self.graph.edge(r))
                        .is_some_and(|r| r.options & bit != 0)
            })
    }

    /// Asleep and in want of a doorbell: dial the idle `ConnectTo` slots
    /// of peers that may be capable and have not refused. The first
    /// capable one to answer the handshake gets `DORMANT`
    /// ([`Self::ondemand_doorbell_ack`]). Also right after start.
    pub(super) fn ondemand_doorbell_race(&mut self) {
        let Some(od) = self.ondemand.as_ref() else {
            return;
        };
        let oids: Vec<OutgoingId> = self
            .outgoings
            .iter()
            .filter(|(_, o)| {
                o.origin == OutOrigin::ConfigConnectTo
                    && matches!(o.state, OutState::Idle)
                    && !od.refused.contains(&o.node_name)
                    && self.can_ring(&o.node_name)
            })
            .map(|(oid, _)| oid)
            .collect();
        let in_flight = self.outgoings.values().any(|o| {
            o.origin == OutOrigin::ConfigConnectTo
                && !matches!(o.state, OutState::Idle)
                && o.state.conn() != od.doorbell
        });
        let racing = !oids.is_empty() || in_flight;
        if let Some(od) = self.ondemand.as_mut() {
            od.racing = racing;
        }
        if !racing {
            log::info!(target: LOG_TARGET, "No peer to hold our doorbell");
            return;
        }
        for oid in oids {
            self.setup_outgoing_connection(oid);
        }
    }

    /// Close `id` without redialling its slot.
    fn ondemand_drop(&mut self, id: ConnId) {
        if let Some(oid) = self.conns.get_mut(id).and_then(|c| c.outgoing.take())
            && let Some(o) = self.outgoings.get_mut(oid)
            && o.state.conn() == Some(id)
        {
            o.state = OutState::Idle;
        }
        self.terminate(id);
    }

    /// The peer's `ACK` on a conn dialled while asleep (ours is still
    /// unsent). The first capable one while racing becomes the doorbell:
    /// `DORMANT` is queued before our `ACK` and the other candidates and
    /// any older doorbell are closed. Anything else is closed; `false`.
    pub(super) fn ondemand_doorbell_ack(&mut self, id: ConnId) -> bool {
        let Some(conn) = self.conns.get(id) else {
            return false;
        };
        let name = conn.name.clone();
        let capable = conn.peer_doorbell;
        let Some(od) = self.ondemand.as_mut() else {
            return false;
        };
        if !capable || !od.racing {
            if !capable {
                log::info!(target: LOG_TARGET, "{name} cannot hold a doorbell");
            }
            self.ondemand_drop(id);
            if self
                .ondemand
                .as_ref()
                .is_some_and(|od| od.racing && od.doorbell.is_none())
            {
                self.ondemand_doorbell_race();
            }
            return false;
        }
        od.racing = false;
        let old = od.doorbell.replace(id);
        let conn = self.conn_mut(id);
        conn.dormant = Dormant::Mine;
        let _nw = conn.send(format_args!("{}", Request::Dormant));
        log::info!(target: LOG_TARGET, "Asking {name} to hold our doorbell");
        let is_connect_to = |o: Option<OutgoingId>, outgoings: &SlotMap<OutgoingId, Outgoing>| {
            o.and_then(|oid| outgoings.get(oid))
                .is_some_and(|o| o.origin == OutOrigin::ConfigConnectTo)
        };
        let losers: Vec<ConnId> = self
            .conns
            .iter()
            .filter(|&(cid, c)| {
                cid != id && (Some(cid) == old || is_connect_to(c.outgoing, &self.outgoings))
            })
            .map(|(cid, _)| cid)
            .collect();
        for o in self.outgoings.values_mut() {
            if o.origin == OutOrigin::ConfigConnectTo && o.state.conn() != Some(id) {
                o.state = OutState::Idle;
            }
        }
        for cid in losers {
            if let Some(c) = self.conns.get_mut(cid) {
                c.outgoing = None;
            }
            self.terminate(cid);
        }
        self.maybe_set_write_any();
        true
    }

    /// The relay's answer to our `DORMANT`. A refusal closes the conn;
    /// asleep, the next capable candidate is tried.
    pub(super) fn ondemand_dormant_reply(&mut self, id: ConnId, code: u32) {
        let Some(conn) = self.conns.get(id) else {
            return;
        };
        let name = conn.name.clone();
        if code == DORMANT_HELD {
            if conn.dormant == Dormant::Mine {
                log::info!(target: LOG_TARGET, "{name} holds our doorbell");
            }
            return;
        }
        log::info!(target: LOG_TARGET, "{name} refused to hold our doorbell");
        let Some(od) = self.ondemand.as_mut().filter(|od| od.asleep) else {
            self.terminate(id);
            return;
        };
        od.refused.insert(name);
        if od.doorbell == Some(id) {
            od.doorbell = None;
            od.racing = true;
        }
        self.ondemand_drop(id);
        if self
            .ondemand
            .as_ref()
            .is_some_and(|od| od.racing && od.doorbell.is_none())
        {
            self.ondemand_doorbell_race();
        }
    }

    /// `WAKE` from the relay holding our doorbell.
    pub(super) fn ondemand_rung(&mut self, id: ConnId) {
        let Some(conn) = self.conns.get(id) else {
            return;
        };
        if conn.dormant != Dormant::Mine
            || self
                .ondemand
                .as_ref()
                .is_none_or(|od| od.doorbell != Some(id))
        {
            return;
        }
        let why = format!("woken by relay {}", conn.name);
        self.ondemand_wake(&why);
    }

    /// `terminate` hook: if `id` was our doorbell, race for another one
    /// (the dead one's slot is already being redialled, with backoff).
    pub(super) fn ondemand_doorbell_closed(&mut self, id: ConnId) {
        let Some(od) = self.ondemand.as_mut() else {
            return;
        };
        if od.doorbell != Some(id) {
            return;
        }
        od.doorbell = None;
        od.lost = true;
        self.timers.del(&od.pong_timer);
        if od.asleep {
            log::info!(target: LOG_TARGET, "Doorbell connection lost");
            self.ondemand_doorbell_race();
        }
    }

    /// `REQ_RETRY` while asleep (the network changed): race the capable
    /// candidates again, the current doorbell's peer included; the
    /// winner replaces the old doorbell, which serves until then.
    /// Nothing wakes and no edge appears.
    pub(super) fn ondemand_retry(&mut self) {
        let Some(od) = self.ondemand.as_mut() else {
            return;
        };
        od.refused.clear();
        let doorbell = od.doorbell;
        // Dials begun on the old network may hang: start them over.
        let stale: Vec<ConnId> = self
            .conns
            .iter()
            .filter(|&(cid, c)| !c.control && Some(cid) != doorbell)
            .map(|(cid, _)| cid)
            .collect();
        for cid in stale {
            self.ondemand_drop(cid);
        }
        if let Some(c) = doorbell.and_then(|id| self.conns.get_mut(id)) {
            c.outgoing = None;
        }
        for o in self.outgoings.values_mut() {
            if o.origin == OutOrigin::ConfigConnectTo {
                o.timeout = 0;
                o.state = OutState::Idle;
            }
        }
        log::info!(target: LOG_TARGET, "Network changed, looking for the closest doorbell");
        self.ondemand_doorbell_race();
    }

    /// `REQ_KEEPALIVE`: one `PING` on the doorbell, closed if no `PONG`
    /// within `PingTimeout`. Without a doorbell, look for one. Answers
    /// `1` if a doorbell was lost since the last call or there is none.
    pub(super) fn ondemand_keepalive(&mut self) -> i32 {
        let now = self.timers.now();
        let timeout = Duration::from_secs(u64::from(self.settings.pingtimeout));
        let Some(od) = self.ondemand.as_mut() else {
            return 0;
        };
        let lost = mem::take(&mut od.lost);
        if !od.asleep {
            return i32::from(lost);
        }
        let Some(id) = od.doorbell else {
            if !od.racing {
                self.ondemand_doorbell_race();
            }
            return 1;
        };
        self.timers.set(&od.pong_timer, timeout);
        let Some(conn) = self.conns.get_mut(id) else {
            return 1;
        };
        conn.pinged = true;
        conn.last_ping_sent = Some(now);
        if conn.send(format_args!("{}", Request::Ping)) {
            self.maybe_set_write_any();
        }
        i32::from(lost)
    }

    /// The keepalive `PING` went unanswered: the doorbell is dead (a
    /// NAT dropped its mapping, the relay vanished).
    pub(super) fn on_ondemand_pong(&mut self) {
        let Some(id) = self.ondemand.as_ref().and_then(|od| od.doorbell) else {
            return;
        };
        if let Some(conn) = self.conns.get(id)
            && conn.pinged
        {
            log::info!(target: LOG_TARGET,
                       "{} did not answer the doorbell keepalive", conn.name);
            self.terminate(id);
        }
    }

    /// A quarter of `IdleTimeout`, at least 1s: sleep starts at most
    /// 25% late, and an awake daemon checks rarely.
    fn idle_check_interval(&self) -> Duration {
        Duration::from_secs(u64::from(self.settings.idle_timeout / 4).max(1))
    }

    /// A peer's packet was delivered to the device; directed unicast
    /// (not multicast or broadcast) counts as activity.
    pub(super) fn ondemand_inbound(&mut self, frame: &[u8]) {
        if let Some(od) = self.ondemand.as_mut()
            && unicast(frame, &self.subnets)
        {
            od.note_activity();
        }
    }

    /// Sleep after `IdleTimeout` without directed unicast in either
    /// direction. Multicast and broadcast (discovery beacons, MLD, SSDP)
    /// never count, so a chatty mesh cannot keep the radio up.
    pub(super) fn on_ondemand_idle(&mut self) {
        let now = self.timers.now();
        let idle = Duration::from_secs(u64::from(self.settings.idle_timeout));
        let check = self.idle_check_interval();
        let Some(od) = self.ondemand.as_mut() else {
            return;
        };
        if mem::take(&mut od.activity) || od.has_held() {
            od.last_active = now;
        }
        let quiet = now.saturating_duration_since(od.last_active);
        let Some(left) = idle.checked_sub(quiet).filter(|d| !d.is_zero()) else {
            self.ondemand_sleep();
            return;
        };
        let next = check.min(left);
        self.timers.set(&od.idle_timer, next);
    }

    /// Whether a device packet with this route must wait. A packet to a
    /// remote owner waits for the tunnel key unless it can ride the
    /// direct meta connection (the `PACKET 17` path in
    /// `send_sptps_packet`); an unroutable one waits only while the
    /// first connection after waking comes up.
    pub(super) fn must_wait(
        &self,
        result: &RouteResult<NodeId>,
        len: usize,
        unroutable_ok: bool,
    ) -> bool {
        match *result {
            RouteResult::Forward { to } if to != self.myself => {
                let tunnel = self.dp.tunnels.get(&to);
                if tunnel.is_some_and(|t| t.status.validkey) {
                    return false;
                }
                let direct = self.nodes.get(&to).is_some_and(|ns| ns.conn.is_some());
                !(direct && len > usize::from(tunnel.map_or(0, TunnelState::minmtu)))
            }
            RouteResult::Unreachable { .. } => unroutable_ok,
            _ => false,
        }
    }

    /// Kick the key exchange a waiting packet needs.
    pub(super) fn kick_tunnel(&mut self, result: &RouteResult<NodeId>) -> bool {
        match *result {
            RouteResult::Forward { to } => self.try_tx(to, true),
            _ => false,
        }
    }

    /// Device-packet hook in `forward_packet`, after routing. Wakes the
    /// daemon on unicast traffic; `true` means the packet was held.
    pub(super) fn ondemand_intercept(
        &mut self,
        result: &RouteResult<NodeId>,
        data: &[u8],
        nw: &mut bool,
    ) -> bool {
        if !unicast(data, &self.subnets) {
            return false;
        }
        if self.ondemand.as_ref().is_some_and(|od| od.asleep) {
            self.ondemand_wake(&format!("packet from the device: {}", describe(data)));
        }
        if let Some(od) = self.ondemand.as_mut() {
            od.note_activity();
        }
        let now = self.timers.now();
        let Some(od) = self.ondemand.as_ref() else {
            return false;
        };
        let in_window = now < od.woke_at + HOLD_TIMEOUT;
        if od.held.len() >= HOLD_MAX || !self.must_wait(result, data.len(), in_window) {
            return false;
        }
        *nw |= self.kick_tunnel(result);
        let deadline = now + HOLD_TIMEOUT;
        if let Some(od) = self.ondemand.as_mut() {
            if od.held.is_empty() {
                self.timers.set(&od.hold_timer, HOLD_TIMEOUT);
            }
            od.held.push_back(Held {
                deadline,
                frame: data.into(),
            });
        }
        true
    }

    /// Re-route held packets: send what can go, keep what still waits,
    /// and give expired ones the normal (ICMP/drop) treatment. Runs
    /// after each loop turn while anything is held, and on the hold
    /// timer.
    pub(super) fn ondemand_flush(&mut self) {
        let Some(od) = self.ondemand.as_mut() else {
            return;
        };
        let held = mem::take(&mut od.held);
        let now = self.timers.now();
        let mut keep = VecDeque::new();
        let mut nw = false;
        for mut h in held {
            let result = self.route_ip(&h.frame);
            if now < h.deadline && self.must_wait(&result, h.frame.len(), true) {
                nw |= self.kick_tunnel(&result);
                keep.push_back(h);
            } else {
                nw |= self.dispatch_route_result(result, &mut h.frame, None);
            }
        }
        if let Some(od) = self.ondemand.as_mut() {
            match keep.front() {
                Some(h) => self
                    .timers
                    .set(&od.hold_timer, h.deadline.saturating_duration_since(now)),
                None => self.timers.del(&od.hold_timer),
            }
            od.held = keep;
        }
        if nw {
            self.maybe_set_write_any();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(dst: [u8; 4]) -> Vec<u8> {
        let mut f = vec![0u8; 34];
        f[12..14].copy_from_slice(&ETH_P_IP.to_be_bytes());
        f[30..34].copy_from_slice(&dst);
        f
    }

    fn v6(dst: [u8; 2]) -> Vec<u8> {
        let mut f = vec![0u8; 54];
        f[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());
        f[38..40].copy_from_slice(&dst);
        f
    }

    /// The tree a node sees: its own /32, a /16 owned by a peer, and the
    /// built-in broadcast subnets.
    fn tree() -> SubnetTree {
        let mut t = SubnetTree::new();
        t.add("10.66.42.42/32".parse().unwrap(), "phone".into());
        t.add("10.66.0.0/16".parse().unwrap(), "hub".into());
        for s in ["255.255.255.255", "224.0.0.0/4", "ff00::/8"] {
            t.add_broadcast(s.parse().unwrap());
        }
        t
    }

    #[test]
    fn only_directed_unicast_counts() {
        let t = tree();
        assert!(unicast(&v4([10, 66, 42, 42]), &t));
        assert!(unicast(&v4([10, 66, 0, 1]), &t));
        assert!(
            unicast(&v4([192, 0, 2, 1]), &t),
            "unknown dst is still unicast"
        );
        assert!(!unicast(&v4([10, 66, 255, 255]), &t), "subnet broadcast");
        assert!(!unicast(&v4([224, 0, 0, 22]), &t), "IGMP");
        assert!(!unicast(&v4([239, 255, 255, 250]), &t), "SSDP");
        assert!(!unicast(&v4([255, 255, 255, 255]), &t));
        assert!(unicast(&v6([0x00, 0x42]), &t));
        assert!(!unicast(&v6([0xff, 0x12]), &t), "LAN discovery multicast");
        assert!(!unicast(&v6([0xff, 0x02]), &t), "MLD");
        assert!(!unicast(&v6([0xfe, 0x80]), &t), "link-local");
        assert!(unicast(&v6([0xfe, 0xc0]), &t));
        assert!(!unicast(&v4([10, 0, 0, 1])[..20], &t), "truncated");
    }

    #[test]
    fn describe_names_the_flow() {
        let mut f = vec![0u8; 38];
        f[12..14].copy_from_slice(&ETH_P_IP.to_be_bytes());
        f[14] = 0x45;
        f[23] = 6;
        f[26..30].copy_from_slice(&[10, 243, 0, 113]);
        f[30..34].copy_from_slice(&[10, 243, 0, 1]);
        f[34..38].copy_from_slice(&[0xa1, 0xc1, 0, 22]);
        assert_eq!(describe(&f), "TCP 10.243.0.113:41409 -> 10.243.0.1:22");
        f[23] = 1;
        f[34] = 8;
        assert_eq!(describe(&f), "ICMP 10.243.0.113 -> 10.243.0.1 type 8");
        let mut g = vec![0u8; 58];
        g[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());
        g[20] = 17;
        g[37] = 1;
        g[38] = 0x20;
        g[39] = 0x01;
        g[54..58].copy_from_slice(&[0x14, 0xe9, 0, 53]);
        assert_eq!(describe(&g), "UDP [::1]:5353 -> [2001::]:53");
    }
}
