//! Relay side of the `OnDemand` doorbell (`docs/design/ondemand.md`).
//!
//! Every router-mode node that is not itself `OnDemand` announces
//! `ConnOptions::DOORBELL` and holds up to [`MAX_DORMANT`] dormant meta
//! connections of sleeping nodes. While one is held the relay announces the
//! sleeper's subnets (only those the graph already attributes to it) as its
//! own at a worse weight, so the mesh routes them here. Directed unicast for
//! them is held, bounded by count, bytes and [`HOLD_TIMEOUT`], and rings
//! `WAKE`; after `AWAKE` the conn is an ordinary meta connection again, the
//! fallback subnets go away, and the held packets follow the sleeper's own
//! route. Multicast and broadcast never ring.

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
#[cfg(debug_assertions)]
use std::env;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str;
use std::time::{Duration, Instant};

use tinc_proto::{Request, Subnet};

use super::ondemand::{HOLD_TIMEOUT, LOG_TARGET, describe, unicast};
use super::{ConnId, Daemon, RoutingMode, TimerWhat, parse_subnets_from_config};
use crate::conn::Dormant;
use crate::dispatch::{ConnOptions, DispatchError};
use crate::event::{TimerHandle, Timers};
use crate::graph::NodeId;
use crate::keys;
use crate::packet::{ETH_P_IP, ETH_P_IPV6, ethertype};
use crate::route_decide::{
    ICMP_DEST_UNREACH, ICMP_NET_UNREACH, ICMP6_DST_UNREACH, ICMP6_DST_UNREACH_NOROUTE, RouteResult,
};
use crate::subnet_tree;

/// Dormant connections one relay holds; each costs a socket, SPTPS state
/// and a bounded hold queue. Past it `DORMANT` is refused.
pub(crate) const MAX_DORMANT: usize = 100;

/// [`MAX_DORMANT`]; debug builds take `TINCD_MAX_DORMANT` from the
/// environment so the netns tests can fill a relay without a hundred
/// sleepers. Release builds have no knob.
fn max_dormant() -> usize {
    #[cfg(debug_assertions)]
    if let Some(n) = env::var("TINCD_MAX_DORMANT")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        return n;
    }
    MAX_DORMANT
}

/// A held doorbell without any traffic (the sleeper's keepalive `PING`)
/// for this long is closed; keepalive intervals stay well below it.
pub(crate) const DORMANT_TIMEOUT: Duration = Duration::from_hours(2);

/// Fallback subnets are announced this much worse than the sleeper's own,
/// so its own win the moment it is reachable again.
const FALLBACK_WEIGHT: i32 = 1000;

/// Per-sleeper hold bounds; beyond them packets get ICMP unreachable.
const HOLD_PACKETS: usize = 64;
const HOLD_BYTES: usize = 128 * 1024;

/// `WAKE` is sent again for new traffic if the sleeper has not woken
/// within this long (a lost wake-up, or a sleeper still on its way).
const WAKE_REPEAT: Duration = Duration::from_secs(3);

/// `DORMANT` answer codes.
pub(crate) const DORMANT_HELD: u32 = 0;
pub(crate) const DORMANT_REFUSED: u32 = 1;

struct Sleeper {
    node: NodeId,
    name: String,
    /// What we announce on its behalf, as added to our subnet tree.
    fallback: Vec<Subnet>,
    rung: Option<Instant>,
}

struct Held {
    deadline: Instant,
    from: Option<NodeId>,
    frame: Box<[u8]>,
}

/// Held doorbells and the packets waiting for their sleepers.
pub(crate) struct Doorbells {
    sleepers: HashMap<ConnId, Sleeper>,
    /// Keyed by sleeper, outliving the doorbell: after `AWAKE` the
    /// packets wait for the sleeper's route and key.
    held: HashMap<NodeId, VecDeque<Held>>,
    hold_timer: TimerHandle,
}

impl Doorbells {
    pub(crate) fn new(timers: &mut Timers<TimerWhat>) -> Self {
        Self {
            sleepers: HashMap::new(),
            held: HashMap::new(),
            hold_timer: timers.add(TimerWhat::DoorbellHold),
        }
    }

    pub(crate) fn has_held(&self) -> bool {
        !self.held.is_empty()
    }

    /// The sleeper (doorbell conn) whose fallback subnet covers `dst`.
    fn covering(&self, dst: IpAddr) -> Option<ConnId> {
        self.sleepers
            .iter()
            .find(|(_, s)| s.fallback.iter().any(|f| subnet_tree::covers(f, dst)))
            .map(|(&id, _)| id)
    }
}

/// Destination IP of a router-mode frame.
fn dst_addr(data: &[u8]) -> Option<IpAddr> {
    match ethertype(data)? {
        ETH_P_IP => {
            let b: [u8; 4] = data.get(30..34)?.try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(b)))
        }
        ETH_P_IPV6 => {
            let b: [u8; 16] = data.get(38..54)?.try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(b)))
        }
        _ => None,
    }
}

/// What `route()` says for an unreachable owner.
fn unreachable(data: &[u8]) -> RouteResult<NodeId> {
    if ethertype(data) == Some(ETH_P_IPV6) {
        RouteResult::Unreachable {
            icmp_type: ICMP6_DST_UNREACH,
            icmp_code: ICMP6_DST_UNREACH_NOROUTE,
        }
    } else {
        RouteResult::Unreachable {
            icmp_type: ICMP_DEST_UNREACH,
            icmp_code: ICMP_NET_UNREACH,
        }
    }
}

fn with_weight(s: Subnet, weight: i32) -> Subnet {
    match s {
        Subnet::V4 { addr, prefix, .. } => Subnet::V4 {
            addr,
            prefix,
            weight,
        },
        Subnet::V6 { addr, prefix, .. } => Subnet::V6 {
            addr,
            prefix,
            weight,
        },
        Subnet::Mac { addr, .. } => Subnet::Mac { addr, weight },
    }
}

impl Daemon {
    /// `DORMANT`. On an `OnDemand` node it is the relay's answer to ours;
    /// anywhere else a peer asks us to hold its doorbell. Before the
    /// peer's `ACK` the answer waits for it ([`Self::dormant_hold`]).
    pub(super) fn on_dormant(&mut self, id: ConnId, body: &[u8]) -> Result<bool, DispatchError> {
        if self.ondemand.is_some() {
            let code = body
                .split(u8::is_ascii_whitespace)
                .filter(|t| !t.is_empty())
                .nth(1)
                .and_then(|t| str::from_utf8(t).ok()?.parse::<u32>().ok())
                .ok_or(DispatchError::UnknownRequest)?;
            self.ondemand_dormant_reply(id, code);
            return Ok(false);
        }
        let conn = self.conn_mut(id);
        if conn.dormant != Dormant::No {
            return Ok(false);
        }
        if !conn.active {
            // Pre-`ACK` (the gate lets nothing else through): the
            // conn never becomes active.
            conn.dormant = Dormant::Asked;
            return Ok(false);
        }
        if !self.can_hold() {
            return Ok(self.refuse_dormant(id));
        }
        self.park(id, Dormant::Held);
        Ok(self.hold_sleeper(id))
    }

    /// The `ACK` after a pre-`ACK` `DORMANT`: hold the conn as a
    /// doorbell or refuse. A refused conn stays in limbo, neither active
    /// nor held, until the sleeper closes it or the auth timeout does.
    pub(super) fn dormant_hold(&mut self, id: ConnId) -> bool {
        if let Some(conn) = self.conns.get_mut(id)
            && mem::take(&mut conn.counted_pending)
        {
            self.pending_meta = self.pending_meta.saturating_sub(1);
        }
        if !self.can_hold() {
            return self.refuse_dormant(id);
        }
        let now = self.timers.now();
        let conn = self.conn_mut(id);
        conn.dormant = Dormant::Held;
        conn.last_ping_time = now;
        self.hold_sleeper(id)
    }

    fn can_hold(&self) -> bool {
        self.myself_options.contains(ConnOptions::DOORBELL)
            && self.settings.routing_mode == RoutingMode::Router
            && self.doorbells.sleepers.len() < max_dormant()
    }

    fn refuse_dormant(&mut self, id: ConnId) -> bool {
        let held = self.doorbells.sleepers.len();
        let conn = self.conn_mut(id);
        log::info!(target: LOG_TARGET,
                   "Refusing to hold a doorbell for {} ({held} held)", conn.name);
        conn.send(format_args!("{} {DORMANT_REFUSED}", Request::Dormant))
    }

    /// Register the parked conn `id` and announce its owner's subnets as
    /// ours. A newer doorbell from the same node replaces the old one.
    fn hold_sleeper(&mut self, id: ConnId) -> bool {
        let name = self.conn(id).name.clone();
        let older: Vec<ConnId> = self
            .doorbells
            .sleepers
            .iter()
            .filter(|&(&cid, s)| cid != id && s.name == name)
            .map(|(&cid, _)| cid)
            .collect();
        for cid in older {
            self.terminate(cid);
        }
        let node = self.lookup_or_add_node(&name);
        self.doorbells.sleepers.insert(
            id,
            Sleeper {
                node,
                name: name.clone(),
                fallback: Vec::new(),
                rung: None,
            },
        );
        let mut nw = false;
        // The graph's view of the sleeper, plus what our own hosts/ file
        // grants it: a sleeper that has not been active since the mesh
        // came up has gossiped no subnets. Never what the sleeper claims.
        let mut own = self.subnets.owned_by(&name);
        own.extend(parse_subnets_from_config(
            &keys::read_host_config(&self.hosts, &name),
            &name,
        ));
        for s in own {
            nw |= self.add_fallback(id, s);
        }
        let count = self
            .doorbells
            .sleepers
            .get(&id)
            .map_or(0, |s| s.fallback.len());
        log::info!(target: LOG_TARGET,
                   "Holding a doorbell for {name}, standing in for {count} subnets");
        nw | self
            .conn_mut(id)
            .send(format_args!("{} {DORMANT_HELD}", Request::Dormant))
    }

    /// Announce `own` (a subnet of the sleeper on `id`) as ours.
    fn add_fallback(&mut self, id: ConnId, own: Subnet) -> bool {
        if matches!(own, Subnet::Mac { .. }) {
            return false;
        }
        let fb = with_weight(own, own.weight().saturating_add(FALLBACK_WEIGHT));
        let myname = self.name.clone();
        if self.subnets.contains(&fb, &myname) {
            return false;
        }
        let Some(s) = self.doorbells.sleepers.get_mut(&id) else {
            return false;
        };
        s.fallback.push(fb);
        self.add_subnet(fb, myname.clone());
        self.tx_snap_refresh_subnets();
        let mut nw = false;
        for cid in self.broadcast_targets(None) {
            nw |= self.send_subnet(cid, Request::AddSubnet, &myname, &fb);
        }
        nw
    }

    fn withdraw_fallback(&mut self, fb: &Subnet) -> bool {
        let myname = self.name.clone();
        if !self.subnets.del(fb, &myname) {
            return false;
        }
        self.tx_snap_refresh_subnets();
        let mut nw = false;
        for cid in self.broadcast_targets(None) {
            nw |= self.send_subnet(cid, Request::DelSubnet, &myname, fb);
        }
        nw
    }

    /// The held doorbell `id` ended (`AWAKE` or close): withdraw what
    /// we announced for it. Held packets stay and follow the new route.
    pub(super) fn dormant_release(&mut self, id: ConnId, name: &str) {
        let Some(s) = self.doorbells.sleepers.remove(&id) else {
            return;
        };
        log::info!(target: LOG_TARGET, "No longer holding a doorbell for {name}");
        for fb in &s.fallback {
            let _nw = self.withdraw_fallback(fb);
        }
        self.maybe_set_write_any();
    }

    /// `AWAKE` on a held doorbell: it is an ordinary meta conn again.
    pub(super) fn on_awake(&mut self, id: ConnId) -> bool {
        if self.conn(id).dormant != Dormant::Held {
            return false;
        }
        let name = self.conn(id).name.clone();
        log::info!(target: LOG_TARGET, "{name} is awake");
        self.dormant_release(id, &name);
        self.conn_mut(id).dormant = Dormant::No;
        self.activate(id)
    }

    /// Gossip added `subnet` for `owner`: stand in for it too while we
    /// hold `owner`'s doorbell (we may have been restarted and learnt
    /// the sleeper's subnets only after it parked here).
    pub(super) fn doorbell_subnet_added(&mut self, owner: &str, subnet: Subnet) -> bool {
        let ids: Vec<ConnId> = self
            .doorbells
            .sleepers
            .iter()
            .filter(|(_, s)| s.name == owner)
            .map(|(&id, _)| id)
            .collect();
        let mut nw = false;
        for id in ids {
            nw |= self.add_fallback(id, subnet);
        }
        nw
    }

    /// Gossip removed `subnet` from `owner`: so do we.
    pub(super) fn doorbell_subnet_removed(&mut self, owner: &str, subnet: &Subnet) -> bool {
        let mut gone = Vec::new();
        for s in self.doorbells.sleepers.values_mut() {
            if s.name != owner {
                continue;
            }
            s.fallback.retain(|fb| {
                let same = with_weight(*fb, subnet.weight()) == *subnet;
                if same {
                    gone.push(*fb);
                }
                !same
            });
        }
        let mut nw = false;
        for fb in &gone {
            nw |= self.withdraw_fallback(fb);
        }
        nw
    }

    /// A packet routed to us: if it is for a sleeper we hold, hold it
    /// and ring (directed unicast) or drop it (anything else). `None`
    /// means not ours to handle.
    pub(super) fn doorbell_intercept(&mut self, data: &[u8], from: Option<NodeId>) -> Option<bool> {
        if self.doorbells.sleepers.is_empty() {
            return None;
        }
        let id = self.doorbells.covering(dst_addr(data)?)?;
        if !unicast(data, &self.subnets) {
            return Some(false);
        }
        let now = self.timers.now();
        let s = self.doorbells.sleepers.get_mut(&id)?;
        let node = s.node;
        let ring = s
            .rung
            .is_none_or(|t| now.saturating_duration_since(t) >= WAKE_REPEAT);
        if ring {
            s.rung = Some(now);
            log::info!(target: LOG_TARGET, "Waking {}: {}", s.name, describe(data));
        }
        let queue = self.doorbells.held.entry(node).or_default();
        let bytes: usize = queue.iter().map(|h| h.frame.len()).sum();
        let mut nw = false;
        if queue.len() >= HOLD_PACKETS || bytes + data.len() > HOLD_BYTES {
            let mut frame = data.to_vec();
            nw |= self.dispatch_route_result(unreachable(data), &mut frame, from);
        } else {
            queue.push_back(Held {
                deadline: now + HOLD_TIMEOUT,
                from,
                frame: data.into(),
            });
            if self
                .doorbells
                .held
                .values()
                .map(VecDeque::len)
                .sum::<usize>()
                == 1
            {
                self.timers.set(&self.doorbells.hold_timer, HOLD_TIMEOUT);
            }
        }
        if ring {
            nw |= self.conn_mut(id).send(format_args!("{}", Request::Wake));
        }
        Some(nw)
    }

    /// Re-route held packets: forward what can go now, keep what still
    /// waits for its sleeper, and give expired ones ICMP unreachable.
    /// Runs after each loop turn while anything is held, and on the hold
    /// timer.
    pub(super) fn doorbell_flush(&mut self) {
        let now = self.timers.now();
        let held = mem::take(&mut self.doorbells.held);
        let mut keep: HashMap<NodeId, VecDeque<Held>> = HashMap::new();
        let mut next: Option<Instant> = None;
        let mut nw = false;
        for (node, queue) in held {
            for mut h in queue {
                let result = self.route_ip(&h.frame);
                let parked = matches!(result, RouteResult::Forward { to } if to == self.myself)
                    && dst_addr(&h.frame)
                        .and_then(|d| self.doorbells.covering(d))
                        .is_some();
                let wait = parked || self.must_wait(&result, h.frame.len(), true);
                if now < h.deadline && wait {
                    if !parked {
                        nw |= self.kick_tunnel(&result);
                    }
                    next = Some(next.map_or(h.deadline, |n| n.min(h.deadline)));
                    keep.entry(node).or_default().push_back(h);
                } else if parked {
                    nw |= self.dispatch_route_result(unreachable(&h.frame), &mut h.frame, h.from);
                } else {
                    nw |= self.dispatch_route_result(result, &mut h.frame, h.from);
                }
            }
        }
        // Dispatching cannot hold again (a parked packet takes the ICMP
        // branch), but keep anything that arrived meanwhile.
        for (node, queue) in mem::replace(&mut self.doorbells.held, keep) {
            self.doorbells.held.entry(node).or_default().extend(queue);
        }
        match next {
            Some(t) => self
                .timers
                .set(&self.doorbells.hold_timer, t.saturating_duration_since(now)),
            None => self.timers.del(&self.doorbells.hold_timer),
        }
        if nw {
            self.maybe_set_write_any();
        }
    }
}
