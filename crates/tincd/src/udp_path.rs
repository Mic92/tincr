//! The UDP path to one peer. One owner, so the address, the
//! confirmation and the PMTU bounds always change together.

use std::mem;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use socket2::SockAddr;

use crate::pmtu::{MTU, PmtuAction, PmtuState};
use crate::underlay::UnderlayAddr;

/// Where the peer's UDP address came from. Only `Seen` identifies the
/// peer, so a hint must not displace it.
#[derive(Clone, Copy, Default)]
enum Endpoint {
    #[default]
    Unknown,
    Hint(UnderlayAddr),
    Seen {
        addr: UnderlayAddr,
        /// Listener the peer reached us on; replies leave from it.
        sock: u8,
        at: Instant,
    },
}

impl Endpoint {
    const fn addr(self) -> Option<UnderlayAddr> {
        match self {
            Self::Unknown => None,
            Self::Hint(addr) | Self::Seen { addr, .. } => Some(addr),
        }
    }
}

#[derive(Default)]
pub(crate) struct UdpPath {
    endpoint: Endpoint,
    pmtu: Option<PmtuState>,
    warned_at: Option<Instant>,
}

impl UdpPath {
    #[must_use]
    pub(crate) const fn underlay(&self) -> Option<UnderlayAddr> {
        self.endpoint.addr()
    }

    #[must_use]
    pub(crate) fn addr(&self) -> Option<SocketAddr> {
        self.underlay().map(UnderlayAddr::get)
    }

    /// Listener the peer last reached us on, 0 if none.
    #[must_use]
    pub(crate) const fn rx_sock(&self) -> u8 {
        match self.endpoint {
            Endpoint::Seen { sock, .. } => sock,
            _ => 0,
        }
    }

    /// Where an authenticated datagram came from within `window`. Unlike
    /// [`Self::confirmed`], it holds when our replies cannot reach the peer.
    #[must_use]
    pub(crate) fn authenticated_source(
        &self,
        now: Instant,
        window: Duration,
    ) -> Option<SocketAddr> {
        match self.endpoint {
            Endpoint::Seen { addr, at, .. } if now.saturating_duration_since(at) < window => {
                Some(addr.get())
            }
            _ => None,
        }
    }

    #[must_use]
    pub(crate) fn confirmed(&self) -> bool {
        self.pmtu.as_ref().is_some_and(|p| p.udp_confirmed)
    }

    #[must_use]
    pub(crate) const fn pmtu(&self) -> Option<&PmtuState> {
        self.pmtu.as_ref()
    }

    pub(crate) fn pmtu_mut(&mut self, now: Instant) -> &mut PmtuState {
        self.pmtu.get_or_insert_with(|| PmtuState::new(now, MTU))
    }

    /// `MTU` if unseeded.
    #[must_use]
    pub(crate) fn mtu(&self) -> u16 {
        self.pmtu.as_ref().map_or(MTU, PmtuState::effective_mtu)
    }

    #[must_use]
    pub(crate) fn minmtu(&self) -> u16 {
        self.pmtu.as_ref().map_or(0, |p| p.minmtu)
    }

    #[must_use]
    pub(crate) fn maxmtu(&self) -> u16 {
        self.pmtu.as_ref().map_or(MTU, |p| p.maxmtu)
    }

    /// Where data goes while the path is confirmed. `sock(addr, rx_sock)`
    /// picks the listener to send from.
    #[must_use]
    pub(crate) fn target(&self, sock: impl Fn(&SocketAddr, u8) -> u8) -> Option<(SockAddr, u8)> {
        let addr = self.addr().filter(|_| self.confirmed())?;
        Some((SockAddr::from(addr), sock(&addr, self.rx_sock())))
    }

    #[must_use]
    pub(crate) const fn addr_seen(&self) -> bool {
        matches!(self.endpoint, Endpoint::Seen { .. })
    }

    /// Proves only the peer→us leg, so it moves the address without
    /// confirming the path.
    pub(crate) fn on_authenticated_rx(
        &mut self,
        src: UnderlayAddr,
        sock: u8,
        now: Instant,
    ) -> bool {
        let moved = self.underlay() != Some(src) || self.rx_sock() != sock;
        self.endpoint = Endpoint::Seen {
            addr: src,
            sock,
            at: now,
        };
        moved
    }

    pub(crate) fn on_probe_reply(&mut self, len: u16, now: Instant) -> Vec<PmtuAction> {
        self.pmtu_mut(now).on_probe_reply(len, now)
    }

    /// `None` if we never probed, else whether it was already confirmed.
    pub(crate) fn on_meta_ack(&mut self, len: u16, now: Instant) -> Option<bool> {
        let p = self.pmtu.as_mut()?;
        let was = p.udp_confirmed;
        p.on_meta_ack(len, now).then_some(was)
    }

    pub(crate) fn on_emsgsize(&mut self, len: u16) -> Vec<PmtuAction> {
        self.pmtu
            .as_mut()
            .map_or_else(Vec::new, |p| p.on_emsgsize(len))
    }

    /// The kernel refused `dst`, which may be a probed edge candidate
    /// rather than the endpoint. Returns whether to warn (once per `interval`).
    pub(crate) fn on_unreachable(
        &mut self,
        dst: Option<SocketAddr>,
        now: Instant,
        interval: Duration,
    ) -> bool {
        if dst.is_some_and(|dst| self.addr() == Some(dst)) {
            self.forget_endpoint();
        }
        let warn = self
            .warned_at
            .is_none_or(|t| now.saturating_duration_since(t) >= interval);
        if warn {
            self.warned_at = Some(now);
        }
        warn
    }

    pub(crate) fn on_timeout(&mut self) {
        if let Some(p) = self.pmtu.as_mut() {
            p.on_udp_timeout();
        }
    }

    /// A seen address proves only the peer→us leg. Once probes to it
    /// went unanswered for `timeout` it is demoted to a hint, so edge
    /// addresses are explored and other hints may replace it.
    pub(crate) fn release_unanswered_seen(
        &mut self,
        now: Instant,
        timeout: Duration,
    ) -> Option<SocketAddr> {
        let Endpoint::Seen { addr, .. } = self.endpoint else {
            return None;
        };
        let p = self.pmtu.as_mut().filter(|p| !p.udp_confirmed)?;
        if now.saturating_duration_since(p.unanswered_since?) < timeout {
            return None;
        }
        p.unanswered_since = None;
        self.endpoint = Endpoint::Hint(addr);
        Some(addr.get())
    }

    /// Unconfirmed, and our probes went unanswered for `timeout`.
    #[must_use]
    pub(crate) fn unanswered_for(&self, now: Instant, timeout: Duration) -> bool {
        !self.confirmed()
            && self
                .pmtu
                .as_ref()
                .and_then(|p| p.unanswered_since)
                .is_some_and(|t| now.saturating_duration_since(t) >= timeout)
    }

    /// Gossip or relay hints can't displace a confirmed or seen address,
    /// which stops forged `REQ_KEY`s redirecting traffic.
    pub(crate) fn on_addr_hint(&mut self, addr: UnderlayAddr) -> bool {
        if self.confirmed() || self.addr_seen() || self.underlay() == Some(addr) {
            return false;
        }
        self.endpoint = Endpoint::Hint(addr);
        if let Some(p) = self.pmtu.as_mut() {
            p.reset_path();
        }
        true
    }

    pub(crate) fn reset(&mut self) {
        self.forget_endpoint();
        self.warned_at = None;
    }

    pub(crate) fn forget_endpoint(&mut self) {
        self.endpoint = Endpoint::Unknown;
        if let Some(p) = self.pmtu.as_mut() {
            p.reset_path();
        }
    }

    pub(crate) fn set_policy(&mut self, cap: u16, discovery: bool, now: Instant) {
        self.pmtu_mut(now).set_policy(cap, discovery);
    }

    pub(crate) fn set_provisional_mtu(&mut self, mtu: u16) {
        if let Some(p) = self.pmtu.as_mut() {
            p.mtu = mtu;
        }
    }

    pub(crate) fn note_recent_len(&mut self, len: u16) {
        if let Some(p) = self.pmtu.as_mut() {
            p.maxrecentlen = p.maxrecentlen.max(len);
        }
    }

    pub(crate) fn take_recent_len(&mut self) -> u16 {
        self.pmtu
            .as_mut()
            .map_or(0, |p| mem::take(&mut p.maxrecentlen))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn ua(s: &str) -> UnderlayAddr {
        UnderlayAddr::unchecked(addr(s))
    }

    #[test]
    fn invalidation_is_atomic() {
        type Kill = fn(&mut UdpPath, Instant);
        let now = Instant::now();
        let listeners = |_: &SocketAddr, _| 0;
        let confirmed = || {
            let mut p = UdpPath::default();
            p.on_authenticated_rx(ua("192.0.2.1:655"), 0, now);
            let pm = p.pmtu_mut(now);
            pm.ping_sent = true;
            let _ = pm.on_probe_reply(1400, now);
            pm.minmtu = 1400;
            pm.maxmtu = 1400;
            assert!(p.target(listeners).is_some());
            p
        };
        let cases: [(&str, Kill); 3] = [
            ("unreachable", |p, now| {
                p.on_unreachable(Some(addr("192.0.2.1:655")), now, Duration::ZERO);
            }),
            ("timeout", |p, _| p.on_timeout()),
            ("reset", |p, _| p.reset()),
        ];
        for (name, kill) in cases {
            let mut p = confirmed();
            kill(&mut p, now);
            assert!(!p.confirmed(), "{name}");
            assert_eq!(p.minmtu(), 0, "{name}");
            assert_eq!(p.maxmtu(), MTU, "{name}");
            assert!(p.target(listeners).is_none(), "{name}");
        }
    }

    /// Live on starkstrom→shodan: cold revalidation of a path converged
    /// at 1399 kept `mtu`, a relayed `MTU_INFO` hint then set `mtu` to
    /// 989/1009 while our own probes had already proven 1003/1012
    /// (`pmtu 989 (min 1003 max 1439)`). `mtu` gates the frag-needed
    /// ICMP and MSS clamp in `route`, so hearsay below our measurement
    /// must not stick, neither set after nor before the minmtu raise.
    #[test]
    fn provisional_mtu_never_below_measured_minmtu() {
        let now = Instant::now();
        let mut p = UdpPath::default();
        p.on_authenticated_rx(ua("192.0.2.1:655"), 0, now);
        let pm = p.pmtu_mut(now);
        pm.ping_sent = true;
        let _ = pm.on_probe_reply(1399, now);
        pm.mtu = 1399;
        pm.minmtu = 1399;
        pm.maxmtu = 1399;
        p.on_timeout();
        assert_eq!(p.mtu(), 1399, "mtu survives rediscovery");

        // Probe reply first, hint second.
        let _ = p.pmtu_mut(now).on_probe_reply(1003, now);
        p.set_provisional_mtu(989);
        assert_eq!((p.mtu(), p.minmtu()), (1003, 1003));

        // Hint first, probe reply second.
        p.set_provisional_mtu(1009);
        assert_eq!(p.mtu(), 1009);
        let _ = p.pmtu_mut(now).on_probe_reply(1012, now);
        assert_eq!((p.mtu(), p.minmtu()), (1012, 1012));

        // Same for the meta-channel ack (tincr extension).
        p.pmtu_mut(now).ping_sent = true;
        assert_eq!(p.on_meta_ack(1020, now), Some(true));
        assert_eq!((p.mtu(), p.minmtu()), (1020, 1020));
    }

    #[test]
    fn hint_does_not_displace_confirmed_addr() {
        let now = Instant::now();
        let mut p = UdpPath::default();
        assert!(p.on_addr_hint(ua("192.0.2.1:655")));
        assert!(p.on_addr_hint(ua("192.0.2.2:655")));
        p.on_authenticated_rx(ua("192.0.2.1:655"), 0, now);
        assert!(!p.on_addr_hint(ua("198.51.100.7:655")));
        assert_eq!(p.addr(), Some(addr("192.0.2.1:655")));

        p.on_unreachable(Some(addr("192.0.2.1:655")), now, Duration::ZERO);
        assert!(p.on_addr_hint(ua("198.51.100.7:655")));
        assert_eq!(p.minmtu(), 0);
    }

    #[test]
    fn unanswered_seen_addr_is_released() {
        let now = Instant::now();
        let timeout = Duration::from_secs(30);
        let seen = addr("192.0.2.1:655");
        let mut p = UdpPath::default();
        p.on_authenticated_rx(ua("192.0.2.1:655"), 0, now);
        p.pmtu_mut(now).on_udp_probe_attempt(now, true);
        assert_eq!(p.release_unanswered_seen(now + timeout / 2, timeout), None);
        assert!(!p.on_addr_hint(ua("198.51.100.7:655")));

        assert_eq!(
            p.release_unanswered_seen(now + timeout, timeout),
            Some(seen)
        );
        assert_eq!(p.addr(), Some(seen));
        assert!(p.on_addr_hint(ua("198.51.100.7:655")));
    }

    #[test]
    fn rebinding_moves_the_target() {
        let now = Instant::now();
        let listeners = |_: &SocketAddr, _| 0;
        let mut p = UdpPath::default();
        assert!(p.on_authenticated_rx(ua("192.0.2.1:655"), 0, now));
        assert!(!p.on_authenticated_rx(ua("192.0.2.1:655"), 0, now));
        let pm = p.pmtu_mut(now);
        pm.ping_sent = true;
        let _ = pm.on_probe_reply(18, now);
        assert!(p.on_authenticated_rx(ua("192.0.2.1:40000"), 0, now));
        assert_eq!(
            p.target(listeners).and_then(|(sa, _)| sa.as_socket()),
            Some(addr("192.0.2.1:40000"))
        );
        assert!(p.on_authenticated_rx(ua("192.0.2.1:40000"), 1, now));
        assert_eq!(p.target(|_, hint| hint).map(|(_, s)| s), Some(1));
    }

    #[test]
    fn policy_caps_every_reset() {
        let now = Instant::now();
        let mut p = UdpPath::default();
        p.set_policy(1400, true, now);
        assert_eq!(p.maxmtu(), 1400);
        let _ = p.on_probe_reply(18, now);
        p.on_timeout();
        assert_eq!(p.maxmtu(), 1400);
        let _ = p.on_probe_reply(1500, now);
        assert!(p.maxmtu() <= 1400);
        p.reset();
        assert_eq!(p.maxmtu(), 1400);
    }

    #[test]
    fn no_discovery_pins_at_cap() {
        let now = Instant::now();
        let mut p = UdpPath::default();
        p.set_policy(1400, false, now);
        assert_eq!(p.minmtu(), 0);
        p.pmtu_mut(now).ping_sent = true;
        let _ = p.on_probe_reply(18, now);
        assert_eq!((p.minmtu(), p.maxmtu(), p.mtu()), (1400, 1400, 1400));
        assert_eq!(p.pmtu_mut(now).tick(now, Duration::ZERO), []);
    }

    #[test]
    fn unreachable_candidate_keeps_endpoint() {
        let now = Instant::now();
        let mut p = UdpPath::default();
        assert!(p.on_addr_hint(ua("198.51.100.7:40000")));
        p.on_unreachable(Some(addr("[2001:db8::1]:655")), now, Duration::ZERO);
        assert_eq!(p.addr(), Some(addr("198.51.100.7:40000")));
        p.on_unreachable(Some(addr("198.51.100.7:40000")), now, Duration::ZERO);
        assert_eq!(p.addr(), None);
    }

    #[test]
    fn authenticated_source_needs_recent_rx() {
        let now = Instant::now();
        let window = Duration::from_secs(30);
        let mut p = UdpPath::default();
        assert!(p.on_addr_hint(ua("192.0.2.1:655")));
        assert_eq!(p.authenticated_source(now, window), None);
        p.on_authenticated_rx(ua("192.0.2.1:655"), 0, now);
        assert!(!p.confirmed());
        assert_eq!(
            p.authenticated_source(now, window),
            Some(addr("192.0.2.1:655"))
        );
        assert_eq!(p.authenticated_source(now + window, window), None);
    }
}
