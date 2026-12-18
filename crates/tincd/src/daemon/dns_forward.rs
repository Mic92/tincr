//! `DNSForward`: queries the DNS stub does not own (`dns::owns`) are
//! relayed over plain UDP to upstream resolvers.
//!
//! One unconnected socket per address family, opened on first use and
//! sent from like any other daemon socket (on Android tincd's app is
//! excluded from its own VPN, so this reaches the real network). Each
//! query goes to every upstream under a fresh random ID; the first
//! answer from a current upstream whose ID is in flight goes back to
//! the client from `DNSAddress`, with the client's ID. Later answers
//! find no entry and are dropped. At most [`MAX_INFLIGHT`] entries,
//! expired after [`TIMEOUT`]; a lost query is the client's to retry.
//! Upstreams that miss the timeout are logged, at most once a minute
//! each.
//!
//! No TCP: a truncated (TC) answer passes through as is, and the
//! client's TCP retry to `DNSAddress` gets the normal route treatment
//! (ICMP unreachable unless a node owns the address).
//!
//! Nothing here touches `OnDemand`: forwarding neither wakes a sleeping
//! daemon nor counts as activity.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io;
use std::mem;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

use rand_core::Rng;
use tinc_crypto::os_rng;

use super::{Daemon, IoWhat};
use crate::dns::Client;
use crate::event::Io;
use crate::wire::array;

/// Past this an unanswered query may be evicted.
const TIMEOUT: Duration = Duration::from_secs(5);
/// Queries in flight; more are dropped until some are answered or expire.
const MAX_INFLIGHT: usize = 256;
/// Largest answer relayed. Clients advertise at most this as EDNS size;
/// a bigger datagram would arrive cut and is dropped.
const MAX_ANSWER: usize = 4096;

/// Upstreams that missed [`TIMEOUT`] are logged at most this often each.
const WARN_EVERY: Duration = Duration::from_mins(1);

struct Pending {
    client: Client,
    /// The client's query ID.
    id: u16,
    /// Ethernet header of the query, for the reply's MACs.
    eth: [u8; 14],
    deadline: Instant,
    /// Upstreams that have not answered yet. The entry lives until all
    /// have or the deadline passes; only the first answer is relayed.
    waiting: Vec<SocketAddr>,
    answered: bool,
}

/// Forwarding state; idle (no sockets) until the first relayed query.
#[derive(Default)]
pub(crate) struct DnsForward {
    /// IPv4 and IPv6 socket; registered for life once open.
    socks: [Option<UdpSocket>; 2],
    /// By the ID sent upstream.
    inflight: HashMap<u16, Pending>,
    /// When each silent upstream was last logged.
    warned: HashMap<SocketAddr, Instant>,
}

impl DnsForward {
    /// Drop entries past their deadline and return the upstreams that
    /// left one unanswered, each at most once per [`WARN_EVERY`]. Runs
    /// when the next query is forwarded rather than on a timer, so a
    /// sleeping `OnDemand` daemon keeps no timer armed for it.
    fn expire(&mut self, now: Instant) -> Vec<SocketAddr> {
        let mut silent = Vec::new();
        self.inflight.retain(|_, p| {
            if p.deadline > now {
                return true;
            }
            for &up in &p.waiting {
                if !silent.contains(&up) {
                    silent.push(up);
                }
            }
            false
        });
        self.warned
            .retain(|_, t| now.saturating_duration_since(*t) < WARN_EVERY);
        silent.retain(|up| match self.warned.entry(*up) {
            Entry::Occupied(_) => false,
            Entry::Vacant(v) => {
                v.insert(now);
                true
            }
        });
        silent
    }
}

impl Daemon {
    /// Relay `query`, which `client` sent in `frame`, to every upstream.
    pub(super) fn dns_forward(
        &mut self,
        upstreams: &[SocketAddr],
        frame: &[u8],
        client: Client,
        query: &[u8],
    ) {
        let now = self.timers.now();
        for up in self.dns_fwd.expire(now) {
            log::warn!(target: "tincd::dns",
                       "DNSForward upstream {up} did not answer within {}s", TIMEOUT.as_secs());
        }
        let inflight = &mut self.dns_fwd.inflight;
        let (Some(&[a, b]), Some(&eth)) = (query.get(..2), array::<14>(frame, 0)) else {
            return;
        };
        if inflight.len() >= MAX_INFLIGHT {
            log::debug!(target: "tincd::dns", "{MAX_INFLIGHT} queries in flight, dropping one");
            return;
        }
        let id = loop {
            let mut r = [0u8; 2];
            os_rng().fill_bytes(&mut r);
            let id = u16::from_be_bytes(r);
            if !inflight.contains_key(&id) {
                break id;
            }
        };
        inflight.insert(
            id,
            Pending {
                client,
                id: u16::from_be_bytes([a, b]),
                eth,
                deadline: now + TIMEOUT,
                waiting: upstreams.to_vec(),
                answered: false,
            },
        );
        let mut out = query.to_vec();
        if let Some(h) = out.get_mut(..2) {
            h.copy_from_slice(&id.to_be_bytes());
        }
        for &up in upstreams {
            let Some(sock) = self.dns_fwd_socket(up.is_ipv6()) else {
                continue;
            };
            if let Err(e) = sock.send_to(&out, up) {
                log::debug!(target: "tincd::dns", "forward to {up}: {e}");
            }
        }
    }

    /// The socket for one family, opened and registered on first use.
    fn dns_fwd_socket(&mut self, v6: bool) -> Option<&UdpSocket> {
        let i = usize::from(v6);
        if self.dns_fwd.socks.get(i)?.is_none() {
            let any: SocketAddr = if v6 {
                (Ipv6Addr::UNSPECIFIED, 0).into()
            } else {
                (Ipv4Addr::UNSPECIFIED, 0).into()
            };
            let opened = UdpSocket::bind(any).and_then(|s| {
                s.set_nonblocking(true)?;
                self.ev
                    .add(s.as_fd(), Io::Read, IoWhat::DnsUpstream(u8::from(v6)))?;
                Ok(s)
            });
            match opened {
                Ok(s) => *self.dns_fwd.socks.get_mut(i)? = Some(s),
                Err(e) => {
                    log::debug!(target: "tincd::dns", "forwarding socket {any}: {e}");
                    return None;
                }
            }
        }
        self.dns_fwd.socks.get(i)?.as_ref()
    }

    /// Answers on socket `i`: back to their clients.
    pub(super) fn on_dns_upstream(&mut self, i: u8) {
        let mut buf = [0u8; MAX_ANSWER + 1];
        loop {
            let Some(Some(sock)) = self.dns_fwd.socks.get(usize::from(i)) else {
                return;
            };
            let (len, from) = match sock.recv_from(&mut buf) {
                Ok(r) => r,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
                Err(e) => {
                    log::debug!(target: "tincd::dns", "forwarding socket: {e}");
                    return;
                }
            };
            let Some(answer) = buf.get_mut(..len).filter(|_| len <= MAX_ANSWER) else {
                continue;
            };
            // Only responses, only from a current upstream.
            let (Some(&[a, b, flags]), true) = (
                answer.get(..3),
                self.dns.as_ref().is_some_and(|c| c.forward.contains(&from)),
            ) else {
                continue;
            };
            if flags & 0x80 == 0 {
                continue;
            }
            let id = u16::from_be_bytes([a, b]);
            let Some(p) = self.dns_fwd.inflight.get_mut(&id) else {
                continue;
            };
            p.waiting.retain(|&up| up != from);
            let first = !mem::replace(&mut p.answered, true);
            let (client, client_id, eth) = (p.client, p.id, p.eth);
            if p.waiting.is_empty() {
                self.dns_fwd.inflight.remove(&id);
            }
            if !first {
                continue;
            }
            if let Some(h) = answer.get_mut(..2) {
                h.copy_from_slice(&client_id.to_be_bytes());
            }
            let frame = client.wrap(&eth, answer);
            log::debug!(target: "tincd::dns", "forwarded answer {len} bytes from {from}");
            if let Err(e) = self.device.write(&frame) {
                log::debug!(target: "tincd::dns", "device write failed: {e}");
            }
        }
    }

    /// `DNSForward` from the control socket. `None`: the stub is off.
    pub(super) fn set_dns_forward(&mut self, values: &[String]) -> Option<Result<(), String>> {
        let cfg = self.dns.as_mut()?;
        let old = cfg.forward.clone();
        let r = cfg.set_forward(values);
        if r.is_ok() && cfg.forward != old {
            let show = |l: &[SocketAddr]| {
                if l.is_empty() {
                    "(none)".to_owned()
                } else {
                    l.iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(" ")
                }
            };
            log::info!(target: "tincd::dns",
                       "DNSForward: {} -> {}", show(&old), show(&cfg.forward));
        }
        Some(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending(deadline: Instant, waiting: &[SocketAddr]) -> Pending {
        Pending {
            client: Client::V4 {
                dns: Ipv4Addr::new(10, 0, 0, 53),
                src: Ipv4Addr::new(10, 0, 0, 1),
                sport: 4000,
            },
            id: 1,
            eth: [0; 14],
            deadline,
            waiting: waiting.to_vec(),
            answered: false,
        }
    }

    /// An upstream that left queries unanswered is reported once per
    /// minute, however many queries it missed; one that answered is not.
    #[test]
    fn expire_reports_silent_upstreams_rate_limited() {
        let dead: SocketAddr = "10.64.0.1:53".parse().unwrap();
        let live: SocketAddr = "192.168.1.1:53".parse().unwrap();
        let t0 = Instant::now();
        let mut f = DnsForward::default();
        f.inflight.insert(1, pending(t0 + TIMEOUT, &[dead]));
        f.inflight.insert(2, pending(t0 + TIMEOUT, &[dead]));
        // `live` answered this one already; `dead` did not.
        f.inflight.insert(3, pending(t0 + 2 * TIMEOUT, &[dead]));

        assert!(f.expire(t0).is_empty(), "nothing is due yet");
        assert_eq!(f.expire(t0 + TIMEOUT), [dead]);
        assert_eq!(f.inflight.len(), 1);
        assert!(f.expire(t0 + 2 * TIMEOUT).is_empty(), "within the minute");
        assert!(f.inflight.is_empty());

        // Failing all the time still logs once a minute.
        f.inflight
            .insert(4, pending(t0 + WARN_EVERY + TIMEOUT, &[dead, live]));
        assert_eq!(f.expire(t0 + WARN_EVERY + TIMEOUT), [dead, live]);
    }
}
