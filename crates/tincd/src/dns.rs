//! DNS stub resolver: `<node>.<suffix>` → `Subnet=` IPs.
//!
//! Architecture: intercept on the TUN ingress dst-IP check (already
//! hot), not a `:53` socket bind. Avoids port conflicts with
//! systemd-resolved on `127.0.0.53`, an extra fd through
//! `drop_privs`/`sandbox::enter`, and `CAP_NET_BIND_SERVICE`.
//!
//! Answers:
//! - **A / AAAA** for `<node>.<suffix>`: every `/32` (v4) or `/128`
//!   (v6) the node advertises. A `Subnet=10.0.0.0/24` is a route,
//!   not an identity — return all host-prefix subnets. Nodes not in the
//!   live tree yet are answered from their hosts/ file.
//! - **PTR** for `*.in-addr.arpa` / `*.ip6.arpa`: reverse-lookup in
//!   the subnet tree so `who`/`journalctl` show node names.
//! - **NXDOMAIN otherwise**, unless `DNSForward` is set: then queries
//!   for other names (see [`owns`]) are relayed over UDP to those
//!   servers and the answer comes back from `DNSAddress`. For OSes
//!   without split DNS (Android sends every lookup to the VPN's DNS
//!   server); with systemd-resolved's `~suffix` routing-only domain
//!   only our suffix arrives here.
//!
//! OS integration is `tinc-up`'s job (`resolvectl dns/domain`).
//!
//! Wire format hand-rolled per RFC 1035 §4; A/AAAA/PTR is ~12 fixed
//! fields and a DNS crate dep pulls in idna/url. No message
//! compression (RFC 1035 §4.1.4 — "MAY"); answers are tiny.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use zerocopy::IntoBytes;

use crate::packet::len_u16;
use crate::packet::{ETH_P_IP, ethertype};
use crate::packet::{Ipv4Hdr, Ipv4Pseudo, Ipv6Hdr, Ipv6Pseudo, inet_checksum};
use crate::subnet_tree::SubnetTree;
use crate::wire::{array, be16};
use tinc_proto::Subnet;

// Config.

/// DNS stub config. Daemon-side `Option<DnsConfig>` is `None` when
/// disabled. No default `dns_addr` because it has to be (a) routed
/// to the TUN and (b) not collide with any real node's prefix — the
/// operator's address plan is opaque to us.
#[derive(Debug, Clone)]
pub(crate) struct DnsConfig {
    /// The magic IP. Must be added to the TUN in `tinc-up` (`ip
    /// addr add ... dev $INTERFACE`).
    pub dns_addr4: Option<Ipv4Addr>,
    /// IPv6 equivalent. Either or both can be set.
    pub dns_addr6: Option<Ipv6Addr>,
    /// Suffix WITHOUT leading/trailing dot. `tinc.internal` →
    /// answers `alice.tinc.internal.`. ICANN reserved `.internal`
    /// for private use July 2024 — it will never be delegated.
    /// `.tinc` alone could theoretically be sold as a gTLD.
    pub suffix: String,
    /// `Alias = <name>` lines from hosts/ files, lowercased alias →
    /// node name. Answered like the node name itself.
    pub aliases: HashMap<String, String>,
    /// `DNSForward` upstreams for names the stub does not own. Empty =
    /// NXDOMAIN for them. Replaced at runtime by the control request.
    pub forward: Vec<SocketAddr>,
    /// Host-prefix `Subnet =` lines from hosts/ files, lowercased node →
    /// subnets. Answers for nodes not (yet) in the live subnet tree.
    pub hosts: HashMap<String, Vec<Subnet>>,
}

impl DnsConfig {
    /// Replace the `DNSForward` upstreams. On `Err(value)`, the first value
    /// that is not an `IP[:port]` or is a `DNSAddress` itself (a forwarding
    /// loop), nothing changes.
    pub(crate) fn set_forward<S: AsRef<str>>(&mut self, values: &[S]) -> Result<(), String> {
        let mut forward = Vec::with_capacity(values.len());
        for v in values {
            let v = v.as_ref();
            let addr = parse_upstream(v)
                .filter(|a| match a.ip() {
                    IpAddr::V4(ip) => Some(ip) != self.dns_addr4,
                    IpAddr::V6(ip) => Some(ip) != self.dns_addr6,
                })
                .ok_or_else(|| v.to_owned())?;
            forward.push(addr);
        }
        self.forward = forward;
        Ok(())
    }
}

// Wire constants (RFC 1035).

const DNS_HDR_LEN: usize = 12;
/// Response, Authoritative Answer. RD echoed from query.
const FLAG_QR_AA: u16 = 0x8400;
/// RFC 1035 §4.1.1: rcode 3, "Name Error". Authoritative: "the
/// domain name referenced in the query does not exist."
const RCODE_NXDOMAIN: u16 = 0x0003;
/// rcode 1, "Format Error".
const RCODE_FORMERR: u16 = 0x0001;
/// rcode 4, "Not Implemented" — for non-QUERY opcodes.
const RCODE_NOTIMP: u16 = 0x0004;

const TYPE_A: u16 = 1;
const TYPE_PTR: u16 = 12;
const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;

/// 30s. Low so a node disappearing surfaces quickly: a tinc node
/// can churn its `/32` after a config change.
const TTL: u32 = 30;

// Packet intercept.
//
// Reuses `packet.rs` constants. The actual offsets are written out
// here because they're load-bearing for the ETH+IP+UDP slicing and
// the doc-comment for each is the layer split.

const ETHER_SIZE: usize = 14;
const IP4_SIZE: usize = 20;
const IP6_SIZE: usize = 40;
const UDP_SIZE: usize = 8;
const IPPROTO_UDP: u8 = 17;
/// 0x86DD. `route.rs` has a private copy; not worth threading through
/// `packet.rs`.
const ETH_P_IPV6: u16 = 0x86DD;

/// Is this an IPv4 UDP packet to `dns_addr:53`? Full-frame match
/// from the eth header down. `None` for "not for us"; `Some((src_ip,
/// src_port, dns_payload))` for the intercept. Packets with IP
/// options (`ihl != 5`) are rejected — keeps the offset math fixed,
/// and the kernel's resolver doesn't set them.
#[must_use]
pub(crate) fn match_v4(data: &[u8], dns_addr: Ipv4Addr) -> Option<(Ipv4Addr, u16, &[u8])> {
    let ip = array::<IP4_SIZE>(data, ETHER_SIZE)?;
    let [sport, dport] = udp_ports(data, ETHER_SIZE + IP4_SIZE)?;
    // ihl=5 only: the kernel resolver sets no IP options.
    if ip[0] != 0x45 || ip[9] != IPPROTO_UDP {
        return None;
    }
    let src = Ipv4Addr::from(*array::<4>(ip, 12)?);
    let dst = Ipv4Addr::from(*array::<4>(ip, 16)?);
    if dst != dns_addr || dport != 53 {
        return None;
    }
    Some((src, sport, data.get(ETHER_SIZE + IP4_SIZE + UDP_SIZE..)?))
}

/// Who sent a query to `DNSAddress`, and to which of its addresses.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Client {
    V4 {
        dns: Ipv4Addr,
        src: Ipv4Addr,
        sport: u16,
    },
    V6 {
        dns: Ipv6Addr,
        src: Ipv6Addr,
        sport: u16,
    },
}

impl Client {
    /// `reply` as a frame from `DNSAddress:53` back to the client.
    /// `original` supplies the (swapped) MACs; its first 14 bytes suffice.
    #[must_use]
    pub(crate) fn wrap(&self, original: &[u8], reply: &[u8]) -> Vec<u8> {
        match self {
            Self::V4 { dns, src, sport } => wrap_v4(original, reply, *dns, *src, *sport),
            Self::V6 { dns, src, sport } => wrap_v6(original, reply, dns, src, *sport),
        }
    }
}

/// [`match_v4`] or [`match_v6`] against whichever `DNSAddress`es are set.
#[must_use]
pub(crate) fn match_query<'a>(data: &'a [u8], cfg: &DnsConfig) -> Option<(Client, &'a [u8])> {
    if let Some(dns) = cfg.dns_addr4
        && let Some((src, sport, q)) = match_v4(data, dns)
    {
        return Some((Client::V4 { dns, src, sport }, q));
    }
    let dns = cfg.dns_addr6?;
    let (src, sport, q) = match_v6(data, &dns)?;
    Some((Client::V6 { dns, src, sport }, q))
}

/// Whether a frame is addressed to a `DNSAddress`, any protocol or port.
/// Such packets never wake an `OnDemand` daemon: the stub is local.
#[must_use]
pub(crate) fn to_dns_addr(data: &[u8], cfg: &DnsConfig) -> bool {
    match ethertype(data) {
        Some(ETH_P_IP) => cfg
            .dns_addr4
            .is_some_and(|a| array::<4>(data, ETHER_SIZE + 16).is_some_and(|d| *d == a.octets())),
        Some(ETH_P_IPV6) => cfg
            .dns_addr6
            .is_some_and(|a| array::<16>(data, ETHER_SIZE + 24).is_some_and(|d| *d == a.octets())),
        _ => false,
    }
}

/// A `DNSForward` value: `IP` (port 53), `IP:port` or `[IPv6]:port`.
#[must_use]
pub(crate) fn parse_upstream(s: &str) -> Option<SocketAddr> {
    s.parse()
        .ok()
        .or_else(|| s.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53)))
}

/// IPv6 equivalent of [`match_v4`]. Only matches with no extension
/// headers (`nxt == UDP` directly). The kernel's resolver doesn't
/// emit them.
#[must_use]
pub(crate) fn match_v6<'a>(
    data: &'a [u8],
    dns_addr: &Ipv6Addr,
) -> Option<(Ipv6Addr, u16, &'a [u8])> {
    let ip6 = array::<IP6_SIZE>(data, ETHER_SIZE)?;
    let [sport, dport] = udp_ports(data, ETHER_SIZE + IP6_SIZE)?;
    if ip6[6] != IPPROTO_UDP {
        return None;
    }
    let src = Ipv6Addr::from(*array::<16>(ip6, 8)?);
    let dst = Ipv6Addr::from(*array::<16>(ip6, 24)?);
    if &dst != dns_addr || dport != 53 {
        return None;
    }
    Some((src, sport, data.get(ETHER_SIZE + IP6_SIZE + UDP_SIZE..)?))
}

/// `[sport, dport]` of the UDP header at `udp_off`, if a DNS header
/// follows it.
fn udp_ports(data: &[u8], udp_off: usize) -> Option<[u16; 2]> {
    if data.len() < udp_off + UDP_SIZE + DNS_HDR_LEN {
        return None;
    }
    Some([be16(data, udp_off)?, be16(data, udp_off + 2)?])
}

// DNS query parse.

/// What we pulled out of the question section. Everything we need to
/// build a response. The raw `qname` bytes (still in wire format —
/// length-prefixed labels) are kept so we can echo them back in the
/// question section + answer NAME field without re-encoding.
#[cfg_attr(test, derive(Debug))]
struct ParsedQuery<'a> {
    id: u16,
    /// Echoed back in response (RFC 1035 §4.1.1: "Recursion Desired
    /// — this bit may be set in a query and is copied into the
    /// response").
    rd: bool,
    qtype: u16,
    /// Wire-format QNAME (length-prefixed labels, terminated by
    /// zero-length label). Slice into the input.
    qname_wire: &'a [u8],
    /// QNAME decoded to dotted lowercase. NO trailing dot.
    qname: String,
}

/// Parse the DNS header + first question. RFC 1035 §4.1.1-2.
/// Returns `None` for anything we won't even FORMERR (truncated
/// header — can't reply without the ID).
///
/// Errors that ARE reportable (`FORMERR`, `NOTIMP`) are returned as
/// `Err((id, rd, rcode))` so the caller can synthesize a header-only
/// error response.
fn parse_query(dns: &[u8]) -> Option<Result<ParsedQuery<'_>, (u16, bool, u16)>> {
    // Too short to read the ID: drop silently.
    let id = be16(dns, 0)?;
    let flags = be16(dns, 2)?;
    let rd = flags & 0x0100 != 0;
    // QR bit (0x8000): 1 = this is a response, not a query. Drop
    // silently — replying to a response is a reflection-loop hazard.
    if flags & 0x8000 != 0 {
        return None;
    }
    // Opcode (bits 11-14): 0 = standard QUERY. Everything else
    // (IQUERY, STATUS, NOTIFY, UPDATE) → NOTIMP.
    if (flags >> 11) & 0x0F != 0 {
        return Some(Err((id, rd, RCODE_NOTIMP)));
    }
    let qdcount = be16(dns, 4)?;
    // RFC 1035 says QDCOUNT can be >1 but in practice every resolver
    // sends exactly 1. BIND, unbound, systemd-resolved all do. The
    // only thing that sends 0 is a malformed packet.
    if qdcount != 1 {
        return Some(Err((id, rd, RCODE_FORMERR)));
    }

    // QNAME: length-prefixed labels terminated by a zero octet (RFC 1035 §4.1.2).
    // A compression pointer (top bits 11) has nothing earlier to point at in a
    // question, so FORMERR.
    let mut pos = DNS_HDR_LEN;
    let mut labels: Vec<&[u8]> = Vec::with_capacity(4);
    let qname_start = pos;
    loop {
        let len = *dns.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        // Top two bits set = compression pointer. Reject.
        // §4.1.4: pointer is "a two octet sequence: 11 + 14-bit
        // offset". len & 0xC0 catches both 11xxxxxx and 10/01
        // (latter are reserved → also FORMERR).
        if len & 0xC0 != 0 {
            return Some(Err((id, rd, RCODE_FORMERR)));
        }
        let Some(label) = dns.get(pos..pos + len) else {
            return Some(Err((id, rd, RCODE_FORMERR)));
        };
        labels.push(label);
        pos += len;
    }
    let qname_wire = dns.get(qname_start..pos)?;

    let (Some(qtype), Some(qclass)) = (be16(dns, pos), be16(dns, pos + 2)) else {
        return Some(Err((id, rd, RCODE_FORMERR)));
    };
    // CLASS_IN only. CHAOS (`dig @x version.bind ch txt`) etc → NX.
    // Not strictly correct (NOTIMP would be more honest) but the
    // distinction doesn't matter for a private stub.
    if qclass != CLASS_IN {
        return Some(Err((id, rd, RCODE_NXDOMAIN)));
    }

    // Join labels with `.`, lowercase. RFC 1035 §2.3.3: "When data
    // enters the domain system, its original case should be
    // preserved" but "comparisons [...] are done in a
    // case-insensitive manner". We lowercase eagerly; tinc node
    // names are case-sensitive (`check_id`) but the OPERATOR can't
    // have `Alice` and `alice` both in `hosts/` on a
    // case-insensitive filesystem anyway.
    let mut qname = String::with_capacity(pos - qname_start);
    for (i, label) in labels.iter().enumerate() {
        if i > 0 {
            qname.push('.');
        }
        for &b in *label {
            qname.push(b.to_ascii_lowercase() as char);
        }
    }

    Some(Ok(ParsedQuery {
        id,
        rd,
        qtype,
        qname_wire,
        qname,
    }))
}

// PTR helpers.

/// `5.0.0.10.in-addr.arpa` → `10.0.0.5`. RFC 1035 §3.5. Octets
/// reversed; each is a separate label.
fn parse_ptr_v4(qname: &str) -> Option<Ipv4Addr> {
    let stem = qname.strip_suffix(".in-addr.arpa")?;
    let mut parts = stem.split('.');
    // The arpa zone is reversed; the IP is least-significant-first.
    let d: u8 = parts.next()?.parse().ok()?;
    let c: u8 = parts.next()?.parse().ok()?;
    let b: u8 = parts.next()?.parse().ok()?;
    let a: u8 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None; // extra labels → not a /32 PTR
    }
    Some(Ipv4Addr::new(a, b, c, d))
}

/// `1.0.0.0.[...].8.b.d.0.1.0.0.2.ip6.arpa` → `2001:db8:...::1`.
/// RFC 3596 §2.5. 32 hex nibbles, least-significant first.
fn parse_ptr_v6(qname: &str) -> Option<Ipv6Addr> {
    let stem = qname.strip_suffix(".ip6.arpa")?;
    let mut bytes = [0u8; 16];
    let mut parts = stem.split('.');
    // 32 nibbles, reversed: nibble[0] is the LOW nibble of byte 15.
    for byte in bytes.iter_mut().rev() {
        let lo = u8::from_str_radix(parts.next()?, 16).ok()?;
        let hi = u8::from_str_radix(parts.next()?, 16).ok()?;
        if lo > 0xF || hi > 0xF {
            return None;
        }
        *byte = (hi << 4) | lo;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(Ipv6Addr::from(bytes))
}

/// Encode a dotted name to wire format. Used for PTR RDATA only
/// (the question QNAME is echoed verbatim from the query).
fn encode_name(name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len() + 2);
    for label in name.split('.') {
        // RFC 1035 §2.3.4: labels are 63 octets max. tinc node
        // names are well under that (`check_id` rejects long ones);
        // the suffix is operator-provided. Clamp rather than error.
        let label = label.as_bytes();
        let label = label.get(..63).unwrap_or(label);
        out.push(u8::try_from(label.len()).unwrap_or(63));
        out.extend_from_slice(label);
    }
    out.push(0);
    out
}

/// Whether `name` (lowercase, no surrounding dots) is usable as an `Alias`
/// under `DNSSuffix`: dot-separated labels of 1 to 63 of `a-z`, `0-9`,
/// `-` and `_` (tinc node names use it), not starting or ending with `-`,
/// at most 253 characters in all (RFC 1035 §2.3.4; with the suffix the
/// query name may still exceed it and then simply never arrives).
#[must_use]
pub(crate) fn valid_alias(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        })
}

/// Build the DNS response payload (header, question, answers); the IP/UDP wrap
/// is separate so tests needn't craft frames. `subnets` is the daemon's live
/// table, so DNS sees what `route()` sees. We answer for `myname` too:
/// filtering ourselves out would break `ssh $(hostname)`.
#[must_use]
pub(crate) fn answer(
    dns: &[u8],
    cfg: &DnsConfig,
    subnets: &SubnetTree,
    myname: &str,
) -> Option<Vec<u8>> {
    let parsed = parse_query(dns)?;

    let q = match parsed {
        Ok(q) => q,
        Err((id, rd, rcode)) => {
            // Header-only error response. Echo ID + RD; QDCOUNT=0.
            // RFC 2308 §2.1 says we SHOULD include the question
            // section, but for FORMERR we may not have parsed it.
            return Some(build_error(id, rd, rcode, &[], 0));
        }
    };

    // A / AAAA: <node>.<suffix> → host-prefix Subnets.
    if q.qtype == TYPE_A || q.qtype == TYPE_AAAA {
        // Suffix match. Lowercase already (parse_query did it).
        // Match against `cfg.suffix` lowered too — config is
        // case-preserved but DNS isn't.
        let suffix_lc = cfg.suffix.to_ascii_lowercase();
        let Some(node) = q
            .qname
            .strip_suffix(&suffix_lc)
            .and_then(|s| s.strip_suffix('.'))
        else {
            return Some(build_error(
                q.id,
                q.rd,
                RCODE_NXDOMAIN,
                q.qname_wire,
                q.qtype,
            ));
        };
        // A node name is one label; an alias may have several
        // (`<name>.<namespace>`). Anything else multi-label is not ours.
        let node = match cfg.aliases.get(node) {
            Some(n) => n.as_str(),
            None if node.contains('.') => {
                return Some(build_error(
                    q.id,
                    q.rd,
                    RCODE_NXDOMAIN,
                    q.qname_wire,
                    q.qtype,
                ));
            }
            None => node,
        };
        // Host-prefix subnets of `node` in the live tree; for a node the graph
        // has not shown (an `OnDemand` daemon asleep since start knows no
        // peers), the ones in its hosts/ file. Case-insensitive owner compare:
        // tinc names are case-preserved on disk but `check_id` allows both,
        // and the lowercased qname won't match `Alice` otherwise.
        let mut seen = false;
        let mut answers: Vec<Vec<u8>> = Vec::new();
        for (subnet, owner) in subnets.iter() {
            if owner.eq_ignore_ascii_case(node) {
                seen = true;
                answers.extend(host_rr(&q, subnet));
            }
        }
        if !seen && let Some(own) = cfg.hosts.get(&node.to_ascii_lowercase()) {
            seen = true;
            answers.extend(own.iter().filter_map(|s| host_rr(&q, s)));
        }
        // Name found but no record of the requested type is NOERROR/ANCOUNT=0 (RFC
        // 2308 NODATA), not NXDOMAIN; resolvers cache the two differently. Node
        // existence isn't tracked apart from subnets, so approximate: NXDOMAIN if the
        // node has no subnets at all, NODATA otherwise. `myname` exists even
        // before tinc-up runs and a peer ADD_SUBNETs us: `dig <myname>` NODATA.
        let exists = seen || node.eq_ignore_ascii_case(myname);
        let rcode = if answers.is_empty() && !exists {
            RCODE_NXDOMAIN
        } else {
            0
        };
        return Some(build_response(
            q.id,
            q.rd,
            rcode,
            q.qname_wire,
            q.qtype,
            &answers,
        ));
    }

    // PTR: arpa → owner name.
    if q.qtype == TYPE_PTR {
        return Some(answer_ptr(&q, cfg, subnets));
    }

    // Everything else: NXDOMAIN. We don't NOTIMP per-type (the
    // distinction between "no such name" and "I don't speak SRV"
    // doesn't matter for a private stub, and NXDOMAIN gets cached
    // properly).
    Some(build_error(
        q.id,
        q.rd,
        RCODE_NXDOMAIN,
        q.qname_wire,
        q.qtype,
    ))
}

/// The A or AAAA record `q` asks for, if `subnet` is a host route of that family.
fn host_rr(q: &ParsedQuery<'_>, subnet: &Subnet) -> Option<Vec<u8>> {
    match (q.qtype, subnet) {
        (
            TYPE_A,
            Subnet::V4 {
                addr, prefix: 32, ..
            },
        ) => Some(build_rr(q.qname_wire, TYPE_A, &addr.octets())),
        (
            TYPE_AAAA,
            Subnet::V6 {
                addr, prefix: 128, ..
            },
        ) => Some(build_rr(q.qname_wire, TYPE_AAAA, &addr.octets())),
        _ => None,
    }
}

/// PTR: arpa qname → owner of the exact /32 or /128. Unlike the A/AAAA
/// path, no `cfg.suffix` strip — the arpa namespace is its own thing.
fn answer_ptr(q: &ParsedQuery<'_>, cfg: &DnsConfig, subnets: &SubnetTree) -> Vec<u8> {
    let Some(owner) = ptr_owner(&q.qname, subnets) else {
        return build_error(q.id, q.rd, RCODE_NXDOMAIN, q.qname_wire, q.qtype);
    };
    // RDATA is the wire-encoded `<owner>.<suffix>.`
    let target = format!("{owner}.{}", cfg.suffix);
    let rdata = encode_name(&target);
    let rr = build_rr(q.qname_wire, TYPE_PTR, &rdata);
    build_response(q.id, q.rd, 0, q.qname_wire, TYPE_PTR, &[rr])
}

/// Lowercased owner of the exact /32 or /128 an arpa `qname` names.
fn ptr_owner(qname: &str, subnets: &SubnetTree) -> Option<String> {
    let owner = if let Some(ip) = parse_ptr_v4(qname) {
        // Reverse: lookup the EXACT /32 in the tree. `lookup_
        // ipv4` does longest-prefix-match, which would let a /24
        // answer for any host in it — wrong for PTR. Filter the
        // hit to prefix==32. The reachability gate is `|_| true`
        // because PTR is "who owns this", not "are they up"
        // (matches the ARP handler's gate at `daemon/net.rs:2492`).
        subnets.lookup_ipv4(ip, |_| true).and_then(|(s, o)| {
            if let Subnet::V4 { prefix: 32, .. } = s {
                o
            } else {
                None
            }
        })
    } else if let Some(ip) = parse_ptr_v6(qname) {
        subnets.lookup_ipv6(&ip, |_| true).and_then(|(s, o)| {
            if let Subnet::V6 { prefix: 128, .. } = s {
                o
            } else {
                None
            }
        })
    } else {
        None
    };
    owner.map(str::to_ascii_lowercase)
}

/// Whether the stub answers this query itself instead of forwarding it
/// to `DNSForward`: a name at or under the suffix, a PTR for an address
/// a node owns, or anything [`answer`] errors on or drops.
#[must_use]
pub(crate) fn owns(dns: &[u8], cfg: &DnsConfig, subnets: &SubnetTree) -> bool {
    let Some(Ok(q)) = parse_query(dns) else {
        return true;
    };
    let under_suffix = q
        .qname
        .len()
        .checked_sub(cfg.suffix.len())
        .and_then(|cut| Some((q.qname.get(..cut)?, q.qname.get(cut..)?)))
        .is_some_and(|(head, tail)| {
            tail.eq_ignore_ascii_case(&cfg.suffix) && (head.is_empty() || head.ends_with('.'))
        });
    under_suffix || (q.qtype == TYPE_PTR && ptr_owner(&q.qname, subnets).is_some())
}

/// One Resource Record. NAME echoed verbatim (wire format) — no
/// compression pointer back to the question section; `dig` doesn't
/// care, the bytes saved are ~10.
fn build_rr(name_wire: &[u8], rtype: u16, rdata: &[u8]) -> Vec<u8> {
    let mut rr = Vec::with_capacity(name_wire.len() + 10 + rdata.len());
    rr.extend_from_slice(name_wire);
    rr.extend_from_slice(&rtype.to_be_bytes());
    rr.extend_from_slice(&CLASS_IN.to_be_bytes());
    rr.extend_from_slice(&TTL.to_be_bytes());
    // RDLENGTH: 16 bits. /32 → 4, /128 → 16, PTR name is bounded
    // by max DNS name (255). Never overflows.
    rr.extend_from_slice(&len_u16(rdata.len()).to_be_bytes());
    rr.extend_from_slice(rdata);
    rr
}

/// Header-only or header+question error response. The echoed question must
/// carry the original QTYPE: dig 9.20 validates it and rejects `TYPE0`. Caught
/// by the NixOS test with real dig; the bwrap netns test had been skipping
/// because `--tmpfs /run` hid dig.
fn build_error(id: u16, rd: bool, rcode: u16, qname_wire: &[u8], qtype: u16) -> Vec<u8> {
    // Reuse the full builder with zero answers — same wire shape.
    // qname_wire empty → QDCOUNT=0 (the FORMERR case where we
    // couldn't parse the question; qtype is ignored then).
    build_response(id, rd, rcode, qname_wire, qtype, &[])
}

/// Full response: header + (echoed) question + answers.
fn build_response(
    id: u16,
    rd: bool,
    rcode: u16,
    qname_wire: &[u8],
    qtype: u16,
    answers: &[Vec<u8>],
) -> Vec<u8> {
    let qd = u16::from(!qname_wire.is_empty());
    let mut flags = FLAG_QR_AA | rcode;
    if rd {
        flags |= 0x0100;
    }

    let mut out = Vec::with_capacity(DNS_HDR_LEN + qname_wire.len() + 4 + answers.len() * 16);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&qd.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&len_u16(answers.len()).to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    if qd == 1 {
        out.extend_from_slice(qname_wire);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
    }
    for a in answers {
        out.extend_from_slice(a);
    }
    out
}

// IP/UDP wrap: the full eth+IP+UDP+DNS reply frame for `device.write()`, a
// fresh `Vec` like `icmp.rs` (once per `getaddrinfo()`, allocation is
// irrelevant).

/// Push a 14-byte ethernet header with MACs swapped from `original` (zeroed if
/// too short). Shared by `wrap_v4`/`wrap_v6`; throwaway in TUN mode but
/// `device.write` expects a full frame.
fn write_eth_swap(out: &mut Vec<u8>, original: &[u8], ethertype: u16) {
    match array::<12>(original, 0).filter(|_| original.len() >= ETHER_SIZE) {
        Some(macs) => {
            let (dst, src) = macs.split_at(6);
            out.extend_from_slice(src);
            out.extend_from_slice(dst);
        }
        None => out.extend_from_slice(&[0u8; 12]),
    }
    out.extend_from_slice(&ethertype.to_be_bytes());
}

/// Build the 8-byte UDP header for `dns_reply` with the checksum
/// folded over `pseudo_ck` (the partial sum of the v4/v6
/// pseudo-header). RFC 768/8200: a computed checksum of 0 is
/// transmitted as 0xFFFF.
fn build_udp(dns_reply: &[u8], dst_port: u16, pseudo_ck: u16) -> [u8; UDP_SIZE] {
    let udp_len = len_u16(UDP_SIZE + dns_reply.len());
    let mut udp = [0u8; UDP_SIZE];
    udp[0..2].copy_from_slice(&53u16.to_be_bytes()); // src = 53
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
    // csum at [6..8] starts zero; fold header + payload onto the
    // caller-provided pseudo-header sum.
    let mut ck = inet_checksum(&udp, pseudo_ck);
    ck = inet_checksum(dns_reply, ck);
    let ck = if ck == 0 { 0xFFFF } else { ck };
    udp[6..8].copy_from_slice(&ck.to_ne_bytes());
    udp
}

/// Wrap a DNS response in eth+IPv4+UDP (`route()`'s framing; MACs swapped as in
/// `icmp.rs`). The UDP checksum is optional in IPv4 (RFC 768) but computed
/// anyway: cheap, mandatory in IPv6, and the code is shared.
#[must_use]
pub(crate) fn wrap_v4(
    original: &[u8],
    dns_reply: &[u8],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    dst_port: u16,
) -> Vec<u8> {
    let total = ETHER_SIZE + IP4_SIZE + UDP_SIZE + dns_reply.len();
    let mut out = Vec::with_capacity(total);

    write_eth_swap(&mut out, original, ETH_P_IP);

    // IPv4. Same builder pattern as `icmp.rs`.
    let mut ip = Ipv4Hdr::default();
    ip.set_vhl(4, 5);
    // truncation: DNS responses are bounded (~512 in practice with
    // our few RRs); + 28 for IP+UDP. Never near u16.
    ip.set_total_len(len_u16(IP4_SIZE + UDP_SIZE + dns_reply.len()));
    ip.ip_ttl = 64;
    ip.ip_p = IPPROTO_UDP;
    ip.ip_src = src_ip.octets();
    ip.ip_dst = dst_ip.octets();
    ip.ip_sum = inet_checksum(ip.as_bytes(), 0xFFFF);
    out.extend_from_slice(ip.as_bytes());

    // UDP. RFC 768 + RFC 1071: pseudo-header → UDP header → payload.
    let udp_len = len_u16(UDP_SIZE + dns_reply.len());
    let mut pseudo = Ipv4Pseudo::default();
    pseudo.ip_src = src_ip.octets();
    pseudo.ip_dst = dst_ip.octets();
    pseudo.proto = IPPROTO_UDP;
    pseudo.set_length(udp_len);
    let pseudo_ck = inet_checksum(pseudo.as_bytes(), 0xFFFF);

    out.extend_from_slice(&build_udp(dns_reply, dst_port, pseudo_ck));
    out.extend_from_slice(dns_reply);
    out
}

/// IPv6 wrap. UDP checksum is **mandatory** (RFC 8200 §8.1: "Unlike
/// IPv4, the default behavior when UDP packets are originated by an
/// IPv6 node is that the UDP checksum is not optional").
#[must_use]
pub(crate) fn wrap_v6(
    original: &[u8],
    dns_reply: &[u8],
    src_ip: &Ipv6Addr,
    dst_ip: &Ipv6Addr,
    dst_port: u16,
) -> Vec<u8> {
    let total = ETHER_SIZE + IP6_SIZE + UDP_SIZE + dns_reply.len();
    let mut out = Vec::with_capacity(total);

    write_eth_swap(&mut out, original, ETH_P_IPV6);

    // IPv6. No IP-level checksum (it's the UDP layer's job).
    let mut ip6 = Ipv6Hdr::default();
    ip6.set_flow(0x6000_0000);
    ip6.set_plen(len_u16(UDP_SIZE + dns_reply.len()));
    ip6.ip6_nxt = IPPROTO_UDP;
    ip6.ip6_hlim = 64;
    ip6.ip6_src = src_ip.octets();
    ip6.ip6_dst = dst_ip.octets();
    out.extend_from_slice(ip6.as_bytes());

    // UDP. Pseudo-header → UDP header → payload. RFC 2460 §8.1 (now 8200).
    let udp_len = len_u16(UDP_SIZE + dns_reply.len());
    let mut pseudo = Ipv6Pseudo::default();
    pseudo.ip6_src = src_ip.octets();
    pseudo.ip6_dst = dst_ip.octets();
    pseudo.set_length(u32::from(udp_len));
    pseudo.set_next(u32::from(IPPROTO_UDP));
    let pseudo_ck = inet_checksum(pseudo.as_bytes(), 0xFFFF);

    out.extend_from_slice(&build_udp(dns_reply, dst_port, pseudo_ck));
    out.extend_from_slice(dns_reply);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::ETH_P_IP;

    fn cfg() -> DnsConfig {
        DnsConfig {
            dns_addr4: Some(Ipv4Addr::new(10, 255, 255, 53)),
            dns_addr6: None,
            suffix: "tinc.internal".into(),
            aliases: HashMap::new(),
            forward: Vec::new(),
            hosts: HashMap::new(),
        }
    }

    fn sn(s: &str) -> Subnet {
        s.parse().unwrap()
    }

    /// Hand-craft a DNS query packet. `dig` would emit roughly this
    /// for `dig @10.255.255.53 alice.tinc.internal`.
    fn mk_query(name: &str, qtype: u16) -> Vec<u8> {
        let mut q = Vec::new();
        q.extend_from_slice(&0x1234u16.to_be_bytes()); // ID
        q.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
        q.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        q.extend_from_slice(&[0u8; 6]); // AN/NS/AR all 0
        q.extend_from_slice(&encode_name(name));
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&CLASS_IN.to_be_bytes());
        q
    }

    // parse_query.

    #[test]
    fn parse_query_basic() {
        let q = mk_query("alice.tinc.internal", TYPE_A);
        let p = parse_query(&q).unwrap().unwrap();
        assert_eq!(p.id, 0x1234);
        assert!(p.rd);
        assert_eq!(p.qtype, TYPE_A);
        assert_eq!(p.qname, "alice.tinc.internal");
        // qname_wire is the encoded form including the terminal zero
        assert_eq!(
            p.qname_wire,
            &[
                5, b'a', b'l', b'i', b'c', b'e', 4, b't', b'i', b'n', b'c', 8, b'i', b'n', b't',
                b'e', b'r', b'n', b'a', b'l', 0
            ]
        );
    }

    #[test]
    fn parse_query_lowercases() {
        let q = mk_query("Alice.TINC.Internal", TYPE_A);
        let p = parse_query(&q).unwrap().unwrap();
        assert_eq!(p.qname, "alice.tinc.internal");
    }

    /// QR=1 (this is a response, not a query) → drop silently.
    /// Replying to responses is a reflection-loop hazard.
    #[test]
    fn parse_query_response_bit_drops() {
        let mut q = mk_query("x.tinc.internal", TYPE_A);
        q[2] |= 0x80; // set QR
        assert!(parse_query(&q).is_none());
    }

    #[test]
    fn parse_query_non_standard_opcode() {
        let mut q = mk_query("x.tinc.internal", TYPE_A);
        q[2] |= 0x08; // opcode=1 (IQUERY, obsolete)
        let r = parse_query(&q).unwrap();
        assert_eq!(r.unwrap_err().2, RCODE_NOTIMP);
    }

    #[test]
    fn parse_query_truncated_header() {
        assert!(parse_query(&[0u8; 5]).is_none());
    }

    /// Compression pointer in the question section: shouldn't happen
    /// (nothing earlier to point to). Reject as FORMERR.
    #[test]
    fn parse_query_compression_pointer_rejected() {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        q.push(0xC0); // pointer marker
        q.push(0x0C);
        q.extend_from_slice(&TYPE_A.to_be_bytes());
        q.extend_from_slice(&CLASS_IN.to_be_bytes());
        let r = parse_query(&q).unwrap();
        assert_eq!(r.unwrap_err().2, RCODE_FORMERR);
    }

    // PTR parsing.

    #[test]
    fn ptr_v4_roundtrip() {
        assert_eq!(
            parse_ptr_v4("5.0.0.10.in-addr.arpa"),
            Some(Ipv4Addr::new(10, 0, 0, 5))
        );
        // wrong number of labels
        assert_eq!(parse_ptr_v4("0.0.10.in-addr.arpa"), None);
        // not numeric
        assert_eq!(parse_ptr_v4("x.0.0.10.in-addr.arpa"), None);
        // wrong suffix
        assert_eq!(parse_ptr_v4("5.0.0.10.ip6.arpa"), None);
    }

    #[test]
    fn ptr_v6_roundtrip() {
        // 2001:db8::1 → 32 nibbles, reversed
        let arpa = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa";
        assert_eq!(parse_ptr_v6(arpa), Some("2001:db8::1".parse().unwrap()));
        // 31 nibbles → reject
        let short = "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.ip6.arpa";
        assert_eq!(parse_ptr_v6(short), None);
    }

    // answer().

    #[test]
    fn answer_a_single() {
        let mut t = SubnetTree::new();
        t.add(sn("10.0.0.5"), "alice".into());

        let q = mk_query("alice.tinc.internal", TYPE_A);
        let resp = answer(&q, &cfg(), &t, "myself").unwrap();

        // Header: ID echoed, QR+AA+RD set, NOERROR, 1Q 1A
        assert_eq!(&resp[0..2], &[0x12, 0x34]);
        assert_eq!(u16::from_be_bytes([resp[2], resp[3]]), 0x8500); // QR|AA|RD
        assert_eq!(u16::from_be_bytes([resp[4], resp[5]]), 1); // QDCOUNT
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1); // ANCOUNT
        // The A rdata is at the very end (4 bytes)
        assert_eq!(&resp[resp.len() - 4..], &[10, 0, 0, 5]);
    }

    #[test]
    fn answer_a_multi() {
        let mut t = SubnetTree::new();
        t.add(sn("10.0.0.5"), "alice".into());
        t.add(sn("10.0.0.6"), "alice".into());
        t.add(sn("192.168.1.1"), "alice".into());

        let q = mk_query("alice.tinc.internal", TYPE_A);
        let resp = answer(&q, &cfg(), &t, "myself").unwrap();
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 3); // ANCOUNT
    }

    /// /24 is a route, not an identity: NO A record. This is the
    /// load-bearing decision (see module doc).
    #[test]
    fn answer_a_ignores_ranges() {
        let mut t = SubnetTree::new();
        t.add(sn("10.0.0.0/24"), "alice".into());

        let q = mk_query("alice.tinc.internal", TYPE_A);
        let resp = answer(&q, &cfg(), &t, "myself").unwrap();
        // Node exists (it has SOME subnet) but no /32 → NODATA
        assert_eq!(u16::from_be_bytes([resp[2], resp[3]]) & 0x0F, 0); // NOERROR
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0); // ANCOUNT
    }

    #[test]
    fn answer_a_alias() {
        let mut t = SubnetTree::new();
        t.add(sn("10.0.0.5"), "alice".into());

        let mut c = cfg();
        c.aliases.insert("web".into(), "alice".into());
        // Answered under the queried name, with alice's records.
        let q = mk_query("WEB.tinc.internal", TYPE_A);
        let resp = answer(&q, &c, &t, "myself").unwrap();
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1); // ANCOUNT
        assert_eq!(&resp[resp.len() - 4..], &[10, 0, 0, 5]);
    }

    /// Dotted `<name>.<namespace>` aliases resolve under the
    /// suffix; an unknown multi-label name stays NXDOMAIN.
    #[test]
    fn answer_a_dotted_alias() {
        let mut t = SubnetTree::new();
        t.add(sn("10.0.0.5"), "alice".into());
        let mut c = cfg();
        c.aliases.insert("printer.office".into(), "alice".into());
        let q = mk_query("Printer.Office.tinc.internal", TYPE_A);
        let resp = answer(&q, &c, &t, "myself").unwrap();
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1); // ANCOUNT
        assert_eq!(&resp[resp.len() - 4..], &[10, 0, 0, 5]);

        let q = mk_query("other.office.tinc.internal", TYPE_A);
        let resp = answer(&q, &c, &t, "myself").unwrap();
        assert_eq!(resp[3] & 0x0f, 3, "NXDOMAIN");
    }

    #[test]
    fn alias_names() {
        for ok in [
            "web",
            "nas.home",
            "cache.lab",
            "printer.office",
            "a-b.c_d.e1",
        ] {
            assert!(valid_alias(ok), "{ok}");
        }
        let long_label = "a".repeat(64);
        let long_name = ["a"; 127].join(".") + ".bb";
        for bad in [
            "",
            "a..b",
            "-web",
            "web-",
            "a.-b",
            "we b",
            "web/x",
            "ünï",
            "Web",
            long_label.as_str(),
            long_name.as_str(),
        ] {
            assert!(!valid_alias(bad), "{bad:?}");
        }
        assert!(valid_alias(&"a".repeat(63)));
    }

    #[test]
    fn answer_a_unknown_node_nxdomain() {
        let t = SubnetTree::new();
        let q = mk_query("nobody.tinc.internal", TYPE_A);
        let resp = answer(&q, &cfg(), &t, "myself").unwrap();
        assert_eq!(
            u16::from_be_bytes([resp[2], resp[3]]) & 0x0F,
            RCODE_NXDOMAIN
        );
    }

    /// REGRESSION: NXDOMAIN must echo the question section with the
    /// ORIGINAL qtype, not 0. dig 9.20 validates qname/qtype/qclass
    /// of the echoed question against what it sent ("Question section
    /// mismatch: got x/TYPE0/IN") and discards the whole response.
    /// First caught by `nix/nixos-test.nix`; the bwrap'd netns test
    /// was silently `SKIP`ping (no dig in `--tmpfs /run`).
    #[test]
    fn nxdomain_echoes_qtype() {
        let t = SubnetTree::new();
        let q = mk_query("google.com", TYPE_A);
        let resp = answer(&q, &cfg(), &t, "myself").unwrap();

        assert_eq!(
            u16::from_be_bytes([resp[2], resp[3]]) & 0x0F,
            RCODE_NXDOMAIN
        );
        // QDCOUNT=1 → question section follows the 12-byte header.
        assert_eq!(u16::from_be_bytes([resp[4], resp[5]]), 1);
        // QNAME wire = encode_name("google.com") = 12 bytes.
        // QTYPE is at [12 + qname_len .. +2].
        let qname_len = encode_name("google.com").len();
        let qtype_off = DNS_HDR_LEN + qname_len;
        assert_eq!(
            u16::from_be_bytes([resp[qtype_off], resp[qtype_off + 1]]),
            TYPE_A,
            "echoed qtype must match query (was 0 — dig 9.20 rejects)"
        );
        assert_eq!(
            u16::from_be_bytes([resp[qtype_off + 2], resp[qtype_off + 3]]),
            CLASS_IN
        );
    }

    /// `dig myself.tinc.internal` should NODATA (not NX) even before
    /// we have subnets — the name exists, it's us.
    #[test]
    fn answer_a_myself_nodata() {
        let t = SubnetTree::new();
        let q = mk_query("myself.tinc.internal", TYPE_A);
        let resp = answer(&q, &cfg(), &t, "myself").unwrap();
        assert_eq!(u16::from_be_bytes([resp[2], resp[3]]) & 0x0F, 0); // NOERROR
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0); // ANCOUNT
    }

    #[test]
    fn answer_aaaa() {
        let mut t = SubnetTree::new();
        t.add(sn("2001:db8::1"), "alice".into());
        t.add(sn("10.0.0.5"), "alice".into()); // not in AAAA answer

        let q = mk_query("alice.tinc.internal", TYPE_AAAA);
        let resp = answer(&q, &cfg(), &t, "myself").unwrap();
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1);
        let want: Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert_eq!(&resp[resp.len() - 16..], &want.octets());
    }

    #[test]
    fn answer_wrong_suffix_nx() {
        let mut t = SubnetTree::new();
        t.add(sn("10.0.0.5"), "alice".into());

        let q = mk_query("alice.example.com", TYPE_A);
        let resp = answer(&q, &cfg(), &t, "myself").unwrap();
        assert_eq!(
            u16::from_be_bytes([resp[2], resp[3]]) & 0x0F,
            RCODE_NXDOMAIN
        );
    }

    #[test]
    fn answer_case_insensitive_owner() {
        let mut t = SubnetTree::new();
        t.add(sn("10.0.0.5"), "Alice".into()); // mixed case

        let q = mk_query("alice.tinc.internal", TYPE_A);
        let resp = answer(&q, &cfg(), &t, "myself").unwrap();
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1);
    }

    /// A node the graph has not shown is answered from its hosts/ file; once
    /// the live tree has it, the tree wins.
    #[test]
    fn answer_falls_back_to_hosts_file() {
        let mut c = cfg();
        c.hosts
            .insert("bob".into(), vec![sn("10.0.0.9"), sn("10.0.0.0/24")]);
        let q = mk_query("bob.tinc.internal", TYPE_A);

        let resp = answer(&q, &c, &SubnetTree::new(), "myself").unwrap();
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1);
        assert_eq!(&resp[resp.len() - 4..], &[10, 0, 0, 9]);

        let mut t = SubnetTree::new();
        t.add(sn("10.0.0.7"), "bob".into());
        let resp = answer(&q, &c, &t, "myself").unwrap();
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1);
        assert_eq!(&resp[resp.len() - 4..], &[10, 0, 0, 7]);
    }

    #[test]
    fn answer_ptr_v4() {
        let mut t = SubnetTree::new();
        t.add(sn("10.0.0.5"), "alice".into());

        let q = mk_query("5.0.0.10.in-addr.arpa", TYPE_PTR);
        let resp = answer(&q, &cfg(), &t, "myself").unwrap();
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1);
        // RDATA tail is wire-encoded "alice.tinc.internal."
        let want = encode_name("alice.tinc.internal");
        assert_eq!(&resp[resp.len() - want.len()..], &want[..]);
    }

    /// PTR for an IP covered only by a /24, not a /32: NXDOMAIN.
    /// `lookup_ipv4` would find the /24 (longest-prefix-match) but
    /// PTR semantics want exact-host. The prefix==32 filter catches
    /// this.
    #[test]
    fn answer_ptr_v4_only_range_nx() {
        let mut t = SubnetTree::new();
        t.add(sn("10.0.0.0/24"), "alice".into());

        let q = mk_query("5.0.0.10.in-addr.arpa", TYPE_PTR);
        let resp = answer(&q, &cfg(), &t, "myself").unwrap();
        assert_eq!(
            u16::from_be_bytes([resp[2], resp[3]]) & 0x0F,
            RCODE_NXDOMAIN
        );
    }

    /// What stays local with `DNSForward` set: the suffix zone and PTRs of
    /// host subnets. Everything else goes upstream.
    #[test]
    fn owns_suffix_and_host_ptrs_only() {
        let mut t = SubnetTree::new();
        t.add(sn("10.0.0.5"), "alice".into());
        t.add(sn("10.1.0.0/24"), "bob".into());
        let c = cfg();
        let owns = |name: &str, qtype| owns(&mk_query(name, qtype), &c, &t);
        assert!(owns("alice.tinc.internal", TYPE_A));
        assert!(owns("Nobody.TINC.internal", TYPE_AAAA));
        assert!(owns("tinc.internal", TYPE_A));
        assert!(owns("x.alice.tinc.internal", 65));
        assert!(owns("5.0.0.10.in-addr.arpa", TYPE_PTR));
        assert!(!owns("example.com", TYPE_A));
        assert!(!owns("eviltinc.internal", TYPE_A));
        assert!(!owns("5.0.1.10.in-addr.arpa", TYPE_PTR));
        assert!(!owns("8.8.8.8.in-addr.arpa", TYPE_PTR));
        // Unparseable: answered (FORMERR) or dropped locally, never relayed.
        assert!(super::owns(&[0x12, 0x34, 0x01, 0x00, 0, 2], &c, &t));
    }

    #[test]
    fn parse_upstream_forms() {
        assert_eq!(
            parse_upstream("192.0.2.1"),
            Some("192.0.2.1:53".parse().unwrap())
        );
        assert_eq!(
            parse_upstream("192.0.2.1:5353"),
            Some("192.0.2.1:5353".parse().unwrap())
        );
        assert_eq!(
            parse_upstream("2001:db8::1"),
            Some("[2001:db8::1]:53".parse().unwrap())
        );
        assert_eq!(
            parse_upstream("[2001:db8::1]:54"),
            Some("[2001:db8::1]:54".parse().unwrap())
        );
        assert_eq!(parse_upstream("resolver"), None);
    }

    #[test]
    fn answer_ptr_v6() {
        let mut t = SubnetTree::new();
        t.add(sn("2001:db8::1"), "alice".into());

        let arpa = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa";
        let q = mk_query(arpa, TYPE_PTR);
        let resp = answer(&q, &cfg(), &t, "myself").unwrap();
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1);
    }

    // match_v4 / match_v6.

    fn mk_udp4(dst: Ipv4Addr, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; ETHER_SIZE + IP4_SIZE + UDP_SIZE];
        p[12..14].copy_from_slice(&ETH_P_IP.to_be_bytes());
        p[ETHER_SIZE] = 0x45;
        p[ETHER_SIZE + 9] = IPPROTO_UDP;
        // src
        p[ETHER_SIZE + 12..ETHER_SIZE + 16].copy_from_slice(&[10, 0, 0, 1]);
        // dst
        p[ETHER_SIZE + 16..ETHER_SIZE + 20].copy_from_slice(&dst.octets());
        let udp = ETHER_SIZE + IP4_SIZE;
        p[udp..udp + 2].copy_from_slice(&54321u16.to_be_bytes());
        p[udp + 2..udp + 4].copy_from_slice(&dport.to_be_bytes());
        p.extend_from_slice(payload);
        p
    }

    #[test]
    fn match_v4_hit() {
        let dns_ip = Ipv4Addr::new(10, 255, 255, 53);
        let payload = mk_query("x.tinc.internal", TYPE_A);
        let pkt = mk_udp4(dns_ip, 53, &payload);
        let (src, sport, dns) = match_v4(&pkt, dns_ip).unwrap();
        assert_eq!(src, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(sport, 54321);
        assert_eq!(dns, &payload[..]);
    }

    #[test]
    fn match_v4_wrong_dst() {
        let dns_ip = Ipv4Addr::new(10, 255, 255, 53);
        let pkt = mk_udp4(Ipv4Addr::new(10, 0, 0, 99), 53, &mk_query("x", TYPE_A));
        assert!(match_v4(&pkt, dns_ip).is_none());
    }

    #[test]
    fn match_v4_wrong_port() {
        let dns_ip = Ipv4Addr::new(10, 255, 255, 53);
        let pkt = mk_udp4(dns_ip, 80, &mk_query("x", TYPE_A));
        assert!(match_v4(&pkt, dns_ip).is_none());
    }

    /// IP options (`ihl > 5`): rejected. Keeps offset math fixed;
    /// the kernel resolver doesn't set them.
    #[test]
    fn match_v4_ip_options_rejected() {
        let dns_ip = Ipv4Addr::new(10, 255, 255, 53);
        let mut pkt = mk_udp4(dns_ip, 53, &mk_query("x.tinc.internal", TYPE_A));
        pkt[ETHER_SIZE] = 0x46; // ihl=6
        assert!(match_v4(&pkt, dns_ip).is_none());
    }

    fn mk_udp6(dst: Ipv6Addr, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; ETHER_SIZE + IP6_SIZE + UDP_SIZE];
        p[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());
        // version=6 in high nibble of byte 0
        p[ETHER_SIZE] = 0x60;
        p[ETHER_SIZE + 6] = IPPROTO_UDP; // nxt
        // src = fd00::1
        let src: Ipv6Addr = "fd00::1".parse().unwrap();
        p[ETHER_SIZE + 8..ETHER_SIZE + 24].copy_from_slice(&src.octets());
        p[ETHER_SIZE + 24..ETHER_SIZE + 40].copy_from_slice(&dst.octets());
        let udp = ETHER_SIZE + IP6_SIZE;
        p[udp..udp + 2].copy_from_slice(&54321u16.to_be_bytes());
        p[udp + 2..udp + 4].copy_from_slice(&dport.to_be_bytes());
        p.extend_from_slice(payload);
        p
    }

    #[test]
    fn match_v6_hit() {
        let dns_ip: Ipv6Addr = "fd00::53".parse().unwrap();
        let payload = mk_query("x.tinc.internal", TYPE_A);
        let pkt = mk_udp6(dns_ip, 53, &payload);
        let (src, sport, dns) = match_v6(&pkt, &dns_ip).unwrap();
        assert_eq!(src, "fd00::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(sport, 54321);
        assert_eq!(dns, &payload[..]);
    }

    // wrap_v4 / wrap_v6: kernel-verifiable checksums.

    /// Pin the IPv4 wrapping. Kernel verifies the IP checksum on RX
    /// (drops silently if wrong); the netns integration test catches
    /// that, but a unit-level pin is cheaper to debug.
    #[test]
    fn wrap_v4_shape() {
        let dns_reply = b"\x12\x34\x85\x00\x00\x00\x00\x00\x00\x00\x00\x00";
        let frame = wrap_v4(
            &[0u8; 14],
            dns_reply,
            Ipv4Addr::new(10, 255, 255, 53),
            Ipv4Addr::new(10, 0, 0, 1),
            54321,
        );
        assert_eq!(frame.len(), 14 + 20 + 8 + 12);
        assert_eq!(frame[12..14], crate::packet::ETH_P_IP.to_be_bytes());
        // IP version+ihl
        assert_eq!(frame[14], 0x45);
        // proto = UDP
        assert_eq!(frame[14 + 9], 17);
        // IP checksum: re-verify by recomputing over the header with
        // the sum field included — RFC 1071 says it should sum to 0.
        let ip_hdr = &frame[14..14 + 20];
        assert_eq!(inet_checksum(ip_hdr, 0xFFFF), 0);
        // UDP src port = 53, dst = 54321
        assert_eq!(u16::from_be_bytes([frame[34], frame[35]]), 53);
        assert_eq!(u16::from_be_bytes([frame[36], frame[37]]), 54321);
        // payload echoed
        assert_eq!(&frame[14 + 20 + 8..], dns_reply);
    }

    /// IPv6 UDP checksum: mandatory (RFC 8200 §8.1). The kernel
    /// REJECTS zero checksum on v6. Re-verify the pseudo-header sum.
    #[test]
    fn wrap_v6_checksum_verifies() {
        let dns_reply = b"\x12\x34\x85\x00\x00\x00\x00\x00\x00\x00\x00\x00";
        let src: Ipv6Addr = "fd00::53".parse().unwrap();
        let dst: Ipv6Addr = "fd00::1".parse().unwrap();
        let frame = wrap_v6(&[0u8; 14], dns_reply, &src, &dst, 54321);

        assert_eq!(frame.len(), 14 + 40 + 8 + 12);
        let ip6 = &frame[14..14 + 40];
        let udp = &frame[14 + 40..14 + 40 + 8];
        let payload = &frame[14 + 40 + 8..];

        // Rebuild pseudo, fold everything in: should sum to 0.
        let mut pseudo = Ipv6Pseudo::default();
        pseudo.ip6_src.copy_from_slice(&ip6[8..24]);
        pseudo.ip6_dst.copy_from_slice(&ip6[24..40]);
        pseudo.set_length(u32::from(u16::from_be_bytes([udp[4], udp[5]])));
        pseudo.set_next(u32::from(IPPROTO_UDP));

        let mut ck = inet_checksum(pseudo.as_bytes(), 0xFFFF);
        ck = inet_checksum(udp, ck);
        ck = inet_checksum(payload, ck);
        // Non-zero on the wire (RFC 8200), and round-trips to 0.
        assert_ne!(u16::from_ne_bytes([udp[6], udp[7]]), 0);
        assert_eq!(ck, 0);
    }
}
