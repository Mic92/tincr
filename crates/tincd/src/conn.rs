//! Per-connection state and line buffer.
//!
//! C's `sptps_t` callback re-enters `connection_t`; we can't because
//! `&mut self.sptps` would alias `&mut self`. `receive()` returns
//! `Vec<Output>` for the daemon to dispatch after the borrow ends.
//!
//! `LineBuf::read_line` returns `Range<usize>` rather than `&str`:
//! the equivalent `&str` is invalidated by the next push, like C's
//! `char*` from `buffer_readline`.

use std::fmt::Write as _;
use std::io;
use std::net::SocketAddr;
use std::ops::Range;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::sys::socket::send;
use nix::unistd::read;

use tinc_crypto::os_rng;
use tinc_crypto::sign::PUBLIC_LEN;
use tinc_proto::Request;
use tinc_proto::msg::{SptpsPacket, TcpPacket};
use tinc_sptps::{Output, Role, Sptps, SptpsError};

use crate::dispatch;
use crate::dispatch::ConnOptions;
use crate::dispatch::CtlReq;
use crate::event::IoId;
use crate::ids::OutgoingId;
use crate::invitation_serve::InvitePhase;
use crate::msg_nosignal;
use crate::seen::FloodLimiter;
use crate::socks::ProxyWait;
use std::fmt;
use std::fmt::Arguments;
use std::mem;
use std::str;

/// `fmt::Write` adapter for `Vec<u8>` (which only impls `io::Write`).
struct VecFmt<'a>(&'a mut Vec<u8>);
impl fmt::Write for VecFmt<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

/// Read chunk size: max packet (1673, no jumbo) rounded to 2048 + 128.
pub(crate) const MAXBUFSIZE: usize = 2176;

/// `name` of an accepted conn until its ID arrives.
pub(crate) const UNKNOWN_NAME: &str = "<unknown>";

/// What the next bytes of an SPTPS meta stream are.
#[derive(Debug, Default)]
enum Expect {
    #[default]
    Request,
    /// After `17 LEN`: the next record is a raw VPN frame.
    Packet(u16),
    /// After `21 LEN`: that many unframed bytes.
    Blob(u16, Vec<u8>),
}

/// Hard cap on queued outbuf bytes, checked at append. The periodic
/// sweep only catches a peer that stopped reading after `PingTimeout`.
/// 1 MiB is well above any legitimate burst.
pub(crate) const OUTBUF_HARD_CAP: usize = 1 << 20;

// LineBuf

/// `data[offset..]` is live; `data[..offset]` is consumed but not yet
/// compacted.
#[derive(Default)]
pub(crate) struct LineBuf {
    data: Vec<u8>,
    /// Index of first unconsumed byte.
    offset: usize,
    /// Bytes consumed over the buffer's lifetime.
    drained: u64,
}

impl LineBuf {
    /// Compacts if doing so avoids a realloc (simpler than the
    /// `offset/7 > len/8` heuristic).
    pub(crate) fn add(&mut self, bytes: &[u8]) {
        if self.offset > 0 && self.data.len() + bytes.len() > self.data.capacity() {
            self.data.drain(..self.offset);
            self.offset = 0;
        }
        self.data.extend_from_slice(bytes);
    }

    /// `buffer_readline`. Range indexes `bytes_raw()`; stays valid
    /// until next `add`/`consume`/`read_line`.
    ///
    /// NO reset-on-empty here: the returned range would be into a
    /// cleared buffer. Reset lives in
    /// `add()`/`consume()` instead.
    pub(crate) fn read_line(&mut self) -> Option<Range<usize>> {
        let nl = self.live().iter().position(|&b| b == b'\n')?;
        let start = self.offset;
        let end = start + nl;
        self.offset = end + 1;
        Some(start..end)
    }

    #[must_use]
    pub(crate) const fn live_len(&self) -> usize {
        self.data.len() - self.offset
    }

    #[must_use]
    pub(crate) const fn is_empty(&self) -> bool {
        self.offset >= self.data.len()
    }

    /// Full backing slice. Index with a range from `read_line`.
    #[must_use]
    pub(crate) fn bytes_raw(&self) -> &[u8] {
        &self.data
    }

    #[must_use]
    pub(crate) fn live(&self) -> &[u8] {
        self.data.get(self.offset..).unwrap_or_default()
    }

    /// Advance the cursor (after partial `send()`).
    #[must_use]
    pub(crate) const fn drained(&self) -> u64 {
        self.drained
    }

    pub(crate) fn consume(&mut self, n: usize) {
        self.offset += n;
        self.drained += n as u64;
        if self.offset >= self.data.len() {
            self.data.clear();
            self.offset = 0;
        }
    }

    /// SPTPS-transition handoff: the same `recv()` delivering the ID
    /// line may also carry SPTPS bytes (Nagle-coalesced). C handles
    /// this mid-read in `receive_meta`'s do-while; we split
    /// feed/drain, so the daemon calls this after `id_h` and re-feeds.
    pub(crate) fn take_rest(&mut self) -> Vec<u8> {
        let rest = self.live().to_vec();
        self.data.clear();
        self.offset = 0;
        rest
    }
}

// Connection

/// One meta connection (TCP peer or unix control client).
// The bools are independent bits (a conn is active and pinged in
// steady state); a state enum doesn't fit.
#[expect(clippy::struct_excessive_bools)]
pub(crate) struct Connection {
    fd: OwnedFd,
    /// Event-loop registration for `fd`. `None` only in the narrow
    /// window between `conns.insert` and `ev.add` (the `IoWhat` needs
    /// the `ConnId`, so the slot exists first). Tests that build a
    /// `Connection` without an event loop leave it `None`.
    pub io_id: Option<IoId>,
    pub inbuf: LineBuf,
    pub outbuf: LineBuf,
    /// Set when an outbuf append would exceed [`OUTBUF_HARD_CAP`].
    /// The periodic sweep terminates any conn with `dead == true`;
    /// further appends are dropped.
    pub dead: bool,
    /// Next request the peer may send; `None` = any.
    pub allow_request: Option<Request>,
    pub control: bool,
    /// Set only by `new_control` (unix-socket accept). Gates the
    /// `^cookie` branch in `handle_id` — control is local-only.
    pub is_unix_ctl: bool,
    /// Set by `REQ_PCAP`; read by `send_pcap`.
    pub pcap: bool,
    /// pcap snaplen; 0 = full packet. u16: anything above MTU captures
    /// everything anyway.
    pub pcap_snaplen: u16,
    /// When `Some`, SPTPS records dispatch via
    /// `dispatch_invitation_outputs` (raw bytes, not request lines).
    pub invite: Option<InvitePhase>,
    /// `"<unknown>"` until `id_h`.
    pub name: String,
    /// Set at accept; never changes.
    pub hostname: String,
    /// Activity stamp for the idle sweep. Control conns get +1h,
    /// refreshed on stream writes.
    pub last_ping_time: Instant,
    /// `outbuf`'s drained count at the last check, and when the queue
    /// was last empty or moved.
    flush_progress: (u64, Instant),
    /// `>= 2` means SPTPS; `< 2` is rejected.
    pub protocol_minor: u8,
    /// Peer's public key, loaded by `id_h`.
    pub ecdsa: Option<[u8; PUBLIC_LEN]>,
    /// Boxed: ~1KB, most conns are control with `None`.
    pub sptps: Option<Box<Sptps>>,
    /// Top byte is `PROT_MINOR`.
    pub options: ConnOptions,
    /// RTT ms. i32: wire `%d`.
    pub estimated_weight: i32,
    /// Connection start time, set at construct.
    pub start: Instant,
    /// `None` for unix-socket control.
    pub address: Option<SocketAddr>,
    /// Past-ACK mark that `broadcast_meta` keys on.
    pub active: bool,
    /// Counted in `Daemon::pending_meta`. Explicit flag because
    /// `outgoing`/`control` can be mutated mid-life (dup-conn
    /// `outgoing` transplant) and would miscount.
    pub counted_pending: bool,
    /// When `active` flipped true (`on_ack`). `None` pre-ACK. Read by
    /// the autoconnect snapshot builder so a freshly-activated
    /// shortcut conn isn't reaped before `min_hold`.
    pub activated_at: Option<Instant>,
    /// Meta `PING` in flight.
    pub pinged: bool,
    /// Send-time of the in-flight meta `PING`. `None` once `PONG`
    /// arrives. Separate from `last_ping_time` (that field is
    /// overloaded as a generic activity stamp).
    pub last_ping_sent: Option<Instant>,
    /// Last meta `PING`→`PONG` round-trip, ms. 0 = unmeasured.
    pub ping_rtt_ms: u32,
    /// RFC 6298 SRTT (α=1/8) over `ping_rtt_ms`. Seeded at `on_ack`
    /// from the connect-time weight so the first few pings can pull
    /// an inflated handshake sample down. 0 = unseeded.
    pub srtt_ms: u32,
    /// Last time this conn re-gossiped its own edge weight. Gates
    /// the 5·PingInterval re-advertise floor.
    pub last_weight_gossip: Option<Instant>,
    /// EINPROGRESS probe runs instead of read/write dispatch when set.
    pub connecting: bool,
    pub outgoing: Option<OutgoingId>,
    /// Handshake side, fixed at construction. Not `outgoing.is_some()`:
    /// that moves between conns and punch conns have none.
    pub role: Role,
    /// Proxy reply still to be read before the peer's ID line.
    pub proxy: Option<ProxyWait>,
    expect: Expect,

    // Per-host config extracted during the ID handshake; just the keys
    // the ACK exchange reads. None = absent.
    /// `hosts/NAME` `IndirectData`.
    pub host_indirect: Option<bool>,
    /// `hosts/NAME` `TCPOnly`.
    pub host_tcponly: Option<bool>,
    /// `hosts/NAME` `ClampMSS`.
    pub host_clamp_mss: Option<bool>,
    /// `hosts/NAME` `PMTUDiscovery`.
    pub host_pmtu_discovery: Option<bool>,
    /// `hosts/NAME` `Weight`.
    pub host_weight: Option<i32>,
    /// Link AEAD from `link_sptps_modes`, read by `handle_id` when it
    /// starts the meta-conn SPTPS.
    pub sptps_cipher: tinc_sptps::SptpsAead,
    /// PMTU clamp: min of per-host and global `PMTU`. `None` = neither
    /// set. Named `cap` not `host_` since it may come from tinc.conf.
    pub pmtu_cap: Option<u16>,
    /// Link KEX mode from `link_sptps_modes`.
    pub sptps_kex: tinc_sptps::SptpsKex,
    /// When `Some`, this conn receives `REQ_LOG` records for messages at
    /// or above the level (the wire's debug-level int is mapped at the
    /// `REQ_LOG` arm). No colour: we send the bare message.
    pub log_level: Option<log::Level>,
    /// Gossip re-forward rate limit; checked in `forward_request`.
    pub flood: FloodLimiter,
    /// Doorbell role (`docs/design/ondemand.md`). A dormant conn is
    /// not `active`: no edge, no gossip, no `PING` from the relay.
    pub dormant: Dormant,
    /// `OnDemand` asleep at `HandshakeDone`: our `ACK` waits for the
    /// peer's, which decides whether this conn becomes the doorbell.
    pub ack_deferred: bool,
    /// The peer's `ACK` port and weight, kept for activating the conn
    /// after a dormant spell.
    pub his_udp_port: u16,
    pub his_weight: i32,
    /// The peer's `ACK` announced `ConnOptions::DOORBELL`.
    pub peer_doorbell: bool,
}

/// Doorbell role of a meta connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Dormant {
    #[default]
    No,
    /// Relay: `DORMANT` arrived before the peer's `ACK`.
    Asked,
    /// Relay: holding this sleeper's doorbell.
    Held,
    /// `OnDemand` sleeper: our doorbell (`DORMANT` sent).
    Mine,
}

impl Dormant {
    /// Past the handshake and parked as a doorbell, on either end.
    #[must_use]
    pub(crate) const fn parked(self) -> bool {
        matches!(self, Self::Held | Self::Mine)
    }
}

/// Events from one `feed()`. Order matters: an `ADD_EDGE` before a
/// blob changes reachability that the blob's `route()` reads. C
/// dispatches each inside the callback; we batch but preserve order.
#[derive(Debug)]
pub(crate) enum SptpsEvent {
    Record(Output),
    /// `PACKET` payload: a raw VPN frame.
    Packet(Vec<u8>),
    /// `SPTPS_PACKET` blob (`dst[6]‖src[6]‖ct`).
    Blob(Vec<u8>),
}

/// `receive_meta` returns `bool`; we disambiguate "would block" vs
/// "drop me" and add the SPTPS-mode arm.
#[derive(Debug)]
pub(crate) enum FeedResult {
    /// Plaintext buffered; drain `read_line`. Pre-SPTPS only.
    Data,
    /// `EWOULDBLOCK` — spurious wakeup.
    WouldBlock,
    /// EOF, error, or SPTPS decrypt fail.
    Dead,
    /// SPTPS-mode events. Can be empty (partial record buffered).
    Sptps(Vec<SptpsEvent>),
}

impl Connection {
    /// Shared field defaults for the three constructors. Everything
    /// the variants don't care about lives here so adding a new
    /// `Connection` field touches one place, not three 40-line
    /// literals.
    fn new_base(fd: OwnedFd, name: String, hostname: String, now: Instant) -> Self {
        Self {
            fd,
            io_id: None,
            inbuf: LineBuf::default(),
            outbuf: LineBuf::default(),
            dead: false,
            allow_request: Some(Request::Id),
            control: false,
            is_unix_ctl: false,
            pcap: false,
            pcap_snaplen: 0,
            invite: None,
            name,
            hostname,
            last_ping_time: now,
            flush_progress: (0, now),
            protocol_minor: 0,
            ecdsa: None,
            sptps: None,
            options: ConnOptions::empty(),
            estimated_weight: 0,
            start: now,
            address: None,
            active: false,
            counted_pending: false,
            activated_at: None,
            pinged: false,
            last_ping_sent: None,
            ping_rtt_ms: 0,
            srtt_ms: 0,
            last_weight_gossip: None,
            connecting: false,
            outgoing: None,
            role: Role::Responder,
            proxy: None,
            expect: Expect::Request,
            host_indirect: None,
            host_tcponly: None,
            host_clamp_mss: None,
            host_pmtu_discovery: None,
            host_weight: None,
            sptps_cipher: tinc_sptps::SptpsAead::default(),
            pmtu_cap: None,
            sptps_kex: tinc_sptps::SptpsKex::default(),
            log_level: None,
            flood: FloodLimiter::new(),
            dormant: Dormant::No,
            ack_deferred: false,
            his_udp_port: 0,
            his_weight: 0,
            peer_doorbell: false,
        }
    }

    /// `handle_new_unix_connection`.
    #[must_use]
    pub(crate) fn new_control(fd: OwnedFd, now: Instant) -> Self {
        Self {
            is_unix_ctl: true,
            ..Self::new_base(
                fd,
                "<control>".to_string(),
                "localhost port unix".to_string(),
                now,
            )
        }
    }

    /// `handle_new_meta_connection`.
    #[must_use]
    pub(crate) fn new_meta(
        fd: OwnedFd,
        hostname: String,
        address: SocketAddr,
        now: Instant,
    ) -> Self {
        Self {
            address: Some(address),
            ..Self::new_base(fd, UNKNOWN_NAME.to_string(), hostname, now)
        }
    }

    /// `do_outgoing_connection`. `name` is the `ConnectTo` value;
    /// `id_h` checks the peer sent it.
    #[must_use]
    pub(crate) fn new_outgoing(
        fd: OwnedFd,
        name: String,
        hostname: String,
        address: SocketAddr,
        outgoing: OutgoingId,
        now: Instant,
    ) -> Self {
        Self {
            address: Some(address),
            connecting: true,
            outgoing: Some(outgoing),
            role: Role::Initiator,
            ..Self::new_base(fd, name, hostname, now)
        }
    }
}

impl AsFd for Connection {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl Connection {
    /// For `socket2::SockRef::from` (`getsockname` in `on_ack`).
    #[must_use]
    pub(crate) const fn owned_fd(&self) -> &OwnedFd {
        &self.fd
    }

    /// `dump connections` status word, bit-compatible with C tinc's
    /// packed `connection_status_t`: 0=pinged, 1=active, 2=connecting,
    /// 9=control, 10=pcap, 11=log; tincr's 20=dormant (a doorbell).
    #[must_use]
    pub(crate) const fn status_value(&self) -> u32 {
        let mut v = 0u32;
        if self.pinged {
            v |= 1 << 0;
        }
        // Bit 1 is unused in C tinc; tests poll it for "past ACK".
        if self.active {
            v |= 1 << 1;
        }
        if self.connecting {
            v |= 1 << 2;
        }
        if self.control {
            v |= 1 << 9;
        }
        if self.log_level.is_some() {
            v |= 1 << 11;
        }
        if self.pcap {
            v |= 1 << 10;
        }
        if self.dormant.parked() {
            v |= 1 << 20;
        }
        v
    }

    /// `receive_meta` recv-and-buffer half.
    ///
    /// `rng`: only touched on SPTPS rekey (HANDSHAKE → `send_kex`).
    pub(crate) fn feed(&mut self, rng: &mut impl rand_core::CryptoRng) -> FeedResult {
        let mut stack = [0u8; MAXBUFSIZE];

        // Cap shrinks as inbuf fills. SPTPS mode doesn't touch inbuf
        // so cap stays full (the SPTPS path skips `buffer_add`).
        let cap = if self.sptps.is_some() {
            MAXBUFSIZE
        } else {
            if self.inbuf.live_len() >= MAXBUFSIZE {
                log::error!(target: "tincd::meta",
                            "Input buffer full for {} — protocol violation", self.name);
                return FeedResult::Dead;
            }
            MAXBUFSIZE - self.inbuf.live_len()
        };
        let buf = stack.get_mut(..cap).unwrap_or_default();

        // `nix::unistd::read`: `OwnedFd` doesn't impl `io::Read`, and
        // `UnixStream::from(fd)` would take ownership (double-close).
        let n = match read(&self.fd, buf) {
            Ok(0) => {
                if self.control {
                    log::debug!(target: "tincd::conn",
                                "Connection closed by {}", self.name);
                } else {
                    log::info!(target: "tincd::conn",
                               "Connection closed by {}", self.name);
                }
                return FeedResult::Dead;
            }
            Ok(n) => n,
            Err(Errno::EWOULDBLOCK | Errno::EINTR) => {
                return FeedResult::WouldBlock;
            }
            Err(e) => {
                log::error!(target: "tincd::meta",
                            "Metadata socket read error for {}: {}",
                            self.name, io::Error::from(e));
                return FeedResult::Dead;
            }
        };
        let chunk = buf.get(..n).unwrap_or_default();
        self.feed_bytes(chunk, rng)
    }

    /// Bytes from the socket, or the leftover after the ID line.
    pub(crate) fn feed_bytes(
        &mut self,
        chunk: &[u8],
        rng: &mut impl rand_core::CryptoRng,
    ) -> FeedResult {
        let Some(mut sptps) = self.sptps.take() else {
            self.inbuf.add(chunk);
            return FeedResult::Data;
        };
        let r = self.feed_sptps(&mut sptps, chunk, rng);
        self.sptps = Some(sptps);
        r
    }

    /// One chunk can hold `[record "21 LEN" | raw blob | record]`, so the
    /// framing is decided record by record.
    fn feed_sptps(
        &mut self,
        sptps: &mut Sptps,
        chunk: &[u8],
        rng: &mut impl rand_core::CryptoRng,
    ) -> FeedResult {
        let mut events = Vec::new();
        let mut rest = chunk;
        while !rest.is_empty() {
            if let Expect::Blob(len, buf) = &mut self.expect {
                let want = usize::from(*len) - buf.len();
                let (now, later) = rest.split_at(want.min(rest.len()));
                buf.extend_from_slice(now);
                rest = later;
                if now.len() < want {
                    break;
                }
                let blob = mem::take(buf);
                self.expect = Expect::Request;
                events.push(SptpsEvent::Blob(blob));
                continue;
            }
            let outs = match sptps.receive(rest, rng) {
                Ok((0, _)) => {
                    log::warn!(target: "tincd::meta",
                               "SPTPS receive returned 0 for {}", self.name);
                    break;
                }
                Ok((consumed, outs)) => {
                    rest = rest.get(consumed..).unwrap_or_default();
                    outs
                }
                Err(e) => {
                    let level = match e {
                        SptpsError::DecryptFailed | SptpsError::BadSig => log::Level::Error,
                        _ => log::Level::Info,
                    };
                    log::log!(target: "tincd::meta", level,
                              "SPTPS error from {}: {e:?}", self.name);
                    return FeedResult::Dead;
                }
            };
            for o in outs {
                match self.frame(o) {
                    Ok(Some(ev)) => events.push(ev),
                    Ok(None) => {}
                    Err(()) => return FeedResult::Dead,
                }
            }
        }
        FeedResult::Sptps(events)
    }

    /// `None` for a `17`/`21` request whose payload follows.
    fn frame(&mut self, o: Output) -> Result<Option<SptpsEvent>, ()> {
        let Output::Record { record_type, bytes } = o else {
            return Ok(Some(SptpsEvent::Record(o)));
        };
        // C's request bound, so anything we relay, with an address
        // appended, still fits one SPTPS record.
        if bytes.len() > MAXBUFSIZE {
            log::error!(target: "tincd::meta", "Oversized request from {}", self.name);
            return Err(());
        }
        if record_type == 0 {
            if let Expect::Packet(len) = self.expect {
                self.expect = Expect::Request;
                if bytes.len() != usize::from(len) {
                    log::error!(target: "tincd::proto",
                        "TCP packet length mismatch from {}: record {} != {len}",
                        self.name, bytes.len());
                    return Err(());
                }
                return Ok(Some(SptpsEvent::Packet(bytes)));
            }
            // Only after ACK, where check_gate would admit them.
            let line = str::from_utf8(dispatch::record_body(&bytes)).ok();
            if self.allow_request.is_none()
                && let Some(line) = line
            {
                if line.starts_with("17 ")
                    && let Ok(p) = TcpPacket::parse(line)
                {
                    self.expect = Expect::Packet(p.len);
                    return Ok(None);
                }
                if line.starts_with("21 ")
                    && let Ok(p) = SptpsPacket::parse(line)
                {
                    if p.len > 0 {
                        self.expect = Expect::Blob(p.len, Vec::with_capacity(p.len.into()));
                    }
                    return Ok(None);
                }
            }
        }
        Ok(Some(SptpsEvent::Record(Output::Record {
            record_type,
            bytes,
        })))
    }

    /// Returns `true` when caller must skip the append. Sets `dead`
    /// and logs once on the first overflow.
    fn check_outbuf_cap(&mut self, adding: usize) -> bool {
        if self.dead {
            return true;
        }
        if self.outbuf.live_len().saturating_add(adding) > OUTBUF_HARD_CAP {
            log::info!(target: "tincd::conn",
                       "{} ({}): outbuf hard cap {} exceeded ({} queued, +{}) — dropping",
                       self.name, self.hostname, OUTBUF_HARD_CAP,
                       self.outbuf.live_len(), adding);
            self.dead = true;
            return true;
        }
        false
    }

    /// `send_meta_sptps`. Queue already-framed bytes.
    /// `bool` return is the `io_set` signal.
    pub(crate) fn send_raw(&mut self, bytes: &[u8]) -> bool {
        if self.check_outbuf_cap(bytes.len()) {
            return false;
        }
        let was_empty = self.outbuf.is_empty();
        self.outbuf.add(bytes);
        was_empty
    }

    /// `sptps_send_record` for arbitrary type + binary body. `send()`
    /// is type-0 + `\n`; invitation file chunks (`protocol_auth.c:
    /// 296,303,181`) are binary and the type-1/2 markers are empty.
    /// A failed seal marks the connection dead.
    pub(crate) fn send_sptps_record(&mut self, record_type: u8, body: &[u8]) -> bool {
        if self.dead {
            return false;
        }
        let was_empty = self.outbuf.is_empty();
        let Some(sptps) = self.sptps.as_deref_mut() else {
            log::error!(target: "tincd::conn", "{}: SPTPS record before SPTPS", self.name);
            self.dead = true;
            return false;
        };
        match sptps.send_record(record_type, body) {
            Ok(mut outs) => {
                // Nothing else rekeys a meta link, and a long-lived
                // TCP-only one can reach the nonce limit.
                if sptps.rekey_due()
                    && let Ok(kex) = sptps.force_kex(&mut os_rng())
                {
                    outs.extend(kex);
                }
                self.queue_wire(outs) && was_empty
            }
            Err(e) => {
                log::error!(target: "tincd::conn",
                            "{}: cannot send {}-byte record: {e:?}", self.name, body.len());
                self.dead = true;
                false
            }
        }
    }

    /// Queue sealed output. Returns `false` if the outbuf cap killed the conn.
    fn queue_wire(&mut self, outs: Vec<Output>) -> bool {
        for o in outs {
            if let Output::Wire { bytes, .. } = o {
                if self.check_outbuf_cap(bytes.len()) {
                    return false;
                }
                self.outbuf.add(&bytes);
            }
        }
        true
    }

    /// Queue one request line. Plaintext goes straight into outbuf; SPTPS wraps it
    /// as a type-0 record (the `\n` is redundant there but sent for compat; the
    /// receiver strips it). Returns `true` if outbuf went empty→nonempty.
    /// A failed seal marks the connection dead.
    pub(crate) fn send(&mut self, args: Arguments<'_>) -> bool {
        if self.dead {
            return false;
        }
        let mut line = Vec::with_capacity(64);
        let _ = write!(VecFmt(&mut line), "{args}"); // VecFmt is infallible
        line.push(b'\n');

        // `id_h` calls `send()` before `Sptps::start`, so `sptps` is
        // None for the id-reply line, which goes out plaintext.
        if self.sptps.is_some() {
            return self.send_sptps_record(0, &line);
        }

        let was_empty = self.outbuf.is_empty();
        if self.check_outbuf_cap(line.len()) {
            return false;
        }
        self.outbuf.data.extend_from_slice(&line);
        was_empty
    }

    /// How long the outbuf has been non-empty without draining a byte.
    /// Sampled by the 1 Hz sweep.
    pub(crate) fn flush_stalled(&mut self, now: Instant) -> Duration {
        let drained = self.outbuf.drained();
        if drained != self.flush_progress.0 || self.outbuf.is_empty() {
            self.flush_progress = (drained, now);
        }
        now.saturating_duration_since(self.flush_progress.1)
    }

    /// `handle_meta_write`.
    /// `Ok(true)` → outbuf empty, drop `IO_WRITE`. `Ok(false)` → more
    /// to send. `Err` → dead.
    ///
    /// # Errors
    /// `io::Error` from `send()`: `EPIPE`, `ECONNRESET`, etc.
    pub(crate) fn flush(&mut self) -> io::Result<bool> {
        if self.outbuf.is_empty() {
            return Ok(true);
        }

        let live = self.outbuf.live();
        // `send(2)`: ENOTSOCK is a useful sanity check.
        let n = match send(self.fd.as_raw_fd(), live, msg_nosignal()) {
            Ok(n) => n,
            Err(Errno::EWOULDBLOCK | Errno::EINTR) => {
                return Ok(false);
            }
            Err(e) => {
                return Err(e.into());
            }
        };

        self.outbuf.consume(n);

        Ok(self.outbuf.is_empty())
    }

    /// Send each row, then a `"{18} {req}"` terminator (the bare-
    /// header line that signals end-of-dump in the control proto).
    /// Returns `true` if outbuf went empty→nonempty across the batch.
    /// `rows` is owned-Vec because every callsite collects up front
    /// to drop the `&self` borrow before re-fetching `&mut conn`.
    pub(crate) fn send_dump(&mut self, rows: Vec<String>, req: CtlReq) -> bool {
        let mut nw = false;
        for row in rows {
            nw |= self.send(format_args!("{row}"));
        }
        nw |= self.send(format_args!("{} {req}", Request::Control));
        nw
    }

    #[cfg(test)]
    pub(crate) fn test_with_fd(fd: OwnedFd) -> Self {
        Self::new_control(fd, Instant::now())
    }
}

#[cfg(test)]
mod tests;
