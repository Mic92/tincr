//! `request_t` enum + `atoi`-style discriminant parsing.
//!
//! Every protocol line starts with a decimal integer: the request number.
//! `receive_request` does `atoi(request)` and dispatches. The actual
//! message parsing happens in the per-type handlers (`id_h`, `add_edge_h`,
//! etc.); this module is just the discriminant.
//!
//! ## Why no full `parse(line) -> Message` here
//!
//! The C handlers don't share a parse layer — each does its own `sscanf`
//! and immediately mutates daemon state. There's no `struct id_msg` to
//! port. The Rust message types live in per-handler modules (`edge.rs`,
//! `auth.rs`, ...) once those are written; this enum is just the
//! `match atoi(first_field)` part.

use core::fmt;

/// Wire request types. Values match `request_t` in `protocol.h`.
///
/// `STATUS` and `ERROR` are legacy types with no handler. They're here
/// because the discriminant values are positional and skipping them
/// would shift everything after.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Request {
    Id = 0,
    Metakey = 1,
    Challenge = 2,
    ChalReply = 3,
    Ack = 4,
    /// Legacy; no handler.
    Status = 5,
    /// Legacy; no handler.
    Error = 6,
    Termreq = 7,
    Ping = 8,
    Pong = 9,
    AddSubnet = 10,
    DelSubnet = 11,
    AddEdge = 12,
    DelEdge = 13,
    KeyChanged = 14,
    ReqKey = 15,
    AnsKey = 16,
    Packet = 17,
    /// 1.1 only: control socket.
    Control = 18,
    /// 1.1 only. Not a "real" request — sub-type of `ReqKey`.
    /// `request_entries[REQ_PUBKEY] = {NULL, ...}`.
    ReqPubkey = 19,
    /// 1.1 only. Same.
    AnsPubkey = 20,
    /// 1.1 only: SPTPS-tunnelled UDP packet over TCP.
    SptpsPacket = 21,
    /// 1.1 only.
    UdpInfo = 22,
    /// 1.1 only.
    MtuInfo = 23,
    /// tincr only: "hold this connection as my doorbell while I sleep"
    /// (`docs/design/ondemand.md`). Sent by an `OnDemand` node, either
    /// on a live meta connection or, on a fresh one, right before its `ACK`.
    /// The relay answers `DORMANT 0` (held) or `DORMANT 1` (refused, then
    /// closes). Only sent to peers whose `ACK` options carry the doorbell
    /// bit; 66..68 leave a gap above C's `LAST = 24`, like the punch
    /// sub-types.
    Dormant = 66,
    /// tincr only: relay → sleeper, "someone sent you a packet".
    Wake = 67,
    /// tincr only: sleeper → relay, "awake": the doorbell turns back into
    /// a normal meta connection without a new handshake.
    Awake = 68,
}

impl Request {
    /// Discriminant → enum. `None` for out-of-range, including the
    /// guard values `ALL = -1` and `LAST = 24`.
    #[must_use]
    pub const fn from_id(id: i32) -> Option<Self> {
        // Explicit match over transmute: adding a variant without a
        // case here is a compile error.
        Some(match id {
            0 => Self::Id,
            1 => Self::Metakey,
            2 => Self::Challenge,
            3 => Self::ChalReply,
            4 => Self::Ack,
            5 => Self::Status,
            6 => Self::Error,
            7 => Self::Termreq,
            8 => Self::Ping,
            9 => Self::Pong,
            10 => Self::AddSubnet,
            11 => Self::DelSubnet,
            12 => Self::AddEdge,
            13 => Self::DelEdge,
            14 => Self::KeyChanged,
            15 => Self::ReqKey,
            16 => Self::AnsKey,
            17 => Self::Packet,
            18 => Self::Control,
            19 => Self::ReqPubkey,
            20 => Self::AnsPubkey,
            21 => Self::SptpsPacket,
            22 => Self::UdpInfo,
            23 => Self::MtuInfo,
            66 => Self::Dormant,
            67 => Self::Wake,
            68 => Self::Awake,
            _ => return None,
        })
    }

    /// Leading request number, without consuming (handlers re-scan with `%*d`).
    /// Stricter than `atoi`: no leading whitespace and digits must be followed
    /// by space or end, so `0garbage` is rejected rather than read as `0` and
    /// masking a corrupted line.
    #[must_use]
    pub fn peek(line: &str) -> Option<Self> {
        let end = line
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(line.len());
        if end == 0 {
            return None;
        }
        // The token must be followed by space or end. `0 ...` ok, `0x` no.
        match line.as_bytes().get(end) {
            None | Some(b' ') => {}
            _ => return None,
        }
        Self::from_id(line[..end].parse().ok()?)
    }
}

impl fmt::Display for Request {
    /// `printf %d` — just the number. For building messages.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        (*self as u8).fmt(f)
    }
}

/// Protocol version constants. `PROT_MAJOR.PROT_MINOR` in `protocol.h`.
///
/// Different `MAJOR` → cannot connect. `MINOR` is feature-negotiation
/// (1.1 features are gated on peer minor). Minor is encoded in the
/// `options` bitfield's high byte (see `protocol_auth.c` line 867:
/// `(options & 0xffffff) | (PROT_MINOR << 24)`).
pub const PROT_MAJOR: u8 = 17;
pub const PROT_MINOR: u8 = 7;

/// `REQ_KEY` extension sub-type for the sim-open punch
/// (`docs/PUNCH.md`). Only ever a `REQ_KEY` reqno field; C tinc
/// logs and ignores unknown values. 64/65 leave a gap above C's
/// `LAST = 24` so upstream can grow without colliding.
pub const REQ_KEY_PUNCH: i32 = 64;
/// Timing trigger, no payload. Responder waits `RTT/2` then dials.
pub const REQ_KEY_PUNCH_SYNC: i32 = 65;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_roundtrip() {
        for i in 0..24 {
            let r = Request::from_id(i).unwrap();
            assert_eq!(r as i32, i);
            assert_eq!(r.to_string(), i.to_string());
        }
        assert!(Request::from_id(-1).is_none()); // all guard
        assert!(Request::from_id(24).is_none()); // LAST guard
    }

    #[test]
    fn peek() {
        assert_eq!(Request::peek("0 alice 17.7"), Some(Request::Id));
        assert_eq!(Request::peek("12 a b c"), Some(Request::AddEdge));
        assert_eq!(Request::peek("8"), Some(Request::Ping)); // no body
        assert_eq!(Request::peek("99 x"), None); // out of range
        assert_eq!(Request::peek(""), None);
        assert_eq!(Request::peek("x"), None);
        assert_eq!(Request::peek("0x"), None); // not space-terminated
        // atoi would accept this; we don't.
        assert_eq!(Request::peek(" 8"), None);
    }
}
