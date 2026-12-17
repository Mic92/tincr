//! `Daemon` — all mutable daemon state as one struct, plus the main loop.
//!
//! Loop shape: tick → turn → match. `IoWhat` is the `W` in
//! `EventLoop<W>`. `run()` consumes `self`; teardown is `Drop`.

use crate::underlay::UnderlayAddr;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tinc_proto::Subnet;

use crate::inthash::IntHashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use crate::event::{EventLoop, Ready, SelfPipe, TimerHandle, Timers};
use crate::graph::{EdgeId, Graph, NodeId, Route};
use gossip::GraphDirty;
use slotmap::SlotMap;
use tinc_conf::HostDirs;
use tinc_crypto::sign::SigningKey;
use tinc_device::Device;
use tinc_proto::AddrStr;

use crate::conn::Connection;
use crate::control::ControlSocket;
use crate::egress::UdpEgress;
use crate::listen::{Listener, Tarpit};
use crate::node_id::NodeId6Table;
use crate::outgoing::{Outgoing, OutgoingId};
use crate::seen::SeenRequests;
use crate::subnet_tree::SubnetTree;
use crate::{icmp, mac_lease, route_mac};

mod autoconnect;
mod connect;
mod dns_forward;
mod dormant;
mod dp;
mod dump;
mod gossip;
pub(crate) mod intervals;
mod metaconn;
pub(crate) mod net;
pub use net::MAX_PENDING_META;
mod ondemand;
mod periodic;
mod punch;
mod purge;
mod settings;
mod setup;
mod tx_control;
mod udp_info;
mod underlay;

pub(crate) use dp::DataPlane;
pub use settings::{DaemonSettings, ForwardingMode, RoutingMode};
use tinc_conf::hostdirs::rebase_path;

use crate::bgresolve::DnsWorker;
use crate::dispatch::ConnOptions;
use crate::dns::DnsConfig;
use crate::event::MAX_EVENTS_PER_TURN;
use crate::portmap::Portmapper;
pub use crate::portmap::UpnpMode;
use crate::scriptworker::ScriptWorker;
use crate::sd_notify;
use crate::shard::NodeView;
use crate::shard::TunnelHandles;
use crate::shard::TxSnapshot;
use crate::shard::runtime::ShardRuntime;
pub(crate) use settings::{
    load_settings, parse_connect_to_from_config, parse_subnets_from_config, read_sptps_kex,
};
use std::fs;
use std::io;

// SPTPS record-type bits for the per-tunnel data channel.
// Type 0 = plain IP packet (router mode, no compression). Bits are OR-combined.
pub(crate) const PKT_NORMAL: u8 = 0;
const PKT_COMPRESSED: u8 = 1;
const PKT_MAC: u8 = 2;
const PKT_PROBE: u8 = 4;

// dispatch enums - the W in EventLoop<W> / Timers<W> / SelfPipe<W>

pub use crate::ids::ConnId;

/// Per-peer runtime annotation. Split from graph topology so
/// `tinc-graph` stays `#![no_std]`-clean.
#[derive(Debug, Clone)]
pub struct NodeState {
    /// Our edge to this peer. `terminate_connection` deletes +
    /// broadcasts `DEL_EDGE`.
    pub edge: Option<EdgeId>,
    /// Direct connection. None = known but not directly connected.
    pub conn: Option<ConnId>,
    /// TCP addr, port rewritten to UDP.
    pub(crate) edge_addr: Option<UnderlayAddr>,
    /// Avg of RTTs, ms.
    pub edge_weight: i32,
    /// Top byte = peer's `PROT_MINOR`.
    pub edge_options: ConnOptions,
}

/// Six variants = six io callbacks the event loop dispatches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoWhat {
    /// Self-pipe read end.
    Signal,
    /// Control socket listener.
    UnixListener,
    /// TUN/TAP fd. `Dummy.fd()` → None → never registered.
    Device,
    /// Meta connection.
    Conn(ConnId),
    /// TCP listener. u8: MAXSOCKETS=16.
    Tcp(u8),
    /// UDP listener.
    Udp(u8),
    /// Shard worker punt eventfd (index into the worker vec).
    ShardPunt(u8),
    /// `DNSForward` socket: 0 = IPv4, 1 = IPv6.
    DnsUpstream(u8),
}

/// Timer dispatch tags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimerWhat {
    /// +1s. Connection liveness sweep.
    Ping,
    /// +5s. Autoconnect + contradicting-edge backoff.
    Periodic,
    /// +`keylifetime`s (default 3600). Forces SPTPS rekey on every
    /// active tunnel.
    KeyExpire,
    /// +10s. Gossip dedup-cache eviction.
    AgePastRequests,
    /// +10s. Lazy-armed on first `learn_mac` (when `MacLeases::learn`
    /// returns true = empty).
    AgeSubnets,
    /// Per-outgoing retry backoff.
    RetryOutgoing(OutgoingId),
    /// `sd_notify(WATCHDOG=1)` keepalive at half of `WatchdogSec`.
    /// Armed iff `WATCHDOG_USEC` was in the env at startup. Driven
    /// from the event loop (not a side thread) so a wedged loop
    /// stops pinging and systemd actually restarts us.
    Watchdog,
    /// One-shot: fire the sim-open dial for a `Delaying` punch.
    Punch(NodeId),
    /// One-shot: replay RST-killed punch dials from the same ports.
    PunchRedial(NodeId),
    /// `OnDemand`: idle check while awake.
    OnDemandIdle,
    /// `OnDemand`: earliest held-packet deadline.
    OnDemandHold,
    /// `OnDemand`: deadline of the doorbell keepalive's `PONG`.
    OnDemandPong,
    /// Doorbell relay: earliest deadline of a packet held for a sleeper.
    DoorbellHold,
}

/// TERM/QUIT/INT all map to Exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalWhat {
    /// SIGHUP.
    Reload,
    /// SIGTERM/INT/QUIT. Carries the raw signum so the exit log
    /// can say which one (post-mortem: `^C` vs `systemctl stop`
    /// vs `kill -QUIT`).
    Exit(i32),
    /// SIGALRM.
    Retry,
}

/// What `run()` returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunOutcome {
    /// Loop returned cleanly (`running` set false by a handler).
    Clean,
    /// Poll returned an error.
    PollError,
}

/// Daemon-side wrapper around `Listener`. Bundles the last
/// `IP_TOS`/`IPV6_TCLASS` set on the UDP socket (only `setsockopt`
/// when changed) and the egress sender. Kept here, not on
/// `Listener`, so `listen.rs` stays event-loop-agnostic.
pub(crate) struct ListenerSlot {
    pub(crate) listener: Listener,
    pub(crate) last_tos: u8,
    /// `UdpEgress` for this listener's UDP socket. `linux::Fast`
    /// (`UDP_SEGMENT` cmsg, one sendmsg per batch) on Linux;
    /// `Portable` (count × sendto, same wire output) elsewhere.
    /// `Box<dyn>`: vtable indirect per-BATCH (~20k/s @ 10G × 2ns
    /// ≈ nothing). Lives here, not in a parallel `Vec`, because
    /// the `sock` index already picks the slot - one fewer
    /// coherence invariant to maintain.
    pub(crate) egress: Box<dyn UdpEgress>,
}

/// The daemon. Everything that was a global is a field; `run()` is
/// the main loop.
///
/// Why fields are `pub(crate)` not `pub`: the loop body matches on
/// `IoWhat` and reaches into all the fields. There's no encapsulation
/// to defend - the loop is the daemon. The Rust gain is `&mut self`
/// exclusivity: the compiler knows no two handlers run concurrently.
#[expect(clippy::struct_excessive_bools)] // independent gates
// (overwrite_mac, any_pcap, etc), not a state enum.
pub struct Daemon {
    // arena.
    /// Slotmap not `Vec<Option>` - generational keys. A `ConnId`
    /// from a closed connection is a different key than the next
    /// connection allocated in the same slot.
    pub(crate) conns: SlotMap<ConnId, Connection>,

    // substrate.
    /// The TUN/TAP. `Box<dyn>` - the variant (`Dummy`/`Tun`/`Fd`/
    /// `Raw`/`Bsd`) is chosen at setup time by `DeviceType`.
    pub(crate) device: Box<dyn Device>,

    /// The control listener.
    pub(crate) control: ControlSocket,

    /// TCP+UDP pairs. `IoWhat::Tcp(i)` indexes here. `Vec` not
    /// array because `Listener` doesn't impl `Default` (sockets
    /// aren't defaultable).
    pub(crate) listeners: Vec<ListenerSlot>,

    /// Tarpit ring buffer + leaky-bucket state. Mutated on every
    /// TCP accept.
    pub(crate) tarpit: Tarpit,

    /// Inbound meta conns accepted but not yet past `on_ack`.
    /// Aggregate backstop for many-source slowloris (`Tarpit` is
    /// per-IP). Decremented via `Connection::counted_pending`.
    pub(crate) pending_meta: usize,
    /// Rate-limits the cap-rejection warning to once per minute.
    pub(crate) pending_meta_warned_at: Option<Instant>,

    /// 64 hex chars. Compared in `handle_id`.
    pub(crate) cookie: String,

    /// Kept so `Drop` can unlink.
    pub(crate) pidfile: PathBuf,

    /// Our node name from `tinc.conf:Name`. Appears in the
    /// `send_id` greeting and in dump output.
    pub(crate) name: String,

    /// Our Ed25519 private key. Loaded once at startup from
    /// `confbase/ed25519_key.priv` (or `Ed25519PrivateKeyFile`).
    /// Used for SPTPS auth: every peer handshake clones this via
    /// `to_blob`/`from_blob` (`SigningKey` deliberately isn't
    /// `Clone` - the roundtrip makes copies visible). Never
    /// reloaded (a key change is a daemon restart, not a SIGHUP).
    pub(crate) mykey: SigningKey,

    /// Kept so `id_h` peer-branch can resolve `hosts/NAME` paths.
    /// Stored once here, borrowed into each `IdCtx`.
    pub(crate) confbase: PathBuf,
    /// `hosts/` plus `HostsOverlayDirectory`. Not reloadable.
    pub(crate) hosts: HostDirs,
    /// `-o` overrides, re-merged on reload.
    pub(crate) cmdline_conf: tinc_conf::Config,

    /// Our options bitfield (`PROT_MINOR` in top byte). Built from
    /// global `IndirectData`/`TCPOnly`/`PMTUDiscovery`/`ClampMSS` at
    /// `setup()`.
    pub(crate) myself_options: ConnOptions,

    /// Read back from `listeners[0].udp_port()` after bind.
    /// `bind_reusing_port` makes UDP follow TCP's ephemeral with
    /// `Port = 0`, so this equals `listeners[0].local.port()`.
    pub(crate) my_udp_port: u16,

    /// Topology half: nodes + directed edges. What `sssp`/`mst`
    /// walk. Split from runtime annotation - see `NodeState` doc.
    ///
    /// `myself` is added at setup. Transitively-known nodes are
    /// added by `lookup_or_add_node` from `ADD_EDGE/ADD_SUBNET`
    /// handlers. The graph crate has no name→id reverse lookup -
    /// that's `node_ids` below.
    pub(crate) graph: Graph,

    /// name → `NodeId`. The reverse lookup `tinc-graph` doesn't
    /// have. Populated alongside `graph.add_node()` in
    /// `lookup_or_add_node`.
    ///
    /// Invariant: every entry's `NodeId` is a live slot in `graph`.
    /// Nodes are never deleted (only on `purge`); when del lands,
    /// it removes from here too.
    pub(crate) node_ids: HashMap<String, NodeId>,

    /// Our own `NodeId` in `graph`. The `from == myself` checks in
    /// the edge/subnet handlers compare against this.
    pub(crate) myself: NodeId,

    /// The routing table. `ADD_SUBNET` inserts, `DEL_SUBNET` removes,
    /// `route_ipv4` reads, `dump subnets` walks.
    pub(crate) subnets: SubnetTree,

    /// DNS stub config. `None` = feature off (the TUN-intercept
    /// branch in `forward_packet` never fires). Non-reloadable: the
    /// magic IP has to be added to the TUN in `tinc-up`, and
    /// re-running that mid-daemon is the same can-of-worms as
    /// `DeviceType` reload.
    pub(crate) dns: Option<DnsConfig>,
    /// `DNSForward` sockets and queries in flight.
    pub(crate) dns_fwd: dns_forward::DnsForward,

    /// Anti-loop dedup for flooded ADD/DEL messages. Handlers call `seen.check(body)`
    /// before processing; `true` → dup, drop silently.
    /// `AgePastRequests` timer evicts old entries.
    pub(crate) seen: SeenRequests,

    /// Runtime annotation for directly connected peers (created in `on_ack`): which
    /// conn serves the node plus the edge metadata from ACK. Transitively known
    /// nodes are graph-only. Keyed by `NodeId`, which is never freed in tincd,
    /// avoiding a name round-trip at per-packet sites.
    pub(crate) nodes: IntHashMap<NodeId, NodeState>,

    /// Per-edge wire addresses `(addr, port, local_addr, local_port)` as raw
    /// `AddrStr`, so `dump_edges` round-trips them byte-exact; `graph::Edge` stays
    /// topology-only. Populated by `on_ack` and `on_add_edge`, removed alongside
    /// `graph.del_edge`.
    pub(crate) edge_addrs: HashMap<EdgeId, (AddrStr, AddrStr, AddrStr, AddrStr)>,

    /// Per-packet state; everything gossip/timer/meta-conn machinery touches lives
    /// in `Daemon` proper. The exception is `dp.tunnels`, which gossip pokes on
    /// reachability changes and `ans_key`; `self.dp.tunnels` outside `net/` and
    /// `tx_control` is the grep pattern for that boundary.
    pub(crate) dp: DataPlane,

    /// UDP fast-path lookup: every packet has `[dst_id6][src_id6]`
    /// prefix; receiver maps `src_id6` → `NodeId` to find which
    /// SPTPS state to feed. Populated
    /// alongside `node_ids` in `lookup_or_add_node`.
    pub(crate) id6_table: NodeId6Table,

    /// Incremented when a peer claims we have an edge we don't.
    /// Read by `periodic_handler`: if it exceeds a threshold,
    /// log+restart. The contradiction means
    /// our world-view diverged from the mesh's badly enough that
    /// gossip won't converge.
    pub(crate) contradicting_add_edge: u32,
    /// Same, for `DEL_EDGE`: peer says we DON'T have an edge we DO have.
    pub(crate) contradicting_del_edge: u32,

    /// Set by `on_add_edge` so a `send_everything` burst costs one BFS.
    /// Any record that may read reachability flushes it first.
    pub(crate) graph_dirty: GraphDirty,

    /// Seconds the periodic handler blocks for when contradicting-
    /// edge counters exceed 100. The "two daemons fighting over the
    /// same Name" backoff: doubled each time it triggers (cap 3600),
    /// halved each clean period (floor 10). Default 10.
    pub(crate) sleeptime: u32,

    /// ICMP rate-limit time base. The limiter only compares for
    /// same-second; any monotonic-integer source works. We use
    /// daemon-uptime seconds. Set at setup; never reset.
    pub(crate) started_at: Instant,

    /// Rate-limit state for ICMP error synthesis. Max 3/sec across
    /// all unreachable destinations.
    pub(crate) icmp_ratelimit: icmp::IcmpRateLimit,

    /// Laptop-suspend detector: if `now - this > 2 *
    /// udp_discovery_timeout`, the daemon was asleep - force-close
    /// every connection (the peers gave up on us; sending into stale
    /// SPTPS contexts produces "failed signature" noise on the other
    /// side). Updated each `on_ping_tick`.
    /// `clock::boottime()` at the last sweep, for suspend detection.
    pub(crate) last_periodic_run_time: Duration,

    /// Kernel-chosen interface name (`tun0`, `tinc0`). Captured at
    /// setup from `device.iface()` because the trait borrow blocks
    /// `&mut self` at script call sites.
    pub(crate) iface: String,

    /// Off-loop FIFO executor for host/subnet hooks: slow scripts
    /// must not freeze the data plane on reachability flips.
    pub(crate) script_worker: ScriptWorker,

    /// Derived, not a config var: `(device emits full eth frames) &&
    /// (Mode=router)`. Router-mode IGNORES MACs but the kernel
    /// doesn't - a TAP write with zero dst-MAC is dropped by the rx
    /// filter. Fix: snatch the kernel's MAC from its own ARP/NDP
    /// solicits, stamp it onto outgoing frames. See `mymac`.
    pub(crate) overwrite_mac: bool,

    /// The kernel's interface MAC. Seeded at setup (SIOCGIFHWADDR on
    /// Linux TAP), then REFRESHED on every ARP/NDP from the kernel -
    /// the eth-src of those frames is the kernel's MAC. Init
    /// `{0xFE,0xFD,0,0,0,0}` (locally-administered placeholder).
    pub(crate) mymac: [u8; 6],

    /// Consecutive device-read failures. Reset on success. At 10:
    /// exit. A flapping TUN means the kernel device is gone;
    /// tight-looping forever helps nobody.
    pub(crate) device_errors: u32,

    /// One slot per `ConnectTo` in `tinc.conf`. Populated by
    /// `try_outgoing_connections` at setup. The mark-sweep only
    /// fires on SIGHUP-reload.
    pub(crate) outgoings: SlotMap<OutgoingId, Outgoing>,

    /// Names whose `hosts/NAME` has an `Address =` line; populated by
    /// `load_all_nodes`, read by `autoconnect::decide` as the eligible-to-dial
    /// gate. A set rather than a `NodeState` field because `NodeState` is
    /// direct-peers-only while this covers every hosts/ file.
    pub(crate) has_address: HashSet<String>,

    /// In-flight sim-open punches by peer. One per peer max.
    /// Cleared on dial / expiry / peer connecting another way.
    pub(crate) punches: HashMap<NodeId, punch::PunchEntry>,
    /// Punch conns in flight, for RST recovery.
    pub(crate) punch_dials: HashMap<ConnId, punch::PunchDial>,
    /// Failed punch dials awaiting their re-dial timer.
    pub(crate) punch_redials: HashMap<NodeId, (TimerHandle, Vec<punch::PunchDial>)>,

    /// Per-node "don't re-add as a shortcut before" stamp. Set in
    /// `execute_auto_action` on `Disconnect{AutoShortcut}` and
    /// `CancelPending` of a shortcut slot. Read by
    /// `decide_autoconnect`. Keyed by name (the node may not have a
    /// `TunnelState` after the conn drops).
    pub(crate) shortcut_backoff: HashMap<String, Instant>,

    /// Previous `decide_autoconnect` sample time, for the EWMA dt.
    /// `None` until the first periodic tick.
    pub(crate) last_autoconnect_tick: Option<Instant>,

    /// Last `sssp` result, indexed by `NodeId.0`; `dump_nodes` reads
    /// nexthop/via/distance from it, `run_graph_and_log` replaces it. `Arc` because
    /// `sssp` builds a fresh `Vec` anyway and the TX fast path clones a snapshot;
    /// not `ArcSwap`, whose per-read fence cost 2.4% on a single-threaded loop for
    /// nothing.
    pub(crate) last_routes: Arc<Vec<Option<Route>>>,

    /// MST membership. We store the edge IDs and map at broadcast
    /// time (`NodeState.edge` is the conn→edge link). Populated by
    /// `run_graph()`.
    pub(crate) last_mst: Vec<EdgeId>,

    /// `route_mac`'s lookup table. `HashMap<Mac, owner-name>`.
    /// Maintained alongside `subnets`: every `Subnet::Mac` add/del
    /// also updates this. `route_mac.rs` takes the flat map directly
    /// (testability - see `route_mac.rs` doc). Five sync sites: `learn_mac`,
    /// `on_age_subnets`, `on_add_subnet`, `on_del_subnet`, reload.
    pub(crate) mac_table: HashMap<route_mac::Mac, String>,

    /// Expiry tracker for our learned MACs (those owned by
    /// `myself`). Not all MAC subnets - peers' learned MACs are in
    /// `mac_table` (via gossip `ADD_SUBNET`) but not here. Lifecycles
    /// kept separate (see `mac_lease.rs` doc).
    pub(crate) mac_leases: mac_lease::MacLeases,
    /// What the sandbox must leave openable for the device.
    pub(crate) device_node: Option<PathBuf>,
    pub(crate) netname: Option<String>,
    /// Our `Subnet =` lines as of the last (re)load. Reload diffs these.
    pub(crate) config_subnets: HashSet<Subnet>,

    /// Log-once latch for the `MAX_MAC_LEASES` cap in `learn_mac`.
    pub(crate) mac_cap_warned: bool,

    /// Lazy-created on the first `learn()` (when `learn()` returns
    /// `true` = "table was empty"). `Option` skips an idempotency
    /// check.
    pub(crate) age_subnets_timer: Option<TimerHandle>,

    // settings.
    /// The config knobs. Reload swaps this.
    pub(crate) settings: DaemonSettings,

    /// Tracks whether `device_enable()` (tinc-up) has fired.
    /// When `device_standby`, tinc-up fires on first reachable peer,
    /// tinc-down on last unreachable. This bool prevents double-fire
    /// (we process transitions one-by-one not in a batch - simpler
    /// to track explicitly than to do exact-count arithmetic).
    pub(crate) device_enabled: bool,

    // event loop machinery.
    /// epoll + slot table. Generic over `IoWhat`.
    pub(crate) ev: EventLoop<IoWhat>,
    /// Timer wheel. Generic over `TimerWhat`.
    pub(crate) timers: Timers<TimerWhat>,
    /// Self-pipe + handler table. Generic over `SignalWhat`.
    pub(crate) signals: SelfPipe<SignalWhat>,
    /// Kept so the match arm can re-arm.
    pub(crate) pingtimer: TimerHandle,
    /// Re-arms +10s.
    pub(crate) age_timer: TimerHandle,
    /// Re-arms +5s.
    pub(crate) periodictimer: TimerHandle,
    /// Re-arms +`keylifetime`.
    pub(crate) keyexpire_timer: TimerHandle,
    /// `sd_notify(WATCHDOG=1)` timer + interval. `None` when not
    /// running under a systemd unit with `WatchdogSec=` (the env
    /// var was unset). The interval is cached so the match arm can
    /// re-arm without re-reading env.
    pub(crate) watchdog: Option<(TimerHandle, Duration)>,

    /// Loaded from `confbase/invitations/ed25519_key.priv`. `None`
    /// when no invitations have been issued (the file doesn't
    /// exist) - the `?` greeting is then rejected at `id_h`.
    /// Re-loaded on SIGHUP.
    pub(crate) invitation_key: Option<SigningKey>,

    /// mtime threshold for `conns_to_terminate`. Initialized to
    /// daemon-start time; first SIGHUP compares against start.
    pub(crate) last_config_check: SystemTime,

    /// The loop condition. Handlers set `running = false`; the loop
    /// checks before each iteration.
    pub(crate) running: bool,

    /// Cheap gate before `send_pcap`. Armed by `REQ_PCAP`. LAZILY
    /// recomputed inside `send_pcap` itself: the loop sets it false,
    /// then back to true if any conn still wants it. So a pcap
    /// subscriber dropping its connection costs one extra
    /// `send_pcap` walk - `terminate()` doesn't need to know about
    /// pcap.
    pub(crate) any_pcap: bool,

    /// Off-thread `getaddrinfo`. Owns the only call sites that hit
    /// libc DNS after setup. Drained in `on_periodic_tick`.
    pub(crate) dns_worker: DnsWorker,

    /// Off-thread DNS results for `Address=` hostnames, by node name.
    /// Chained into `addr_cache.known` alongside the edge-walk in `setup_outgoing_connection`. Cleared on `retry_outgoing` so
    /// each round re-resolves (dynamic DNS).
    pub(crate) dns_hints: HashMap<String, Vec<SocketAddr>>,

    /// Which node actually answered at a dialled address (from ACK, or
    /// from an `ID` naming someone else). The edge-walk skips gossiped
    /// candidates owned by another node, e.g. a `NATed` leaf reported at
    /// its hub's listener (#100).
    pub(crate) addr_owners: HashMap<SocketAddr, String>,

    /// Unix time of each node's last reachability change, for `tinc info`.
    pub(crate) state_changed: HashMap<NodeId, u64>,

    /// Resolved SOCKS/HTTP proxy address(es). Empty until the worker
    /// answers (or after a failed lookup) — callers don't distinguish
    /// "pending" from "NXDOMAIN", they just retry. `do_outgoing_
    /// connection` dials `[0]`.
    pub(crate) proxy_addrs: Vec<SocketAddr>,

    /// UPnP-IGD/NAT-PMP refresh thread.
    /// `Some` iff `UPnP != no` and the feature is compiled in. Polled
    /// from `on_periodic_tick`.
    pub(crate) portmapper: Option<Portmapper>,

    /// TX fast-path snapshot. The Super arm `mem::take`s this,
    /// calls `tx_probe(&snap, ...)`, runs the seal-send loop on
    /// `Some`, restores. `None` until setup finishes; `Default` for
    /// `mem::take`.
    pub(crate) tx_snap: Option<TxSnapshot>,

    /// Per-peer fast-path handles. Same `Arc` as in `tx_snap.tunnels`;
    /// kept here so `minmtu`/`udp_addr` updates have a place to
    /// write without `mem::take`-ing the snapshot. `store(Relaxed)`
    /// here is visible to the next `tx_probe`'s `load(Relaxed)` — no
    /// fence, no fan-out, no wake. Populated at `HandshakeDone`;
    /// cleared at `BecameUnreachable`.
    pub(crate) tunnel_handles: IntHashMap<NodeId, Arc<TunnelHandles>>,

    /// Data-plane worker threads (`Shards > 1`); empty otherwise.
    pub(crate) shards: ShardRuntime,

    /// `OnDemand = yes` sleep/wake state; `None` otherwise.
    pub(crate) ondemand: Option<ondemand::OnDemand>,

    /// Doorbells we hold for sleeping `OnDemand` nodes.
    pub(crate) doorbells: dormant::Doorbells,
}

impl Daemon {
    /// Refresh the TX snapshot's subnet trie. Called after each
    /// `subnets.add()`/`del()` (gossip, MAC lease, purge, reload).
    /// Clones the `BTreeMap` (O(n) String clones); subnet churn is
    /// gossip-rate, not packet-rate. No-op until setup builds the
    /// snapshot — setup runs the script subnet adds before that point,
    /// and the snapshot's initial clone covers them.
    pub(super) fn tx_snap_refresh_subnets(&mut self) {
        if let Some(s) = self.tx_snap.as_mut() {
            s.subnets = Arc::new(self.subnets.clone());
        }
        self.publish_shard_snap();
    }

    /// Refresh routes + node view. Called at the END of
    /// `run_graph_and_log` (after the transition loop, so `reachable`
    /// is post-BFS) and after `purge` (the only path that removes from
    /// `node_ids` without a follow-up BFS).
    pub(super) fn tx_snap_refresh_graph(&mut self) {
        if let Some(s) = self.tx_snap.as_mut() {
            s.routes = Arc::clone(&self.last_routes);
            // Size from the slab itself: `last_routes` is empty until
            // the first `run_graph_and_log` (e.g. peerless `tinc purge`).
            s.ns = Arc::new(NodeView::build(
                &self.graph,
                &self.node_ids,
                &self.nodes,
                self.graph.slab_len(),
            ));
            // id6_table changes at the same sites that change
            // node_ids: lookup_or_add_node (gossip.rs:33) and purge
            // (purge.rs:164). Both already call this hook. The
            // periodic.rs `load_all_nodes` reload doesn't add new
            // node_ids (it only reads hosts/ for subnets), so it
            // doesn't change id6_table either. One clone covers all.
            s.id6 = Arc::new(self.id6_table.clone());
        }
        self.publish_shard_snap();
    }

    /// Whether every packet must take the slow path. `overwrite_mac`
    /// (Router on TAP) is here because the RX fast path doesn't stamp the
    /// eth header.
    pub(crate) fn slowpath_gate(&self) -> bool {
        self.any_pcap
            || self.dns.is_some()
            || self.settings.routing_mode != RoutingMode::Router
            || self.settings.priorityinheritance
            || self.overwrite_mac
    }

    /// Re-derive the snapshot parts that change outside graph events
    /// (`tinc pcap`, reload, rekey), once per event-loop turn. Handlers
    /// that take the snapshot out can't lose an update this way.
    fn refresh_snapshot(&mut self) {
        let gate = self.slowpath_gate();
        let Some(s) = self.tx_snap.as_mut() else {
            return;
        };
        let same_tunnels = s.tunnels.len() == self.tunnel_handles.len()
            && s.tunnels.iter().all(|(nid, h)| {
                self.tunnel_handles
                    .get(nid)
                    .is_some_and(|live| Arc::ptr_eq(h, live))
            });
        if s.slowpath_all == gate && same_tunnels {
            return;
        }
        s.slowpath_all = gate;
        if !same_tunnels {
            s.tunnels.clone_from(&self.tunnel_handles);
        }
        self.publish_shard_snap();
    }

    /// Push the current snapshot to the shard workers (no-op when
    /// sharding is off). Called after every `tx_snap` mutation site.
    pub(crate) fn publish_shard_snap(&self) {
        if let Some(s) = &self.tx_snap {
            self.shards.publish(s);
        }
    }
}

/// A daemon whose fds are open and scripts have run, but which has no
/// threads yet. `main` drops privileges and enters the sandbox in this
/// state, because both only apply to threads created afterwards.
pub struct Bound(Daemon);

impl Bound {
    /// For the sandbox allow-list.
    #[must_use]
    pub fn hosts_overlay(&self) -> Option<&Path> {
        self.0.hosts.overlay()
    }

    /// For the sandbox allow-list.
    #[must_use]
    pub fn device_node(&self) -> Option<&Path> {
        self.0.device_node.as_deref()
    }

    /// Rebase stored paths after `chroot(root)`.
    pub fn chrooted(&mut self, root: &Path) {
        let d = &mut self.0;
        d.confbase = rebase_path(&d.confbase, root);
        d.hosts = d.hosts.rebased(root);
        for o in d.outgoings.values_mut() {
            o.addr_cache.rebase(root);
        }
    }

    /// Spawn the worker threads.
    #[must_use]
    pub fn start(self) -> Daemon {
        let mut d = self.0;
        d.shards.start();
        d.dns_worker.start();
        d.script_worker.start();
        d.spawn_portmapper();
        d
    }
}

impl Daemon {
    /// Node name for logging. tincd never calls `Graph::del_node`
    /// (only `del_edge`; nodes accumulate monotonically), so any
    /// `NodeId` obtained from `node_ids`, `id6_table`, `last_routes`,
    /// or an `Edge`'s endpoints is always live. The `<gone>`
    /// fallback never fires - it exists because `Graph::node`
    /// returns `Option` (the graph crate doesn't know tincd's
    /// monotonic-node usage).
    pub(super) fn node_log_name(&self, nid: NodeId) -> &str {
        self.graph.node(nid).map_or("<gone>", |n| n.name.as_str())
    }

    /// Panics if `id` is not in the slotmap. Callers hold an id obtained
    /// from a live dispatch and must not have `terminate()`d it since.
    #[inline]
    #[expect(clippy::expect_used, reason = "documented: callers hold a live ConnId")]
    pub(super) fn conn_mut(&mut self, id: ConnId) -> &mut Connection {
        self.conns.get_mut(id).expect("ConnId not live")
    }

    #[inline]
    #[expect(clippy::expect_used, reason = "documented: callers hold a live ConnId")]
    pub(super) fn conn(&self, id: ConnId) -> &Connection {
        self.conns.get(id).expect("ConnId not live")
    }

    /// The `while running` loop around `tinc-event`'s single-iteration `turn()`;
    /// consumes `self`, teardown is `Drop`. Per iteration: `timers.tick` (fire
    /// timers, then compute the timeout so a self-re-arming timer yields the right
    /// deadline; a ping timer may close a conn before it polls readable), dispatch
    /// fired timers, `ev.turn(timeout)`, dispatch fired I/O. `timeout = None`
    /// blocks forever, safe because `tick()` returns `None` only with no timers
    /// armed and we always re-arm.
    #[must_use]
    pub fn run(mut self) -> RunOutcome {
        // Reusable buffers. `tick`/`turn`/`drain` clear these
        // before pushing.
        let mut fired_timers = Vec::with_capacity(8);
        let mut fired_io = Vec::with_capacity(MAX_EVENTS_PER_TURN);
        let mut fired_signals = Vec::with_capacity(4);

        while self.running {
            self.refresh_snapshot();
            self.debug_check_paths();
            // timers.
            // tick(): cache `now`, drain expired. Ignore returned
            // deadline — handlers below re-arm, recompute after.
            let _ = self.timers.tick(&mut fired_timers);
            for &t in &fired_timers {
                match t {
                    TimerWhat::Ping => self.on_ping_tick(),
                    TimerWhat::AgePastRequests => self.on_age_past_requests(),
                    TimerWhat::RetryOutgoing(oid) => self.wake_outgoing(oid),
                    TimerWhat::Periodic => {
                        // Return is the would-sleep duration; only
                        // the unit test reads it.
                        let _ = self.on_periodic_tick();
                    }
                    TimerWhat::AgeSubnets => {
                        self.on_age_subnets();
                    }
                    TimerWhat::KeyExpire => {
                        self.on_keyexpire();
                    }
                    TimerWhat::Watchdog => {
                        sd_notify::notify_watchdog();
                        if let Some((tid, iv)) = &self.watchdog {
                            self.timers.set(tid, *iv);
                        }
                    }
                    TimerWhat::Punch(nid) => {
                        self.on_punch_timer(nid);
                    }
                    TimerWhat::PunchRedial(nid) => {
                        self.on_punch_redial_timer(nid);
                    }
                    TimerWhat::OnDemandIdle => self.on_ondemand_idle(),
                    TimerWhat::OnDemandHold => self.ondemand_flush(),
                    TimerWhat::OnDemandPong => self.on_ondemand_pong(),
                    TimerWhat::DoorbellHold => self.doorbell_flush(),
                }
            }

            // poll.
            // Recompute after dispatch (handlers re-arm). Floor 1ms:
            // sub-ms rounds to epoll_wait(0) and spins; all timers
            // here are second-granularity so the slop is invisible.
            // No drain→dispatch loop — re-arm-at-now would livelock.
            let timeout = self
                .timers
                .next_timeout()
                .map(|d| d.max(Duration::from_millis(1)));
            if let Err(e) = self.ev.turn(timeout, &mut fired_io) {
                log::error!(target: "tincd",
                            "Error while waiting for input: {e}");
                return RunOutcome::PollError;
            }
            // I/O handlers stamp `last_ping_time` etc. from this clock;
            // `tick()`'s snapshot is from before the wait.
            self.timers.refresh();

            // io dispatch.
            for &(what, ready) in &fired_io {
                match what {
                    IoWhat::Signal => {
                        // drain reads all pending bytes (signals
                        // coalesce in the pipe).
                        self.signals.drain(&mut fired_signals);
                        for &s in &fired_signals {
                            self.on_signal(s);
                        }
                        fired_signals.clear();
                    }

                    IoWhat::UnixListener => {
                        self.on_unix_accept();
                    }

                    IoWhat::Conn(id) => {
                        // The connection might have been terminated
                        // by an EARLIER event in this same batch
                        // (e.g., pingtimer closed it). Stale key →
                        // None: the generation guard.
                        if !self.conns.contains_key(id) {
                            continue;
                        }
                        // Async-connect probe first. On success fall through to write/read
                        // dispatch: the socket is writable and the ID line queued, so flush in this
                        // wake rather than the next (an optimisation under LT epoll, not a
                        // requirement). Spurious and failed probes return.
                        if self.conn(id).connecting {
                            if !self.on_connecting(id) {
                                // Spurious / failed.
                                continue;
                            }
                            // Success: fall through. The ID line is
                            // queued; flush it now (outbuf nonempty
                            // → `on_conn_writable`). The conn might
                            // have been terminated by an io_set
                            // failure inside finish_connecting.
                            if !self.conns.contains_key(id) {
                                continue;
                            }
                        }
                        // Write before read. tinc-event already orders
                        // WRITE-before-READ in the per-fd event pair.
                        if matches!(ready, Ready::Write) {
                            self.on_conn_writable(id);
                        } else {
                            self.on_conn_readable(id);
                        }
                    }

                    IoWhat::Device => {
                        // Edge-triggered: drain until EAGAIN.
                        self.on_device_read();
                    }

                    IoWhat::Tcp(i) => {
                        self.on_tcp_accept(i);
                    }

                    IoWhat::Udp(i) => {
                        self.on_udp_recv(i);
                    }

                    IoWhat::ShardPunt(k) => {
                        self.on_shard_punt(k);
                    }
                    IoWhat::DnsUpstream(i) => {
                        self.on_dns_upstream(i);
                    }
                }
            }

            // log tap drain.
            // The `log::Log` impl is `'static` and can't reach
            // `&mut self.conns`. It pushes to a thread-local buffer;
            // drain here. Once-per-turn batching is fine: log lines
            // accumulate in outbuf until the next WRITE event anyway.
            self.flush_log_tap();
            // Held packets go once their route or key shows up.
            if self
                .ondemand
                .as_ref()
                .is_some_and(ondemand::OnDemand::has_held)
            {
                self.ondemand_flush();
            }
            if self.doorbells.has_held() {
                self.doorbell_flush();
            }
        }

        log::info!(target: "tincd", "Terminating");
        RunOutcome::Clean
    }

    // timer handlers.
}

impl Drop for Daemon {
    /// Unlink pidfile + socket. `ControlSocket::drop` already
    /// unlinks the socket; we do the pidfile.
    fn drop(&mut self) {
        // As C: peers' down-hooks, then our subnet-down, then tinc-down,
        // each only after everything queued before it has run.
        let peers: Vec<NodeId> = self
            .graph
            .node_ids()
            .filter(|&n| n != self.myself && self.graph.node(n).is_some_and(|n| n.reachable))
            .collect();
        for node in peers {
            self.run_node_down_scripts(node);
        }
        self.script_worker.flush();
        for s in &self.subnets.owned_by(&self.name) {
            self.run_subnet_script_sync(false, &self.name, s);
        }

        if self.device_enabled {
            self.run_script("tinc-down");
        }
        let _ = fs::remove_file(&self.pidfile);
        // Signal handlers stay installed (SelfPipe::drop doesn't del
        // them - see tinc-event/sig.rs Drop doc). Process is exiting;
        // doesn't matter.
    }
}

/// Why `Daemon::setup` failed.
#[derive(Debug, thiserror::Error)]
pub enum SetupError {
    /// Config read/parse error, or required field missing.
    #[error("{0}")]
    Config(String),
    /// OS resource: socket, file, epoll. `what` says WHICH resource
    /// so an EACCES from TUN open is distinguishable from one from
    /// pidfile write — the bare errno alone leaves the operator
    /// guessing.
    #[error("{what}: {source}")]
    Io {
        /// Human label for the failing operation.
        what: String,
        /// Underlying errno.
        #[source]
        source: io::Error,
    },
}

impl SetupError {
    /// Tag an I/O error with the operation that produced it.
    pub(crate) fn io(what: impl Into<String>, source: io::Error) -> Self {
        Self::Io {
            what: what.into(),
            source,
        }
    }
}

// `setup()` and `run()` aren't unit-testable (SelfPipe singleton,
// process-global signal handlers); tests/stop.rs covers them in a subprocess.
// Testable here: enum shapes and rate-limit/backoff arithmetic.

#[cfg(test)]
mod tests {
    use super::*;

    /// Rate limit on the Unreachable arm. Max 3/sec. Can't
    /// construct a full `Daemon` (`SelfPipe` singleton); test the
    /// `IcmpRateLimit` directly with the same `freq=3` the daemon
    /// uses. The wiring (daemon-uptime-secs as the key) is
    /// exercised by the `real_tun_unreachable` netns test.
    #[test]
    fn ratelimit_drops_after_3() {
        let mut rl = icmp::IcmpRateLimit::new();
        // Same second: first 3 pass, 4th drops.
        assert!(!rl.should_drop(42, 3));
        assert!(!rl.should_drop(42, 3));
        assert!(!rl.should_drop(42, 3));
        assert!(rl.should_drop(42, 3), "4th call same-sec must drop");
        assert!(rl.should_drop(42, 3), "5th call same-sec still drops");
        // Next second: counter resets.
        assert!(!rl.should_drop(43, 3));
    }

    /// Storm-detection backoff arithmetic on a fake, since a full `Daemon` can't be
    /// built here. Mirrors `on_periodic_tick`; the storm case is hard to induce in
    /// integration, so pin the math.
    #[test]
    fn periodic_contradicting_edge_backoff() {
        // Same arithmetic as `on_periodic_tick`.
        fn step(add: u32, del: u32, sleeptime: u32) -> (u32, Duration) {
            if del > 100 && add > 100 {
                let d = Duration::from_secs(u64::from(sleeptime));
                (sleeptime.saturating_mul(2).min(3600), d)
            } else {
                ((sleeptime / 2).max(10), Duration::ZERO)
            }
        }

        // Clean period: halve, floor at 10.
        assert_eq!(step(0, 0, 10), (10, Duration::ZERO));
        assert_eq!(step(0, 0, 100), (50, Duration::ZERO));
        assert_eq!(step(0, 0, 11), (10, Duration::ZERO)); // 5 → floor
        // Both must exceed 100.
        assert_eq!(step(101, 50, 10), (10, Duration::ZERO));
        assert_eq!(step(50, 101, 10), (10, Duration::ZERO));

        // Storm: sleep `sleeptime`, then double.
        assert_eq!(step(101, 101, 10), (20, Duration::from_secs(10)));
        assert_eq!(step(101, 101, 20), (40, Duration::from_secs(20)));
        // Cap at 3600.
        assert_eq!(step(101, 101, 2000), (3600, Duration::from_secs(2000)));
        assert_eq!(step(101, 101, 3600), (3600, Duration::from_hours(1)));
    }
}
