# `OnDemand`: sleeping nodes and the doorbell

A node with `OnDemand = yes` (typically a phone) keeps no meta
connection and arms no timer while it is idle, so an idle daemon
causes no wakeups and no packets. One dormant connection, the
*doorbell*, lets the rest of the mesh wake it.

Code: `crates/tincd/src/daemon/ondemand.rs` (sleeping node),
`crates/tincd/src/daemon/dormant.rs` (relay). Tests:
`crates/tincd/tests/netns/ondemand.rs`,
`crates/tincd/tests/netns/doorbell.rs`.

## 1. Sleep and wake

- **Asleep:** no meta connection except the doorbell, no armed timer,
  `epoll_wait` without timeout. The control socket is still served.
- **Waking:** a directed unicast packet from the device, or `WAKE` from
  the relay (§2). The cause is logged
  ("Waking up: ...") under the log target `tincd::ondemand`, so an
  embedder running at `warn` can enable just these lines.
- **Race:** on wake all `ConnectTo` peers are dialled at once. The first
  to complete the handshake is kept, the others are closed. Handshake
  RTT is the proximity measure: on a LAN the local node wins, on mobile
  the nearest public one. If that connection fails, all are raced again.
- **Data:** per-peer SPTPS over direct UDP as usual, including
  `LocalDiscovery`. Packets that have no route or tunnel key yet are
  held (128 packets, 10 s) and replayed, so the first ping succeeds.
- **Idle:** after `IdleTimeout` seconds without directed unicast in
  either direction, all meta connections are closed (or one is parked
  as the doorbell, §2). Packets from the device count, and packets
  from peers addressed to one of this node's subnets. Multicast,
  broadcast (`224.0.0.0/4`, `255.255.255.255`, a known subnet's
  broadcast address, `ff00::/8`) and IPv6 link-local never count and
  never wake: on a real mesh that traffic (SSDP, IGMP, MLD, discovery
  beacons) is steady and would keep the node up forever. DNS to the
  local stub (`DNSAddress`) never counts either.
- **Incoming connections are refused while asleep.** A peer with an
  outgoing slot to the sleeper would otherwise redial right after every
  sleep and wake it again.

## 2. The doorbell

The relay is not configured. It is whichever capable `ConnectTo` peer
the sleeper reaches first, so it follows the network the device is on.

- **Capability.** Every tincr node in router mode that is not itself
  `OnDemand` sets `ConnOptions::DOORBELL` (`0x00800000`) in its `ACK`
  options. C tinc and tincr OR the peer's options into their own
  connection and edge, so an edge with the bit does not say which end
  set it: a capable node keeps the bit only if the peer set it too. A
  sleeper takes a node as capable if an edge pair carries the bit in
  both directions, or if that node's last `ACK` to the sleeper did; the
  latter wins. A `ConnectTo` peer it knows nothing about yet is dialled
  and its `ACK` decides. C tinc and older tincr are never asked.
- **Going to sleep.** On `IdleTimeout` the meta connection to a capable
  peer gets `DORMANT` instead of a close. Without one, the capable
  `ConnectTo` peers are raced: asleep, the sleeper holds back its `ACK`
  until the peer's arrives, and the first capable peer to answer gets
  `DORMANT` followed by the sleeper's `ACK`. The relay takes `DORMANT`
  in place of the next request, so the connection never becomes active
  (no edge, no state dump). The others are closed before they see an
  `ACK`. A freshly started sleeper races for a doorbell at once, so it
  is reachable before its first own packet.
- **Refusal.** The relay answers `DORMANT 0` (held) or `DORMANT 1`
  (refused, at most 100 held doorbells). On refusal the sleeper closes
  the connection and tries the next capable peer; with none left it
  sleeps without a doorbell, and traffic towards it gets ICMP
  unreachable as for any unreachable node.
- **Network change.** `REQ_RETRY` (`tinc retry`) while asleep drops
  dials begun on the old network, redials every capable `ConnectTo`
  peer including the current relay, and the winner replaces the old
  doorbell, all without waking. A relay holding two doorbells of one
  sleeper keeps the newer.
- **Waking.** The relay sends `WAKE`, the sleeper answers `AWAKE` on the
  same connection, and it is an ordinary meta connection again: both
  ends add their edge and exchange state as after `ACK`. No new
  handshake and no race.
- **Lost doorbell.** A closed doorbell starts a new race; the dead
  slot redials with the usual backoff.

## 3. The relay

For each held doorbell the relay:

- adds no edge, forwards no gossip and sends no `PING`; it closes the
  doorbell after 2 h without a `PING` from the sleeper;
- announces the sleeper's subnets as its own at weight + 1000, so the
  mesh routes them to the relay while the sleeper's own subnets are
  gone. Those are the subnets the graph attributes to the sleeper plus
  the `Subnet` lines of the relay's own `hosts/SLEEPER` (operator
  configuration, needed for a sleeper that was never active since the
  mesh came up); never what the sleeper itself claims. A subnet learned
  later is stood in for then, a `DEL_SUBNET` for the sleeper withdraws
  it;
- holds directed unicast for those subnets (per sleeper 64 packets,
  128 KiB, 10 s) and sends `WAKE`, repeated after 3 s for new traffic
  while no `AWAKE` came. On overflow or timeout it answers ICMP
  unreachable. Multicast, broadcast and link-local are dropped and
  never ring;
- on `AWAKE` withdraws the stand-in subnets and sends the held packets
  along the sleeper's own route.

The sleeper is not kept in the graph with an edge to the relay because
senders would then encrypt end to end to the sleeper: the relay could
not see the destination, and the sleeper is not there to answer the
key exchange.

Nodes with `StrictSubnets` reject the stand-in subnets unless their
`hosts/RELAY` lists them; with a relay that moves, they cannot wake the
sleeper and see it unreachable, as for any sleeping node.

## 4. Keepalive

The doorbell is a sleeper → relay TCP connection and has to survive
carrier NAT and firewall idle timeouts, which range from minutes to
hours. tincd arms no timer while asleep, so the keepalive is driven
from outside: control request 18 (`REQ_KEEPALIVE`) sends one `PING`
on the doorbell and closes it if no `PONG` comes within `PingTimeout`;
without a doorbell it starts a race. It answers `1` if a doorbell was
lost since the previous call, `0` otherwise. On Android an
`setAndAllowWhileIdle` alarm runs it (at most once per nine minutes in
Doze); the caller adapts the interval to the network. A sleeper without
such a caller (e.g. a laptop) relies on TCP closing and on the relay's
2 h window.

`dump connections` marks a doorbell with status bit 20; `tinc info`
names the bit "doorbell".

## 5. Cost

One keepalive on cellular promotes the radio for its inactivity tail,
roughly 5–12 J on LTE. At one exchange per 25 min that is about
0.3–0.7 kJ a day, below 1 % of a typical phone battery; at the
9-minute floor about three times that. An always-connected node sends
a meta `PING` every minute and UDP keepalives every few seconds per
tunnel, so the radio never goes idle. These are estimates, not
measurements.

## 6. Alternatives

A push service (UnifiedPush with ntfy, or FCM) could ring instead: the
relay would POST to the sleeper's push endpoint and the OS would
deliver it over its existing push connection. It adds a service outside
the mesh with its own credentials, the sleeper has to publish its
endpoint, and FCM depends on Google. The in-mesh doorbell reuses
tinc's keys, NAT traversal and graph.

## 7. Not tested

- Moving the doorbell between a near and a far relay (the netns tests
  redial a single relay).
- Gossip churn on the relay while it holds a doorbell.
