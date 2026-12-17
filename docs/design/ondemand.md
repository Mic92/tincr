# `OnDemand`: sleeping nodes

A node with `OnDemand = yes` (typically a phone) keeps no meta
connection and arms no timer while it is idle, so an idle daemon
causes no wakeups and no packets.

Code: `crates/tincd/src/daemon/ondemand.rs`. Tests:
`crates/tincd/tests/netns/ondemand.rs`.

## 1. Sleep and wake

- **Asleep:** no meta connection, no armed timer, `epoll_wait` without
  timeout. The control socket is still served.
- **Waking:** a directed unicast packet from the device. The cause is
  logged ("Waking up: ...") under the log target `tincd::ondemand`, so
  an embedder running at `warn` can enable just these lines.
- **Race:** on wake all `ConnectTo` peers are dialled at once. The first
  to complete the handshake is kept, the others are closed. Handshake
  RTT is the proximity measure: on a LAN the local node wins, on mobile
  the nearest public one. If that connection fails, all are raced again.
- **Data:** per-peer SPTPS over direct UDP as usual, including
  `LocalDiscovery`. Packets that have no route or tunnel key yet are
  held (128 packets, 10 s) and replayed, so the first ping succeeds.
- **Idle:** after `IdleTimeout` seconds without directed unicast in
  either direction, all meta connections are closed. Packets from the
  device count, and packets from peers addressed to one of this node's
  subnets. Multicast, broadcast (`224.0.0.0/4`, `255.255.255.255`, a
  known subnet's broadcast address, `ff00::/8`) and IPv6 link-local
  never count and never wake: on a real mesh that traffic (SSDP, IGMP,
  MLD, discovery beacons) is steady and would keep the node up forever.
- **Incoming connections are refused while asleep.** A peer with an
  outgoing slot to the sleeper would otherwise redial right after every
  sleep and wake it again.

While a node sleeps it is unreachable in the graph: traffic towards it
gets ICMP unreachable everywhere and does not wake it.
