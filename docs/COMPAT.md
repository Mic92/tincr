# Compatibility with tinc 1.1

This page covers what an operator running a mixed C/Rust mesh, or
migrating from one to the other, needs to know. Internal
implementation differences that don't change observable behaviour
are out of scope. See [ARCHITECTURE.md](ARCHITECTURE.md) for those.

## Interoperability

tincr speaks meta-protocol 17.7 with SPTPS, i.e. what tinc 1.1
calls `ExperimentalProtocol = yes` (the default in every 1.1pre
release). A mesh can mix C and Rust nodes freely.

It does **not** speak the legacy RSA/CBC protocol. That means:

- tinc **1.0.x** nodes cannot connect.
- tinc 1.1 nodes with `ExperimentalProtocol = no` cannot connect.
- Nodes that have only an RSA key pair and no Ed25519 key cannot
  connect.

Before introducing a tincr node, make sure every peer it will talk
to has an Ed25519 key (`tinc generate-ed25519-keys` on the C side)
and that the corresponding `Ed25519PublicKey` line is present in its
host file here.

All tincr protocol extensions are encoded as optional trailing
fields that C tinc's parser ignores, or happen entirely out of band,
so a C node in the mesh is simply oblivious to them. The exception is
the `OnDemand` doorbell (below): one option bit and three request
types that only travel between tincr nodes.

### Assigned beyond C tinc

Upstream could assign these later; that is the compatibility risk.

| What              | Value                     | Meaning                                                  |
| ----------------- | ------------------------- | -------------------------------------------------------- |
| `ACK` option bit  | `0x00800000`              | Holds doorbells of sleeping `OnDemand` nodes. Set by tincr nodes in router mode that are not `OnDemand` themselves. C keeps it on the edge it gossips and ignores it otherwise. |
| Request numbers   | 66, 67, 68                | `DORMANT`, `WAKE`, `AWAKE`; sent only to peers with the bit. C's `LAST` is 24; the punch `REQ_KEY` sub-types use 64 and 65. |
| Connection status | bit 20 of `dump connections` | The connection is a doorbell.                         |

## Dropped

- **Legacy crypto.** No RSA meta-key exchange, no Blowfish/AES-CBC,
  no configurable `Cipher`/`Digest`/`MACLength`. These keys are
  recognised and warned about, then ignored. Delete them.
- **`--bypass-security`.** The C debug flag that skipped signature
  checks is not ported.
- **OpenSSL/libgcrypt.** There is one built-in crypto stack, with
  nothing to link against or choose at build time.
- **TAP on macOS.** macOS builds are utun (L3) only, so
  `Mode = switch`/`hub` is Linux/BSD only.

## Added

These have no equivalent in C tinc. All are off-mesh or
backwards-compatible on the wire. A C node simply doesn't
participate.

- **`OnDemand` doorbell.** A sleeping `OnDemand` node keeps one
  dormant meta connection to a capable peer. That peer stands in for
  the sleeper's subnets, holds directed unicast for it and wakes it.
  See [design/ondemand.md](design/ondemand.md). C nodes are
  never asked to hold a doorbell; they route to the stand-in like to
  any other subnet owner.
- **IPv6 firewall pinhole.** Port mapping speaks PCP in addition to
  UPnP-IGD, and uses it over IPv6 to open inbound through consumer
  router firewalls. That way a node with only a global v6 address
  can still accept direct connections.
- **`tinc-auth`.** Small HTTP `auth_request` backend that answers
  "which mesh node owns this source IP", for putting per-node ACLs
  in front of internal web services.
- **In-mesh DNS.** The daemon answers `<node>.<suffix>` A/AAAA/PTR
  queries for mesh subnets by intercepting them on the TUN device.
  No socket bound, nothing to configure on the peer. See
  [DNS.md](DNS.md).
- **Landlock sandbox.** With `Sandbox = normal` or `high`, the
  daemon confines itself to a path allowlist after setup (Linux,
  kernel ≥ 5.13). Off by default. Relevant if you run hook
  scripts: under `high`, script execution is disabled entirely.
- **systemd integration.** `Type=notify` readiness, watchdog pings
  from the event loop, and socket activation. See
  [OPERATING.md](OPERATING.md) for unit files.
- **`LogLevel` config key.** Sets verbosity from `tinc.conf` so the
  unit file doesn't need `-d` flags.
- **`HostsOverlayDirectory` config key.** Second host directory for
  deployments where `hosts/` is read-only. Invited nodes are written
  there, override `hosts/`, and `invitation-accepted` gets the path in
  `HOST_FILE`.
- **`tinc invite [-e KEY=VAL] [--replace] NODE`.** `--replace` re-keys
  an existing node through an invitation (new phone, lost key). `-e`
  passes values to both invitation scripts. Both are stored as `#`
  header lines before `Name =` which tincd strips before sending. A C
  tincd serving such a file refuses the join, so mixed setups fail
  safe.
- **`SPTPSCipher` host key.** Selects AES-256-GCM instead of
  ChaCha20-Poly1305 for the SPTPS record AEAD on a per-edge basis.
  On AES-NI/PMULL hardware this roughly doubles tunnel throughput.
  Used only if both ends' host files ask for it, so C↔Rust edges
  stay on the default. See
  [OPERATING.md](OPERATING.md#sptpscipher--aes-256-gcm-opt-in).
- **`SPTPSKex` host key.** `x25519-mlkem768` adds an ML-KEM-768
  encapsulation to the SPTPS key exchange for post-quantum forward
  secrecy. Used only if both ends' host files ask for it. See
  [OPERATING.md](OPERATING.md#post-quantum-key-exchange).

## Changed behaviour

Things that work in both daemons but not identically.

- **Socket activation takes TCP only.** Put `ListenStream=` in the
  `.socket` unit. The daemon opens the matching UDP socket itself on
  the same address. Don't pass `ListenDatagram=`.
- **More `ADD_EDGE` traffic.** Edge weights are re-measured from
  meta-connection ping RTT and re-advertised when they drift
  meaningfully, instead of being fixed at connect time. Gossip
  volume stays bounded (at most one update per edge per few ping
  intervals), but packet captures will show `ADD_EDGE` lines during
  steady state that C tinc would not send. The payoff is that route
  selection tracks real latency instead of whatever the TCP
  handshake happened to measure.
- **AutoConnect is less eager to drop.** A meta-connection that is
  currently the next hop for active traffic is never reaped by the
  "more than 3 connections" rule, and connections opened as a
  shortcut to a hot relay target are held for a grace period.
- **Binary `SPTPS_PACKET` is relayed without a relay key.** C only
  relays when it holds a key with the destination, which a TCPOnly
  neighbour never gets, so spokes of an all-TCP hub could not talk.
- **`StrictSubnets` reload is incomplete.** Authorised subnets are
  loaded at startup, but SIGHUP does not yet re-diff `hosts/*` and
  broadcast the deltas the way C does. Restart the daemon after
  editing host files under `StrictSubnets = yes`.
- **Unknown or restart-only config keys are warned about.** C
  ignores them silently. tincr logs a warning at startup, and on
  SIGHUP logs which changed keys need a restart to take effect.
- **Hook scripts don't see systemd's per-process variables.** As in C
  they inherit the daemon's environment plus `NETNAME`/`NAME`/`DEVICE`/
  `INTERFACE`/`DEBUG`, but `NOTIFY_SOCKET`, `LISTEN_*` and `WATCHDOG_*`
  are removed. Per-event hooks (`host-up`, `subnet-up`, …) are spawned without
  waiting. Only `tinc-up`/`tinc-down` block.
- **A failing `invitation-created` hook aborts `tinc invite`.** C
  ignores the exit status. tincr removes the invitation file and
  prints no URL, so a hook that allocates addresses or registers the
  node can veto a half-provisioned invitation. Lines the hook appends
  to `INVITATION_FILE` are moved into the invitee's chunk. In C they
  end up in the inviter's host file entry and `join` ignores them.
- **Privilege drop is stricter.** All three uids/gids are set and
  verified, `no_new_privs` is always enabled, and failure to drop is
  fatal rather than logged-and-continued.
- **`LocalDiscovery` defaults to `yes`**, matching current upstream
  git but not every 1.1pre tarball.
- **Config files may carry a UTF-8 BOM.** Notepad-saved files work,
  whereas C tinc glues the BOM onto the first key. Non-UTF-8 bytes
  (e.g. a Latin-1 comment) are tolerated like C's `fgets`, but any
  such byte
  in a key or value is replaced with U+FFFD rather than passed
  through verbatim.
- **Learned UDP addresses don't displace a working one.** An address
  from ANS_KEY, REQ_KEY, UDP_INFO or the graph is ignored while the
  current one is confirmed or was seen in authenticated traffic. C
  switches to it and restarts PMTU discovery.
- **`PMTUDiscovery` is honoured, also per host.** With `= no`, a
  confirmed path carries frames up to `PMTU` (or the link MTU) without
  probing. C still sends data over TCP until probing succeeds.
- **`ClampMSS` finds the MSS option anywhere.** C only clamps it when
  it is the first TCP option or follows another 4-byte option.
- **Meta requests are capped at 2176 bytes on receive.** C bounds what
  it sends but accepts longer SPTPS records and forwards them verbatim;
  tincr drops the sending connection instead.
- **Oversized TUN reads are dropped.** With the interface MTU raised
  above tinc's, C forwards the packet truncated to its MTU; tincr
  drops it.

## Config key summary

| Key                                       | Status                                |
| ----------------------------------------- | ------------------------------------- |
| `ExperimentalProtocol`                    | Effectively forced `yes`.             |
| `Cipher`, `Digest`, `MACLength`           | Warned, ignored.                      |
| `PrivateKey`, `PrivateKeyFile`, `PublicKey` (RSA) | Warned, ignored. Use the Ed25519 equivalents. |
| `UPnP`                                    | Same values as C; also drives PCP.    |
| `Sandbox`                                 | New (`off`/`normal`/`high`).          |
| `LogLevel`                                | New.                                  |
| `HostsOverlayDirectory`                   | New.                                  |
