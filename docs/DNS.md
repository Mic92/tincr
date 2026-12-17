# In-mesh DNS

With in-mesh DNS enabled, you can reach nodes by name:
`ssh alice.mesh` instead of `ssh 10.21.0.7`. tincd answers
`<node>.<suffix>` queries itself, using the node's `Subnet =`
routes as the source of truth.

This is a tincr-only extension, but it needs no cooperation from
the other side: the peer just routes packets, and the local daemon
parses the query and replies. C tinc nodes in the mesh are
unaffected.

## How it works

The stub never binds a socket. tincd already inspects every TUN
ingress packet for routing. The DNS path is one extra match in code
that is already hot:

```
TUN packet → dst == DNSAddress && dport == 53
            ↓ yes
        parse DNS query (RFC 1035 §4)
            ↓
        lookup in subnet tree → A/AAAA/PTR answer
            ↓
        synthesise reply, inject back into TUN
```

Because no socket is bound, there is no port-53 conflict with
`systemd-resolved`'s `127.0.0.53`, no listener fd to carry through
`drop_privs`, and no need for `CAP_NET_BIND_SERVICE`. The DNS
address is just an IP that routes into the tinc TUN device. Pick
one inside the mesh prefix and the kernel treats it as on-link as
soon as the interface has an address.

## Configuration

Two `tinc.conf` keys, both required to enable the feature:

```
DNSAddress = 10.21.0.53
DNSSuffix  = mesh
```

`DNSAddress` may appear up to twice, once for IPv4 and once for IPv6:

```
DNSAddress = 10.21.0.53
DNSAddress = fd21::53
```

When the stub is enabled, tincd exports `DNS_ADDR`, `DNS_ADDR6`, and
`DNS_SUFFIX` to `tinc-up`/`tinc-down` scripts so OS-side resolver
hooks can pick them up.

## What gets answered

- **A / AAAA** for `<node>.<suffix>`. Returns every host-prefix
  `Subnet=` the node advertises (every `/32` v4 or `/128` v6).
  Multi-homed nodes get multiple records. A node the daemon has not
  learned about from the mesh yet (an `OnDemand` daemon asleep since
  start knows no peers) is answered from the host-prefix `Subnet =`
  lines of its `hosts/` file.
- **PTR** for `*.in-addr.arpa` / `*.ip6.arpa`. The exact IP is
  looked up in the subnet tree and the owning node's name is
  returned. This makes `who`, `last`, and `journalctl` show node
  names instead of raw IPs.
- **NXDOMAIN** for everything else, unless `DNSForward` is set (see
  below). If the OS resolver routes a non-mesh query here by
  mistake, it gets NXDOMAIN and falls through.

Network-level `Subnet =` routes (e.g. `10.0.0.0/24`, not host-
prefix) are routes, not identities, and are not synthesised into
A records. The node doesn't "have" address `10.0.0.0`.

## Forwarding other names

Where the OS has no split DNS, every lookup goes to the stub. Android
is the case in point: the DNS server a VPN app sets receives all the
phone's queries. `DNSForward` (off by default, repeatable) relays
what the stub does not own to ordinary resolvers:

```
DNSForward = 192.0.2.53
DNSForward = [2001:db8::53]:5353
```

The stub keeps answering `<suffix>` and everything below it, and PTRs
for addresses a node owns as a host route. Any other query is sent
over UDP from tincd's own sockets to every listed server at once; the
first answer is written back to the TUN as if from `DNSAddress`.
tincd's sockets do not go through the VPN (on Android its app is
excluded from it; on Linux do not route the servers into the tinc
interface). Unanswered queries are dropped after 5 s; at most 256 are
in flight.

The list can be replaced at runtime over the control socket: request
`18 17 <server>...` (no servers turns forwarding off), acked
`18 17 0`, `-1` for an unparseable server or one that is `DNSAddress`
itself, `-2` when the stub is off. A VPN front end (such as an Android
app) sends the resolvers of the network underneath on start and on
every network change, and makes `DNSAddress` the VPN's DNS server and
`DNSSuffix` its search domain.

Forwarding is UDP only. A truncated answer (TC bit) passes through,
and the client's retry over TCP to `DNSAddress` is not served: it gets
ICMP unreachable unless some node owns that address.

With `OnDemand = yes`, DNS never wakes a sleeping daemon or keeps it
awake: no packet to `DNSAddress`, answered, forwarded or otherwise,
counts as traffic. The connection that follows a lookup does.

Android's Private DNS (DNS over TLS): "Automatic", the default, and
"Off" work; the stub speaks no TLS, and the system uses plain DNS.
With a named provider ("Private DNS provider hostname") Android sends
the VPN's lookups over TLS to that provider, not to the stub; on an
emulator whose VPN routes only the mesh this left the VPN network
marked "PrivateDnsBroken" and no name resolved, mesh or not.

## OS integration

The stub doesn't take over `/etc/resolv.conf`. Split-DNS is the
operator's responsibility: point only `*.<suffix>` queries at the
DNS address.

### systemd-resolved (manual)

```sh
resolvectl dns    "$INTERFACE" "$DNS_ADDR"
resolvectl domain "$INTERFACE" "~$DNS_SUFFIX" "$DNS_SUFFIX"
```

The `~` prefix means "routing-only domain": resolved sends only
matching queries here. The bare suffix is also a search domain so
`ssh alice` resolves without typing `.mesh`.

### systemd-resolved (NixOS)

The [NixOS module](NIXOS.md) does the wiring declaratively via
`systemd-networkd`'s `[Network] DNS=`/`Domains=` keys. No
`tinc-up` hook is needed: networkd hands the per-link config to
resolved when the interface comes up.

### dnsmasq / unbound / NetworkManager

Any resolver with per-zone forwarding works. Examples:

```
# dnsmasq
server=/mesh/10.21.0.53
```

```
# unbound
forward-zone:
  name: "mesh."
  forward-addr: 10.21.0.53
```

NetworkManager: `dns=systemd-resolved` and let resolved handle it,
or use the per-connection `ipv4.dns-search` / `ipv4.dns-priority`
fields with a routing-only domain (`~mesh`).

## Non-goals

- **Not a recursive resolver.** Forwarding is a plain UDP relay; no
  caching beyond what subnet-tree lookups already do.
- **Not authoritative for other zones.** Only `<suffix>` and the
  reverse zones for nodes' own subnets.
- **Not DNSSEC-signed.** Answers are synthesised on the fly from
  the daemon's runtime view of the graph. Signing would require key
  management out of band of the mesh itself.

## Limits

- One `DNSSuffix` per network. Multiple suffixes would force a
  query-time ambiguity check (`alice.foo` vs `alice.bar`).
- Names are flat: `alice.mesh` works, `alice.dc1.mesh` does not.
  Subnet ownership in tinc is per-node, not per-region.
- No DNS message compression in replies (RFC 1035 §4.1.4
  pointers). This is legal: the spec says a server *may* compress.

