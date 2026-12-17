use super::super::Daemon;
use super::super::ondemand::LOG_TARGET as ONDEMAND_LOG;
use super::{PUNT_DRAIN_CAP, UDP_RX_BATCH, UDP_RX_BUFSZ, UdpRxBatch, ss_to_std};
#[cfg(not(any(target_os = "linux", target_os = "android")))]
use nix::sys::socket::{SockaddrStorage as NixSS, recvfrom};
use std::io;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::io::IoSliceMut;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::time::Duration;

use crate::conn::Connection;
use crate::listen::{configure_tcp, fmt_addr, is_local, unmap};
use crate::node_id::NodeId6;
use crate::packet::len_u16;
use crate::tunnel::{MTU, Via};

use crate::event::Io;
use crate::graph::NodeId;
use tinc_device::{Device, GroBucket};

use super::helpers;
#[cfg(target_os = "macos")]
use super::macos_rx;
use crate::set_nosigpipe;
use crate::shard;
use crate::shard::RxDstMemo;
use nix::errno::Errno;
#[cfg(any(target_os = "linux", target_os = "android"))]
use nix::sys::socket::{MsgFlags, recvmmsg};
use std::mem;
use std::net::Ipv4Addr;
use std::os::fd::RawFd;

/// Cap on inbound pre-auth meta conns. `Tarpit` is per-IP; a
/// many-source slowloris walks past it. 64 ≫ any legit cold-start
/// burst, ≪ `RLIMIT_NOFILE`.
pub const MAX_PENDING_META: usize = 64;

impl Daemon {
    /// accept → tarpit-check → `configure_tcp` → allocate → register.
    pub(in crate::daemon) fn on_tcp_accept(&mut self, i: u8) {
        let Some(tcp) = self
            .listeners
            .get(usize::from(i))
            .and_then(|slot| slot.listener.tcp.as_ref())
        else {
            return;
        };

        // socket2 accept4(SOCK_CLOEXEC) avoids fd leaks into script
        // children for free.
        let (sock, peer_sockaddr) = match tcp.accept() {
            Ok(pair) => {
                set_nosigpipe(&pair.0);
                pair
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                // Spurious EAGAIN: peer connect+RST'd between epoll
                // wake and accept (TOCTOU).
                return;
            }
            Err(e) => {
                log::error!(target: "tincd::conn",
                            "Accepting a new connection failed: {e}");
                return;
            }
        };

        // V6ONLY is set so mapped addrs shouldn't appear;
        // canonicalize anyway for fmt_addr/tarpit. `as_socket()`
        // None is a kernel-bug-guard: log + dummy 0:0 (won't
        // false-tarpit or false-exempt; expect() would crash the
        // daemon for one bizarre accept).
        let peer = if let Some(sa) = peer_sockaddr.as_socket() {
            unmap(sa)
        } else {
            log::error!(target: "tincd::conn",
                        "accept returned non-IP family {:?}",
                        peer_sockaddr.family());
            (Ipv4Addr::UNSPECIFIED, 0).into()
        };

        // Came through the tunnel; the dialer moves on to its next address.
        if self.underlay(peer).is_none() {
            log::info!(target: "tincd::conn",
                       "Refusing connection from {peer}: address is inside the VPN");
            return; // `sock` drops → close
        }

        // An `OnDemand` daemon wakes only for its own device's traffic. A
        // peer holding an outgoing slot to us (its `AutoConnect` picked us
        // while awake) redials the moment our idle close drops it; waking
        // for that would undo every sleep.
        if self.ondemand.as_ref().is_some_and(|od| od.asleep) {
            log::info!(target: ONDEMAND_LOG,
                       "Refusing connection from {peer}: asleep");
            return; // `sock` drops → close
        }

        // Checked after accept: refusing to accept would busy-loop
        // LT epoll. accept+close is cheap; the SPTPS state isn't.
        if self.pending_meta >= MAX_PENDING_META {
            let now = self.timers.now();
            if self
                .pending_meta_warned_at
                .is_none_or(|t| now.duration_since(t) >= Duration::from_mins(1))
            {
                log::warn!(target: "tincd::conn",
                           "Too many unauthenticated connections ({}), \
                            rejecting {peer}",
                           self.pending_meta);
                self.pending_meta_warned_at = Some(now);
            }
            return; // `sock` drops → close
        }

        // Local conns never tick the buckets (`tinc info` queries
        // don't get tarpitted).
        if !is_local(&peer) {
            let now = self.timers.now();
            if self.tarpit.check(peer, now) {
                // fd not configured — peer's reads block forever.
                self.tarpit.pit(sock.into());
                log::info!(target: "tincd::conn",
                           "Tarpitting connection from {peer}");
                return;
            }
        }

        // Configure before allocating the Connection so a configure
        // failure doesn't leave a half-registered slot.
        let fd = match configure_tcp(sock) {
            Ok(fd) => fd,
            Err(e) => {
                log::error!(target: "tincd::conn",
                            "configure_tcp failed for {peer}: {e}");
                return; // sock dropped (fd closed)
            }
        };

        let hostname = fmt_addr(&peer);
        let conn = Connection::new_meta(fd, hostname, peer, self.timers.now());

        if let Some(id) = self.register_conn(conn, Io::Read) {
            if let Some(c) = self.conns.get_mut(id) {
                c.counted_pending = true;
            }
            self.pending_meta += 1;
            log::info!(target: "tincd::conn", "Connection from {peer}");
        }
    }

    /// RX fast-path TUN sink, the GRO arm of `send_packet_myself` as an associated
    /// fn so the dispatch loop can call it with `tx_snap` borrowed out of `self`
    /// (`&mut device` + `&mut gro` are disjoint). `data` is `[synth_eth:14][IP]`;
    /// the offer wants raw IP. `gro = None` writes immediately.
    fn rx_fast_sink(device: &mut Box<dyn Device>, gro: &mut Option<GroBucket>, data: &mut [u8]) {
        helpers::gro_offer_or_write(device.as_mut(), gro, data);
    }

    /// Wire layout `[dst_id:6][src_id:6][sptps...]`; the 12-byte prefix is outside
    /// SPTPS framing and `dst == nullid` means direct. One `recvmmsg(64)` per wake;
    /// under LT epoll a fuller queue re-fires after TUN reads, meta conns and
    /// timers had their slice (`deef1268`), which TCP-over-tunnel needs to keep its
    /// send window moving.
    pub(in crate::daemon) fn on_udp_recv(&mut self, i: u8) {
        // Taken out so bufs can be read under `&mut self`. Always put back.
        let Some(mut batch) = self.dp.udp_rx_batch.take() else {
            return;
        };

        self.recvmmsg_batch(i, &mut batch);

        self.dp.udp_rx_batch = Some(batch);
    }

    /// One `recvmmsg(64)` + dispatch. Returns the number of
    /// messages the kernel gave us (0..=64). Separate fn so the
    /// `batch` borrow doesn't overlap `&mut self` at the call site.
    /// Phase 1 of UDP receive: syscall + extract (len, peer) per message.
    /// Linux: one recvmmsg(64). macOS: recvfrom loop.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn udp_recv_phase1(
        fd: RawFd,
        batch: &mut UdpRxBatch,
        meta: &mut [(u16, Option<SocketAddr>); UDP_RX_BATCH],
    ) -> usize {
        let mut iovs: [[IoSliceMut<'_>; 1]; UDP_RX_BATCH] =
            batch.bufs.each_mut().map(|b| [IoSliceMut::new(&mut b[..])]);

        match recvmmsg(
            fd,
            &mut batch.headers,
            iovs.iter_mut(),
            MsgFlags::MSG_DONTWAIT,
            None,
        ) {
            Ok(msgs) => {
                let mut k = 0usize;
                for (idx, msg) in msgs.enumerate() {
                    k = idx + 1;
                    let n = len_u16(msg.bytes.min(UDP_RX_BUFSZ));
                    let peer = msg.address.as_ref().and_then(ss_to_std).map(unmap);
                    if let Some(m) = meta.get_mut(idx) {
                        *m = (n, peer);
                    }
                }
                k
            }
            Err(Errno::EAGAIN) => 0,
            Err(e) => {
                log::error!(target: "tincd::net", "Receiving packet failed: {e}");
                0
            }
        }
    }

    /// Phase 1, non-Linux: `recvmsg_x` on macOS (one syscall for up
    /// to `UDP_RX_BATCH` datagrams), `recvfrom` loop everywhere else
    /// and as the macOS `ENOSYS` fallback.
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn udp_recv_phase1(
        fd: RawFd,
        batch: &mut UdpRxBatch,
        meta: &mut [(u16, Option<SocketAddr>); UDP_RX_BATCH],
    ) -> usize {
        #[cfg(target_os = "macos")]
        if let Some(n) = macos_rx::phase1(fd, batch, meta) {
            return n;
        }
        let mut count = 0;
        while let (Some(buf), Some(m)) = (batch.bufs.get_mut(count), meta.get_mut(count)) {
            match recvfrom::<NixSS>(fd, buf) {
                Ok((n, addr)) => {
                    let n = len_u16(n.min(UDP_RX_BUFSZ));
                    let peer = addr.as_ref().and_then(ss_to_std).map(unmap);
                    *m = (n, peer);
                    count += 1;
                }
                Err(Errno::EAGAIN) => break,
                Err(e) => {
                    log::error!(target: "tincd::net", "Receiving packet failed: {e}");
                    break;
                }
            }
        }
        count
    }

    fn recvmmsg_batch(&mut self, i: u8, batch: &mut UdpRxBatch) -> usize {
        let Some(slot) = self.listeners.get(usize::from(i)) else {
            return 0;
        };
        let fd = slot.listener.udp.as_raw_fd();

        // Phase 1: syscall + extract (len, peer) per message.
        let mut meta: [(u16, Option<SocketAddr>); UDP_RX_BATCH] = [(0u16, None); UDP_RX_BATCH];
        let count = Self::udp_recv_phase1(fd, batch, &mut meta);

        // Phase 2: dispatch; iov borrows are dead so `batch.bufs` is readable under
        // `&mut self`. Arm the GRO coalescer for this loop: `send_packet_myself`
        // offers local-delivery packets to it and we flush after the loop, never
        // across recvmmsg calls (latency cap, like the kernel's napi quantum). Only
        // when count > 1 and the device takes vnet_hdr supers (`gro_enabled`).
        let mut gro = if self.dp.gro_enabled && count > 1 {
            self.dp.gro_bucket_spare.take()
        } else {
            None
        };
        // RX fast path: take the snapshot out for the loop body (`rx_probe` borrows it
        // while `rx_open` needs `&mut self.device`). `rx_fast_scratch` is separate from
        // `rx_scratch`, which the slow path `mem::take`s internally, so both paths can
        // interleave in one batch; taken rather than fresh so capacity persists across
        // wakes.
        let snap = self.tx_snap.take();
        let mut rx_fast_scratch = mem::take(&mut self.dp.rx_fast_scratch);
        let mut dst_memo = RxDstMemo::default();
        for (idx, &(n, peer)) in meta.iter().enumerate().take(count) {
            let n = usize::from(n);
            if n == 0 {
                continue;
            }
            let Some(pkt) = batch.bufs.get(idx).and_then(|b| b.get(..n)) else {
                continue;
            };

            // RX fast-path attempt: `rx_probe` walks the gate chain, `rx_open` decrypts,
            // post-gates and commits replay, leaving `[eth:14][IP]` in `rx_fast_scratch`.
            // Any miss falls to the slow path with the replay window untouched. Fast and
            // slow share one GRO bucket (handed over via the take/restore below), so mixed
            // batches keep packet order.
            if let Some(snap) = snap.as_ref()
                && let Some(src) = peer
                && let Some(target) = shard::rx_probe(snap, pkt, src)
                && let Ok(len) = shard::rx_open(&target, snap, &mut rx_fast_scratch, &mut dst_memo)
                && let Some(frame) = rx_fast_scratch.get_mut(..len)
            {
                target.handles.stats.add_in(1, len as u64);
                if self.ondemand.is_some() {
                    self.ondemand_inbound(frame);
                }
                // Consumed; the replay window advanced so the slow path won't see it. GRO
                // offer or TUN write inline. Without GRO (Darwin utun) use `write_stage` so
                // the batch ships in one `sendmsg_x`; elsewhere that is plain `write`.
                if gro.is_some() {
                    Self::rx_fast_sink(&mut self.device, &mut gro, frame);
                } else if let Err(e) = self.device.write_stage(frame) {
                    log::debug!(target: "tincd::net", "Error writing to device: {e}");
                }
                continue;
            }

            // Slow path. Flush staged TUN writes first so a.
            // slow-path `device.write` doesn't reorder past staged
            // fast-path frames from the same flow.
            if let Err(e) = self.device.write_flush() {
                log::debug!(target: "tincd::net", "device write_flush: {e}");
            }
            // Park the bucket in self for the
            // duration of this one packet's journey through
            // handle_incoming_vpn_packet → forward_packet →
            // send_packet_myself. Same out-and-back as `rx_scratch`.
            // Taken back below before the next iteration so the
            // local `gro` owns it across the loop.
            self.dp.gro_bucket = gro.take();
            self.handle_incoming_vpn_packet(pkt, peer, i);
            gro = self.dp.gro_bucket.take();
        }
        // Restore before gro_flush takes &mut self.
        self.tx_snap = snap;
        self.dp.rx_fast_scratch = rx_fast_scratch;
        if let Err(e) = self.device.write_flush() {
            log::debug!(target: "tincd::net", "device write_flush: {e}");
        }
        if let Some(mut bucket) = gro {
            self.gro_flush(&mut bucket);
            // 64KB stays warm for the next batch.
            self.dp.gro_bucket_spare = Some(bucket);
        }

        count
    }

    /// Drain worker `k`'s punt queue: clear the eventfd, then run each packet
    /// through the normal slow path.
    pub(in crate::daemon) fn on_shard_punt(&mut self, k: u8) {
        let Some((punt, efd)) = self.shards.punt_handle(usize::from(k)) else {
            return;
        };
        let mut buf = [0u8; 8];
        let _ = nix::unistd::read(&*efd, &mut buf);
        if punt.device_failed() {
            log::error!(target: "tincd", "Too many errors from device, exiting!");
            self.running = false;
            return;
        }
        let mut nw = false;
        for n in 0.. {
            // The worker refills concurrently: yield after a batch and
            // re-kick ourselves so timers and meta conns get their turn.
            if n == PUNT_DRAIN_CAP {
                let _ = nix::unistd::write(&*efd, &1u64.to_ne_bytes());
                break;
            }
            let Some(mut p) = punt.pop() else {
                break;
            };
            if let Some(buf) = p.buf.get_mut(..usize::from(p.len)) {
                match p.src {
                    Some((src, sock)) => self.handle_incoming_vpn_packet(buf, Some(src), sock),
                    None => nw |= self.forward_packet(buf, None),
                }
            }
            punt.recycle(p.buf);
        }
        if nw {
            self.maybe_set_write_any();
        }
    }

    fn handle_incoming_vpn_packet(&mut self, pkt: &[u8], peer: Option<SocketAddr>, sock: u8) {
        let ids = pkt.split_first_chunk::<6>().and_then(|(dst, rest)| {
            let (src, ct) = rest.split_first_chunk::<6>()?;
            Some((dst, src, ct))
        });
        let Some((dst, src, ct)) = ids else {
            log::debug!(target: "tincd::net",
                        "Dropping {}-byte UDP packet (too short for ID prefix)",
                        pkt.len());
            return;
        };
        let (dst_id, src_id) = (NodeId6::from_bytes(*dst), NodeId6::from_bytes(*src));

        // No decrypt-by-trial for legacy packets (no NodeId6 prefix)
        // or the ~never NodeId6 collision case (sha512(name)[:6],
        // birthday on 48 bits). SPTPS-only build — log + drop.
        let Some(from_nid) = self.id6_table.lookup(src_id) else {
            log::debug!(target: "tincd::net",
                        "Received UDP packet from unknown source ID {src_id} ({peer:?})");
            return;
        };
        if from_nid == self.myself {
            log::debug!(target: "tincd::net",
                        "Dropping UDP packet with our own source ID ({peer:?})");
            return;
        }
        let from_name = self.node_log_name(from_nid).to_owned();

        // `dst==null` → direct-to-us. `dst!=null`: either still for
        // us (sender didn't know we're a direct neighbor) or a relay
        // packet we forward.
        if !dst_id.is_null()
            && self.handle_relay_receive(ct, peer, dst_id, src_id, from_nid, &from_name)
        {
            return;
        }

        let tunnel = self.dp.tunnels.entry(from_nid).or_default();
        let Some(sptps) = tunnel.sptps.as_deref_mut() else {
            // UDP packet before handshake started; kick send_req_key
            // (harmless if one's already in flight).
            if tunnel.status.waitingforkey {
                log::debug!(target: "tincd::net",
                            "Got packet from {from_name} but they haven't \
                             got our key yet");
            } else {
                log::debug!(target: "tincd::net",
                            "Got packet from {from_name} but we haven't \
                             exchanged keys yet");
                if self.send_req_key(from_nid) {
                    // This cold-start arm fires `send_req_key` unconditionally (the decode-error
                    // arms go through `maybe_restart_stuck_tunnel`). The REQ_KEY now sits in a
                    // meta-conn outbuf and nothing on the UDP path arms EPOLLOUT, so flush here or
                    // the handshake waits for the next ping tick.
                    self.maybe_set_write_any();
                }
            }
            return;
        };

        // Relayed-to-us: `peer` is the relay's address.
        let via = match peer {
            Some(src) if dst_id.is_null() => Via::Udp(src),
            _ => Via::UdpRelayed,
        };

        // Datagrams in flight across a rekey are under the old key.
        // Handshakes only travel over meta, so whatever neither session opens
        // is dropped: `Sptps::receive` would accept an unauthenticated KEX.
        let mut open_result = sptps.open_data_into(ct, &mut self.dp.rx_scratch, 14);
        if matches!(
            open_result,
            Err(tinc_sptps::SptpsError::InvalidState | tinc_sptps::SptpsError::DecryptFailed)
        ) && let Some(prev) = tunnel.prev_sptps.as_deref_mut()
        {
            open_result = prev.open_data_into(ct, &mut self.dp.rx_scratch, 14);
        }
        let record_type = match open_result {
            Ok(t) => t,
            Err(e) => {
                // See `maybe_restart_stuck_tunnel` for why a healthy session stays.
                log::debug!(target: "tincd::net",
                            "Failed to decode UDP packet from {from_name}: {e:?}");
                if self.maybe_restart_stuck_tunnel(from_nid) {
                    self.maybe_set_write_any();
                }
                return;
            }
        };

        let mut nw = false;
        if let Via::Udp(src) = via {
            // The subnet lookup only runs when the address moves.
            let known = self
                .dp
                .tunnels
                .get(&from_nid)
                .and_then(|t| t.path.underlay())
                .filter(|a| a.get() == src);
            match known.or_else(|| self.underlay(src)) {
                Some(src) => {
                    let now = self.timers.now();
                    let path = &mut self.dp.tunnels.entry(from_nid).or_default().path;
                    let old = path.underlay();
                    if path.on_authenticated_rx(src, sock, now) {
                        let confirmed = path.confirmed();
                        match old.filter(|old| confirmed && *old != src) {
                            Some(old) => log::info!(target: "tincd::net",
                                                    "UDP address of {from_name} moved from {old} to {src}"),
                            None => log::debug!(target: "tincd::net",
                                                "UDP address of {from_name} is {src}"),
                        }
                        self.publish_path(from_nid);
                        // A NAT rebind: third nodes punch the advertised port.
                        nw |= confirmed && self.advertise_udp_edge_addr(from_nid);
                    }
                }
                None => log::debug!(target: "tincd::net",
                                    "Ignoring UDP address {src} of {from_name}: inside the VPN"),
            }
        }
        if via == Via::UdpRelayed {
            nw |= self.send_mtu_info(from_nid, &from_name, i32::from(MTU), true);
        }
        nw |= self.receive_sptps_record(from_nid, &from_name, record_type, via);
        if nw {
            self.maybe_set_write_any();
        }
    }

    /// Relay-receive path (`dst_id != null`): `true` when forwarded or dropped,
    /// `false` when `dst == myself` and the caller should decrypt locally. The
    /// immediate UDP sender is validated against the addr-confirm gate first; we
    /// never decrypt on this path, so otherwise two node names would make us a 1:1
    /// UDP reflector (`2f72c2ba`).
    fn handle_relay_receive(
        &mut self,
        ct: &[u8],
        peer: Option<SocketAddr>,
        dst_id: NodeId6,
        src_id: NodeId6,
        from_nid: NodeId,
        from_name: &str,
    ) -> bool {
        let Some(to_nid) = self.id6_table.lookup(dst_id) else {
            log::debug!(target: "tincd::net",
                        "Received UDP relay packet from {from_name} \
                         with unknown dst ID {dst_id}");
            return true;
        };
        // dst just became unreachable (race).
        if !self.graph.node(to_nid).is_some_and(|n| n.reachable) {
            log::debug!(target: "tincd::net",
                        "Cannot relay UDP packet from {from_name}: \
                         dst {dst_id} is unreachable");
            return true;
        }
        // Hot relay path. `from_nid` so the wire prefix carries
        // the ORIGINAL source ID.
        if to_nid != self.myself {
            // Anyone who knows two node names could otherwise use us
            // as a UDP reflector (audit `2f72c2ba`). Not `confirmed()`:
            // a sender behind a one-way filter never gets our replies.
            let now = self.timers.now();
            let window = Duration::from_secs(u64::from(self.settings.udp_discovery_timeout));
            let authenticated = peer.is_some_and(|peer_addr| {
                self.dp
                    .tunnels
                    .values()
                    .any(|t| t.path.authenticated_source(now, window) == Some(peer_addr))
            });
            if !authenticated {
                log::debug!(target: "tincd::net",
                            "Dropping relay request from unauthenticated UDP \
                             sender ({peer:?}): dst={dst_id} src={src_id}");
                return true;
            }
            log::debug!(target: "tincd::net",
                        "Relaying UDP packet from {from_name} to {} \
                         ({} bytes)",
                        self.node_log_name(to_nid), ct.len());
            let mut nw = self
                .send_sptps_data_relay(to_nid, from_nid, 0, Some(ct))
                .needs_write;
            nw |= self.try_tx(to_nid, true);
            if nw {
                self.maybe_set_write_any();
            }
            return true;
        }
        // dst == myself but not nullid: fall through to direct
        // receive. Packet arrived via a dynamic relay; if we're
        // the static relay tell `from` where they're reachable
        // so next packet skips the dynamic relay. Gated to
        // static-relay-only so every hop in a chain doesn't emit
        // its own hint.
        let from_via = self.route_of(from_nid).map(|r| r.via);
        // Non-null dst_id6 means SOMEONE relayed (if `from`
        // itself, the prefix would be null).
        if from_via == Some(self.myself) && self.send_udp_info(from_nid, from_name, true) {
            self.maybe_set_write_any();
        }
        false
    }
}
