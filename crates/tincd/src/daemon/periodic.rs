#![forbid(unsafe_code)]

use super::intervals::{
    EDGE_STORM_THRESHOLD, HOUSEKEEP_SWEEP, PERIODIC_TICK, PING_SWEEP, SLEEPTIME_MAX, SLEEPTIME_MIN,
};
use super::{
    ConnId, Daemon, SignalWhat, load_settings, parse_connect_to_from_config,
    parse_subnets_from_config,
};
use crate::underlay::UnderlayAddr;

use crate::clock;
use crate::keys;
use std::collections::BTreeSet;
use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime};

use super::dormant::DORMANT_TIMEOUT;

use crate::outgoing::OutState;
use crate::script::{ScriptEnv, ScriptResult};
use crate::{invitation_serve, log_tap, reload, script};

use super::setup;
use crate::graph::NodeId;
use crate::outgoing::OutOrigin;
use crate::portmap::PortmapEvent;
use crate::scriptworker::Job;
use crate::tunnel;
use std::fs;
use tinc_crypto::os_rng;
use tinc_proto::msg::SubnetMsg;
use tinc_proto::{Request, Subnet};
use tinc_sptps::Output;

impl Daemon {
    /// Ping-interval timer entry point. Split into conn-sweep and
    /// tunnel-housekeeping so the two can move to separate intervals
    /// later (they share one tick only because C tinc did).
    pub(super) fn on_ping_tick(&mut self) {
        let now = self.timers.now();
        self.on_conn_sweep_tick(now);
        self.on_tunnel_housekeeping_tick(now);

        // collect any exited detached children (proxy-exec)
        script::reap_children();

        // re-arm +1s
        self.timers.set(&self.pingtimer, PING_SWEEP);
    }

    /// Dead-conn sweep and ping: skip control conns; time out stalled handshakes
    /// and unanswered PINGs; PING idle conns. If the timer was skipped by over a
    /// minute the host was asleep and peers dropped us, so close everything rather
    /// than talk into stale SPTPS contexts.
    fn on_conn_sweep_tick(&mut self, now: Instant) {
        // Suspend detection. Saturating: a wall clock stepping back reads as zero.
        let boot = clock::boottime();
        let sleep_time = boot.saturating_sub(self.last_periodic_run_time);
        let threshold = Duration::from_secs(u64::from(self.settings.udp_discovery_timeout) * 2);
        let close_all_connections = sleep_time > threshold;
        if close_all_connections {
            log::error!(target: "tincd",
                        "Awaking from dead after {} seconds of sleep",
                        sleep_time.as_secs());
        }
        self.last_periodic_run_time = boot;

        let pingtimeout = Duration::from_secs(u64::from(self.settings.pingtimeout));
        let pinginterval = Duration::from_secs(u64::from(self.settings.pinginterval));

        // terminate() mutates conns; collect ids first.
        let ids: Vec<ConnId> = self.conns.keys().collect();
        let mut nw = false;
        for id in ids {
            let Some(conn) = self.conns.get(id) else {
                continue; // earlier terminate in this sweep
            };

            // Hard cap already tripped at append time: reap now,
            // regardless of staleness.
            if conn.dead {
                self.terminate(id);
                continue;
            }

            let stale = now.saturating_duration_since(conn.last_ping_time);

            // Reap a peer that stopped reading: over the cap and nothing
            // drained for PingTimeout. A busy queue that still moves stays.
            let Some(conn) = self.conns.get_mut(id) else {
                continue;
            };
            let stalled = conn.flush_stalled(now);
            if stalled > pingtimeout && conn.outbuf.live_len() > self.settings.maxoutbufsize {
                log::warn!(target: "tincd::conn",
                           "{} ({}) could not flush for {} seconds ({} bytes pending)",
                           conn.name, conn.hostname, stalled.as_secs(),
                           conn.outbuf.live_len());
                self.terminate(id);
                continue;
            }

            if conn.control {
                // `id_control` sets last_ping_time = now+1h; pcap/log writes
                // refresh it. Past that window the client is gone — reap.
                if stale > pingtimeout {
                    self.terminate(id);
                }
                continue;
            }

            if close_all_connections {
                log::error!(target: "tincd",
                            "Forcing connection close after sleep time {} ({})",
                            conn.name, conn.hostname);
                // terminate() keys DEL_EDGE on conn.active.
                self.terminate(id);
                continue;
            }

            // A doorbell is never pinged from here: the relay waits for the
            // sleeper's keepalive, and an asleep sleeper runs no sweep.
            if conn.dormant.parked() {
                if stale > DORMANT_TIMEOUT {
                    log::info!(target: "tincd::conn",
                               "No keepalive from dormant {} ({}) in {} seconds",
                               conn.name, conn.hostname, stale.as_secs());
                    self.terminate(id);
                }
                continue;
            }

            // not yet stale
            if stale <= pingtimeout {
                continue;
            }

            // pre-ACK timeout
            if !conn.active {
                if conn.connecting {
                    log::warn!(target: "tincd::conn",
                               "Timeout while connecting to {} ({})",
                               conn.name, conn.hostname);
                } else {
                    // Our Tarpit is accept-side only; harmless
                    // (auth-timeout is benign, accept-side covers
                    // spam).
                    log::warn!(target: "tincd::conn",
                               "Timeout from {} ({}) during authentication",
                               conn.name, conn.hostname);
                }
                self.terminate(id);
                continue;
            }

            // UDP keepalive (no PMTU). Gate on validkey:
            // unconditional REQ_KEY races with gossip during mesh
            // formation. Per-packet try_tx (in forward_packet) handles
            // the initial handshake instead. Per-packet try_tx (in forward_packet) handles
            // the initial handshake instead.
            let try_nid = self
                .node_ids
                .get(&conn.name)
                .copied()
                .filter(|nid| self.dp.tunnels.get(nid).is_some_and(|t| t.status.validkey));
            let pinged = conn.pinged;
            let conn_name = conn.name.clone();
            let conn_hostname = conn.hostname.clone();

            if let Some(nid) = try_nid {
                nw |= self.try_tx(nid, false);
            }

            // PING sent, no PONG
            if pinged {
                log::info!(target: "tincd::conn",
                           "{conn_name} ({conn_hostname}) didn't respond \
                            to PING in {} seconds", stale.as_secs());
                self.terminate(id);
                continue;
            }

            if stale >= pinginterval {
                let conn = self.conn_mut(id);
                conn.pinged = true;
                conn.last_ping_time = now;
                conn.last_ping_sent = Some(now);
                nw |= conn.send(format_args!("{}", Request::Ping));
            }
        }
        if nw {
            self.maybe_set_write_any();
        }
    }

    /// Per-node tunnel state housekeeping (no meta-conn access).
    fn on_tunnel_housekeeping_tick(&mut self, now: Instant) {
        let pinginterval = Duration::from_secs(u64::from(self.settings.pinginterval));

        // Counter-driven rekey + stalled-handshake retry. Before
        // prev_sptps reap so `send_req_key` can salvage into it.
        let mut rekey: Vec<NodeId> = Vec::new();
        for (&nid, tunnel) in &self.dp.tunnels {
            let rekey_due = tunnel
                .sptps
                .as_deref()
                .is_some_and(tinc_sptps::Sptps::rekey_due);
            if tunnel::periodic_rekey_due(
                tunnel.status.validkey,
                tunnel.status.waitingforkey,
                rekey_due,
                tunnel.last_req_key,
                now,
                pinginterval,
            ) {
                rekey.push(nid);
            }
        }
        let mut nw = false;
        for nid in rekey {
            log::info!(target: "tincd::net",
                       "Restarting SPTPS for {} (seqno threshold or stalled handshake)",
                       self.graph.node(nid).map_or("<unknown>", |n| n.name.as_str()));
            nw |= self.send_req_key(nid);
        }
        if nw {
            self.maybe_set_write_any();
        }

        // Reap salvaged old SPTPS sessions: see
        // `TunnelState::prev_sptps` / `should_reap_prev_sptps`. Two
        // arms: (a) new session healthy and 2×PingInterval elapsed
        // (normal path); (b) salvage older than `KeyExpire`
        // regardless of `validkey` — the FS backstop for a stalled
        // handshake where `last_req_key` keeps refreshing.
        let prev_ttl = pinginterval.saturating_mul(2);
        let keylifetime = Duration::from_secs(u64::from(self.settings.keylifetime));
        for tunnel in self.dp.tunnels.values_mut() {
            if tunnel.prev_sptps.is_some()
                && tunnel::should_reap_prev_sptps(
                    tunnel.status.validkey,
                    tunnel.last_req_key,
                    tunnel.prev_sptps_installed_at,
                    now,
                    prev_ttl,
                    keylifetime,
                )
            {
                tunnel.prev_sptps = None;
                tunnel.prev_sptps_installed_at = None;
            }
        }
    }

    /// Contradicting-edge storm detection plus autoconnect. Both counters >100
    /// means two daemons share a Name; instead of C's blocking sleep (a
    /// peer-triggerable DoS) we defer outgoing retries and the next tick by
    /// `sleeptime`, doubled per trigger (cap 3600s), halved per clean period (floor
    /// 10s). Returns the deferral for the unit test.
    pub(super) fn on_periodic_tick(&mut self) -> Duration {
        let slept = if self.contradicting_del_edge > EDGE_STORM_THRESHOLD
            && self.contradicting_add_edge > EDGE_STORM_THRESHOLD
        {
            log::warn!(target: "tincd",
                       "Possible node with same Name as us! Sleeping {} seconds.",
                       self.sleeptime);
            let d = Duration::from_secs(u64::from(self.sleeptime));
            for outgoing in self.outgoings.values_mut() {
                outgoing.timeout = outgoing.timeout.max(self.sleeptime);
                if let OutState::Backoff(tid) = &outgoing.state {
                    self.timers.set(tid, d);
                }
            }
            self.sleeptime = self.sleeptime.saturating_mul(2).min(SLEEPTIME_MAX);
            d
        } else {
            self.sleeptime = (self.sleeptime / 2).max(SLEEPTIME_MIN);
            Duration::ZERO
        };

        self.contradicting_add_edge = 0;
        self.contradicting_del_edge = 0;

        // off-thread DNS drain. See `drain_dns_worker`.
        self.drain_dns_worker();

        if self.settings.autoconnect && self.node_ids.len() > 1 {
            let action = self.decide_autoconnect();
            self.execute_auto_action(action);
        }

        // PCP/UPnP portmapper drain. Non-blocking; the refresh thread
        // already did the protocol work.
        if let Some(pm) = self.portmapper.as_ref() {
            for ev in pm.tick() {
                match ev {
                    PortmapEvent::Mapped {
                        proto,
                        local_port,
                        ext,
                        via,
                        ..
                    } => {
                        log::info!(target: "tincd::portmap",
                                   "Portmapped {proto:?} {local_port} → {ext} (via {via})");
                    }
                    PortmapEvent::Lost {
                        af,
                        proto,
                        local_port,
                        ext,
                    } => {
                        log::warn!(target: "tincd::portmap",
                                   "Port mapping lost ({af:?}/{proto:?} {local_port} → {ext}); \
                                    will retry next refresh");
                    }
                }
            }
        }

        self.timers
            .set(&self.periodictimer, PERIODIC_TICK.max(slept));

        slept
    }

    /// The variables every hook gets, as C's `environment_init`.
    pub(super) fn script_env(&self) -> ScriptEnv {
        let device = self.device_node.as_ref().map(|p| p.to_string_lossy());
        ScriptEnv::base(
            self.netname.as_deref(),
            &self.name,
            device.as_deref(),
            Some(&self.iface),
            Some(log_tap::debug_level()),
        )
    }

    /// A failing script never aborts the daemon.
    pub(super) fn run_script(&self, name: &str) {
        let mut env = self.script_env();
        // Rust-only: thread DNS config through to tinc-up so the
        // script can `resolvectl dns "$INTERFACE" "$DNS_ADDR"`
        // without hardcoding the magic IP. Only set when the stub
        // is on; scripts can `[ -n "$DNS_ADDR" ] && resolvectl ...`.
        // Separate v4/v6 vars (resolvectl takes both in one call,
        // but the script may want to gate on which is present).
        if let Some(cfg) = &self.dns {
            if let Some(a) = cfg.dns_addr4 {
                env.add("DNS_ADDR", a.to_string());
            }
            if let Some(a) = cfg.dns_addr6 {
                env.add("DNS_ADDR6", a.to_string());
            }
            env.add("DNS_SUFFIX", cfg.suffix.clone());
        }
        let interp = self.settings.scripts_interpreter.as_deref();
        Self::log_script(name, script::execute(&self.confbase, name, &env, interp));
    }

    /// Fires `tinc-up`. Idempotent via `device_enabled`: called on
    /// every graph run where `reachable_count` went 0→>0; the flag
    /// dedups.
    pub(super) fn device_enable(&mut self) {
        if self.device_enabled {
            return;
        }
        self.device_enabled = true;
        self.run_script("tinc-up");
    }

    /// Fires `tinc-down`. Mirror of `device_enable`. Called when the
    /// last peer becomes unreachable (`DeviceStandby` mode).
    pub(super) fn device_disable(&mut self) {
        if !self.device_enabled {
            return;
        }
        self.device_enabled = false;
        self.script_worker.flush();
        self.run_script("tinc-down");
    }

    /// Enqueue `subnet-up`/`subnet-down` on the worker thread. We
    /// always pass the weight integer (more useful than an empty
    /// string; scripts guard anyway).
    pub(super) fn run_subnet_script(&self, up: bool, owner: &str, subnet: &Subnet) {
        let (name, env) = self.subnet_script_env(up, owner, subnet);
        self.submit_script(name.into(), env);
    }

    /// Blocking variant for setup/shutdown (outside the loop; must
    /// complete before/after the synchronous `tinc-up`/`tinc-down`).
    pub(super) fn run_subnet_script_sync(&self, up: bool, owner: &str, subnet: &Subnet) {
        let (name, env) = self.subnet_script_env(up, owner, subnet);
        let interp = self.settings.scripts_interpreter.as_deref();
        Self::log_script(name, script::execute(&self.confbase, name, &env, interp));
    }

    fn subnet_script_env(
        &self,
        up: bool,
        owner: &str,
        subnet: &Subnet,
    ) -> (&'static str, ScriptEnv) {
        let mut env = self.script_env();
        env.add("NODE", owner.to_owned());
        // REMOTEADDRESS/REMOTEPORT only if owner != myself
        if owner != self.name
            && let Some(addr) = self
                .node_ids
                .get(owner)
                .and_then(|nid| self.nodes.get(nid))
                .and_then(|ns| ns.edge_addr)
                .map(UnderlayAddr::get)
        {
            env.add("REMOTEADDRESS", addr.ip().to_string());
            env.add("REMOTEPORT", addr.port().to_string());
        }
        // strip #weight if present
        let netstr = subnet.to_string();
        let netstr = netstr.split_once('#').map_or(netstr.as_str(), |(s, _)| s);
        env.add("SUBNET", netstr.to_owned());
        env.add("WEIGHT", subnet.weight().to_string());
        (if up { "subnet-up" } else { "subnet-down" }, env)
    }

    /// Enqueue host-up/down and hosts/NAME-up/down. `addr` None →
    /// REMOTEADDRESS omitted.
    pub(super) fn run_host_script(&self, up: bool, node: &str, addr: Option<SocketAddr>) {
        let mut env = self.script_env();
        env.add("NODE", node.to_owned());
        if let Some(a) = addr {
            env.add("REMOTEADDRESS", a.ip().to_string());
            env.add("REMOTEPORT", a.port().to_string());
        }
        let suffix = if up { "up" } else { "down" };
        self.submit_script(format!("host-{suffix}"), env.clone());
        self.submit_script(format!("hosts/{node}-{suffix}"), env);
    }

    pub(super) fn submit_script(&self, name: String, env: ScriptEnv) {
        self.script_worker.submit(Job::Script {
            confbase: self.confbase.clone(),
            name,
            env,
            interpreter: self.settings.scripts_interpreter.clone(),
        });
    }

    /// Script outcome logging.
    pub(super) fn log_script(name: &str, r: io::Result<ScriptResult>) {
        match r {
            Ok(ScriptResult::NotFound | ScriptResult::Ok) => {}
            // Log Sandboxed at debug so an operator who wonders why
            // their host-up didn't fire under Sandbox=high can find
            // out without reading the source.
            Ok(ScriptResult::Sandboxed) => {
                log::debug!(target: "tincd",
                    "Script {name}: skipped (Sandbox=high)");
            }
            Ok(ScriptResult::Failed(st)) => {
                // error!, not warn!: a failing tinc-up usually means
                // the interface never got an address — the tunnel is
                // effectively dead and the operator needs to see it
                // at default log level.
                log::error!(target: "tincd",
                    "Script {name} exited with status: {st}");
            }
            Err(e) => {
                log::error!(target: "tincd", "Script {name} spawn failed: {e}");
            }
        }
    }

    /// Evict seen-request entries older than `pinginterval`.
    pub(super) fn on_age_past_requests(&mut self) {
        let now = self.timers.now();
        let max_age = Duration::from_secs(u64::from(self.settings.pinginterval));
        let (deleted, left) = self.seen.age(now, max_age);
        if deleted > 0 || left > 0 {
            log::debug!(target: "tincd::proto",
                        "Aging past requests: deleted {deleted}, left {left}");
        }
        self.timers.set(&self.age_timer, HOUSEKEEP_SWEEP);
    }

    /// Expire learned MAC subnets. Lazy-armed by `learn_mac`.
    /// 10s = sweep frequency; macexpire (600s) = lease duration.
    pub(super) fn on_age_subnets(&mut self) {
        let now = self.timers.now();
        let (expired, any_left) = self.mac_leases.age(now);

        let myname = self.name.clone();
        let mut nw = false;
        for mac in &expired {
            // weight=10 matches learn_mac. del compares full Subnet
            // incl weight.
            let subnet = Subnet::Mac {
                addr: *mac,
                weight: 10,
            };
            log::info!(target: "tincd::net", "Subnet {subnet} expired");

            let targets = self.broadcast_targets(None);
            for cid in targets {
                nw |= self.send_subnet(cid, Request::DelSubnet, &myname, &subnet);
            }

            // Originator's expiry doesn't run subnet-down (only
            // receiver's del_subnet_h does).
            self.subnets.del(&subnet, &myname);
            if self.mac_table.get(mac) == Some(&myname) {
                self.mac_table.remove(mac);
            }
        }
        // One refresh after the loop. MAC subnets are Switch-mode
        // only; `slowpath_all` is true for Switch (the `!= Router`
        // gate) so tx_probe never reads this snapshot. Gated on
        // `!expired.is_empty()` because the timer fires every 10s
        // but lease duration is 600s — most ticks delete nothing.
        if !expired.is_empty() {
            self.tx_snap_refresh_subnets();
        }
        if nw {
            self.maybe_set_write_any();
        }

        // Re-arm only if leases remain. Else clear slot; next
        // learn_mac re-creates (learn() returns true on empty).
        if any_left {
            if let Some(tid) = &self.age_subnets_timer {
                self.timers.set(tid, HOUSEKEEP_SWEEP);
            }
        } else {
            self.age_subnets_timer = None;
        }
    }

    // signal handlers.

    /// SIGTERM/SIGHUP/SIGALRM handlers.
    pub(super) fn on_signal(&mut self, s: SignalWhat) {
        match s {
            SignalWhat::Exit(sig) => {
                let name = nix::sys::signal::Signal::try_from(sig)
                    .map_or("signal", nix::sys::signal::Signal::as_str);
                log::info!(target: "tincd", "Got {name}, exiting");
                self.running = false;
            }
            SignalWhat::Reload => {
                // env_logger's file target is set-once; --logfile
                // is not reopened here. logrotate must use
                // `copytruncate` (see docs/OPERATING.md).
                log::info!(target: "tincd", "Got SIGHUP, reloading");
                if !self.reload_configuration() {
                    log::error!(target: "tincd",
                                "Unable to reload configuration");
                }
            }
            SignalWhat::Retry => {
                log::info!(target: "tincd", "Got SIGALRM, retrying outgoing connections");
                self.on_retry();
            }
        }
    }

    /// Network-came-back button (SIGALRM, `tinc retry`): zero outgoing backoff,
    /// fire retry timers now, and kick the ping sweep so connects stuck on a
    /// pre-suspend fd are reaped this turn. Otherwise a laptop suspended past
    /// `MaxTimeout` waits up to 15 minutes. A sleeping `OnDemand` daemon
    /// stays asleep and only looks for the closest doorbell again.
    pub(super) fn on_retry(&mut self) {
        if self.ondemand.as_ref().is_some_and(|od| od.asleep) {
            self.ondemand_retry();
            return;
        }
        // Zero backoff and wake waiting slots. Dialing ones are left alone.
        for outgoing in self.outgoings.values_mut() {
            outgoing.timeout = 0;
            if let OutState::Backoff(tid) = &outgoing.state {
                self.timers.set(tid, Duration::ZERO);
            }
        }

        // In-progress outgoing conns (pre-ACK ≡ `!conn.active`).
        // `Instant` has no zero, so subtract pingtimeout+1 from now.
        // Next ping sweep sees stale > pingtimeout and hits the
        // pre-ACK-timeout branch → terminate → `do_outgoing_
        // connection` retries from a fresh socket.
        let now = self.timers.now();
        let pingtimeout = Duration::from_secs(u64::from(self.settings.pingtimeout));
        if let Some(stale) = now.checked_sub(pingtimeout + PING_SWEEP) {
            for conn in self.conns.values_mut() {
                if conn.outgoing.is_some() && !conn.active {
                    conn.last_ping_time = stale;
                }
            }
        }

        // Kick the ping sweep. The retry timers above fire before
        // this in the next `expired()` walk (BTreeMap order is
        // (when, seq); same `when`, lower seq wins) so by the time
        // the sweep runs, any new in-progress conns from the retry
        // already have a fresh `last_ping_time` and survive.
        self.timers.set(&self.pingtimer, Duration::ZERO);
    }

    /// False if config re-read failed; daemon continues either way.
    pub(super) fn reload_configuration(&mut self) -> bool {
        keys::clear_host_cache();
        let (config, new_hosts) =
            match setup::read_daemon_config(&self.confbase, &self.cmdline_conf) {
                Ok((c, _, h)) => (c, h),
                Err(e) => {
                    log::error!(target: "tincd",
                            "Unable to reread configuration file: {e}");
                    return false;
                }
            };

        let mut settings = match load_settings(&config) {
            Ok(s) => s,
            Err(e) => {
                log::error!(target: "tincd", "Unable to reload configuration: {e}");
                return false;
            }
        };
        let mut ignored = settings.keep_restart_only(&self.settings);
        // These have no live settings value to compare against.
        if config
            .lookup("Interface")
            .next()
            .is_some_and(|e| e.get_str() != self.iface)
        {
            ignored.push("Interface");
        }
        // The sandbox grant was computed at startup.
        if new_hosts.overlay() != self.hosts.overlay() {
            ignored.push("HostsOverlayDirectory");
        }
        for k in ignored {
            log::warn!(target: "tincd",
                "{k} changed in configuration but requires a restart to take effect");
        }
        self.settings = settings;

        if let Some(dns) = &mut self.dns {
            (dns.aliases, dns.hosts) = setup::load_host_names(&self.hosts);
        }

        // Operator may have run `tinc invite` since boot.
        match invitation_serve::read_invitation_key(&self.confbase) {
            Ok(k) => {
                if k.is_some() && self.invitation_key.is_none() {
                    log::info!(target: "tincd", "Invitation key loaded");
                }
                self.invitation_key = k;
            }
            Err(e) => {
                log::warn!(target: "tincd",
                            "Failed to read invitation key: {e}");
            }
        }

        // subnet diff.
        // Only configured subnets: learned MACs are ours too, but not config's.
        let new_subnets = parse_subnets_from_config(&config, &self.name);
        let diff = reload::diff_subnets(&self.config_subnets, &new_subnets);
        self.config_subnets.clone_from(&new_subnets);

        // removed → send DEL, subnet-down, del
        let myname = self.name.clone();
        for s in diff.removed {
            let line = SubnetMsg {
                owner: myname.clone(),
                subnet: s,
            }
            .format(Request::DelSubnet, Self::nonce());
            // nw covered by `maybe_set_write_any` at fn end.
            let _nw = self.broadcast_line(&line);
            self.run_subnet_script(false, &myname, &s);
            self.subnets.del(&s, &myname);
            // mac_table sync (rare in practice)
            if let Subnet::Mac { addr, .. } = s {
                self.mac_table.remove(&addr);
            }
        }
        // added → add, send ADD, subnet-up
        for s in diff.added {
            self.add_subnet(s, myname.clone());
            let line = SubnetMsg {
                owner: myname.clone(),
                subnet: s,
            }
            .format(Request::AddSubnet, Self::nonce());
            // nw covered by `maybe_set_write_any` at fn end.
            let _nw = self.broadcast_line(&line);
            self.run_subnet_script(true, &myname, &s);
            if let Subnet::Mac { addr, .. } = s {
                self.mac_table.insert(addr, myname.clone());
            }
        }
        // SIGHUP-reload is rare; unconditional refresh is fine.
        self.tx_snap_refresh_subnets();

        // ConnectTo diff.
        // Autoconnect dials are not config's to remove.
        let current_ct: BTreeSet<String> = self
            .outgoings
            .values()
            .filter(|o| o.origin == OutOrigin::ConfigConnectTo)
            .map(|o| o.node_name.clone())
            .collect();
        let new_ct: BTreeSet<String> = parse_connect_to_from_config(&config, &myname)
            .into_iter()
            .collect();
        let (to_add, to_remove) = reload::diff_connect_to(&current_ct, &new_ct);

        // Remove: terminate conn, drop slot+timer.
        for name in to_remove {
            let oid = self
                .outgoings
                .iter()
                .find(|(_, o)| o.node_name == name && o.origin == OutOrigin::ConfigConnectTo)
                .map(|(id, _)| id);
            if let Some(oid) = oid {
                let to_terminate: Vec<ConnId> = self
                    .conns
                    .iter()
                    .filter(|(_, c)| c.outgoing == Some(oid))
                    .map(|(id, _)| id)
                    .collect();
                for cid in to_terminate {
                    // Clear outgoing first so terminate doesn't retry.
                    if let Some(c) = self.conns.get_mut(cid) {
                        c.outgoing = None;
                    }
                    self.terminate(cid);
                }
                self.outgoings.remove(oid);
                log::info!(target: "tincd",
                            "Removed outgoing connection to {name}");
            }
        }
        // Add: same path as setup()
        for peer in to_add {
            // An autoconnect dial to it becomes the configured one.
            if let Some(o) = self.outgoings.values_mut().find(|o| o.node_name == peer) {
                o.origin = OutOrigin::ConfigConnectTo;
                continue;
            }
            self.add_outgoing(peer, OutOrigin::ConfigConnectTo);
        }

        // host file mtime check. Plus a changed key, which a pinned
        // mtime (Nix store) would hide.
        let mut rekeyed = Vec::new();
        let conn_names: Vec<String> = self
            .conns
            .values()
            .filter(|c| !c.control)
            .map(|c| {
                if let Some(old) = c.ecdsa {
                    let cfg = keys::read_host_config(&self.hosts, &c.name);
                    if keys::read_ecdsa_public_key(&cfg, &self.hosts, &c.name) != Some(old) {
                        rekeyed.push(c.name.clone());
                    }
                }
                c.name.clone()
            })
            .collect();
        let host_mtimes: Vec<(String, SystemTime)> = conn_names
            .iter()
            .filter(|name| !rekeyed.contains(name))
            .filter_map(|name| {
                let path = self.hosts.file(name);
                fs::metadata(&path)
                    .and_then(|m| m.modified())
                    .ok()
                    .map(|mt| (name.clone(), mt))
            })
            .collect();
        let to_terminate =
            reload::conns_to_terminate(&conn_names, &host_mtimes, self.last_config_check);
        for name in to_terminate {
            log::info!(target: "tincd::conn",
                        "Host config file of {name} has been changed");
            let to_term: Vec<ConnId> = self
                .conns
                .iter()
                .filter(|(_, c)| !c.control && c.name == name)
                .map(|(id, _)| id)
                .collect();
            for cid in to_term {
                self.terminate(cid);
            }
        }

        // ConnectTo diff above doesn't read has_address, so order ok.
        self.load_all_nodes();

        self.last_config_check = SystemTime::now();

        self.maybe_set_write_any();

        true
    }

    /// Rekeys in-band (C `sptps_force_kex`) so data keeps flowing under
    /// the old key while the handshake travels the meta path. A rekey
    /// still in flight from the last expiry gets a fresh session instead.
    pub(super) fn on_keyexpire(&mut self) {
        log::info!(target: "tincd", "Expiring symmetric keys");

        let pending: Vec<NodeId> = self
            .dp
            .tunnels
            .iter()
            .filter(|(_, t)| t.status.validkey)
            .map(|(&nid, _)| nid)
            .collect();

        let mut nw = false;
        for nid in pending {
            let kex = self
                .dp
                .tunnels
                .get_mut(&nid)
                .and_then(|t| t.sptps.as_deref_mut())
                .and_then(|s| s.force_kex(&mut os_rng()).ok());
            let Some(outs) = kex else {
                nw |= self.send_req_key(nid);
                continue;
            };
            for o in outs {
                if let Output::Wire { record_type, bytes } = o {
                    nw |= self.send_sptps_data(nid, record_type, &bytes).needs_write;
                }
            }
        }
        if nw {
            self.maybe_set_write_any();
        }

        self.timers.set(
            &self.keyexpire_timer,
            Duration::from_secs(u64::from(self.settings.keylifetime)),
        );
    }

    // io handlers.
}
