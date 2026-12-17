//! `OnDemand = yes` on alice: no meta connection and no packets on the
//! wire while idle, the first ping dials bob and gets through, and
//! `IdleTimeout` closes everything again.

use std::env;
use std::fs;
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

use std::process::{Command, Stdio};

use super::common::linux::{run_ip, run_ip_in};
use super::common::{KillOnDrop, TmpGuard, node_status, try_poll};
use super::rig::{
    ChildNetNs, NetNs, Netem, Node, TunPair, enter_netns, ping, ping_once, set_address, start_in,
    tun_node,
};

/// Both daemons listen on 127.0.0.1, so every meta or UDP packet
/// between them crosses `lo`. `/proc/net/dev` is per netns; the
/// `/sys` that bwrap binds in is the host's.
fn lo_packets() -> u64 {
    let dev = fs::read_to_string("/proc/net/dev").expect("/proc/net/dev");
    dev.lines()
        .find_map(|l| l.trim_start().strip_prefix("lo:"))
        .and_then(|counters| counters.split_whitespace().nth(9)?.parse().ok())
        .expect("lo tx_packets")
}

/// Peer rows in `dump connections` (control conns excluded); a dormant
/// doorbell (status bit 20) does not count: it carries nothing.
fn peer_conns(node: &Node) -> usize {
    node.ctl()
        .dump(6)
        .iter()
        .filter_map(|row| row.strip_prefix("18 6 "))
        .filter(|b| !b.starts_with("<control>"))
        .filter(|b| {
            b.split_whitespace()
                .last()
                .and_then(|s| u32::from_str_radix(s, 16).ok())
                .is_some_and(|status| status & (1 << 20) == 0)
        })
        .count()
}

/// `lo` stays silent for `secs` and alice holds no peer connection but
/// a doorbell.
fn assert_quiet(alice: &Node, secs: u64) {
    assert_eq!(peer_conns(alice), 0, "{}", alice.log());
    let before = lo_packets();
    thread::sleep(Duration::from_secs(secs));
    let after = lo_packets();
    assert_eq!(before, after, "packets on lo while asleep\n{}", alice.log());
    assert_eq!(peer_conns(alice), 0, "{}", alice.log());
}

/// One echo request, no retries: the held first packet must make it.
fn first_ping_ok(alice: &Node, bob: &Node) {
    let started = Instant::now();
    let out = ping(&["-c", "1", "-W", "5"], "10.42.0.2");
    assert!(
        out.status.success(),
        "{}\n=== alice ===\n{}\n=== bob ===\n{}",
        String::from_utf8_lossy(&out.stdout),
        alice.log(),
        bob.log()
    );
    eprintln!("first ping after wake: {:?}", started.elapsed());
}

fn ondemand_pair(netns: NetNs, tmp: &TmpGuard) -> TunPair {
    ondemand_pair_with(netns, tmp, "", "")
}

/// `alice_conf` goes into alice's tinc.conf, `bob_host` into hosts/bob.
fn ondemand_pair_with(netns: NetNs, tmp: &TmpGuard, alice_conf: &str, bob_host: &str) -> TunPair {
    let mut pair = TunPair::new(netns, tmp, "AutoConnect = no\n");
    pair.alice = pair
        .alice
        .with_conf("OnDemand = yes\nIdleTimeout = 3\n")
        .with_conf(alice_conf);
    pair.bob = pair.bob.with_host_conf(bob_host);
    pair.bob.write_config(&pair.alice, false);
    pair.bob.start();
    pair.alice.write_config(&pair.bob, true);
    pair.alice.start();
    pair.netns.place_devices();
    pair
}

/// Alice's `DNSAddress`; inside her tun's /24, so queries go to tincd.
const DNS_ADDR: &str = "10.42.0.53";

/// Upstream on `lo` answering every query with one A record, 192.0.2.7.
fn fake_resolver() -> u16 {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind resolver");
    let port = sock.local_addr().expect("resolver addr").port();
    thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let mut a = buf[..n].to_vec();
            a[2..4].copy_from_slice(&0x8180u16.to_be_bytes()); // QR RD RA
            a[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT
            a.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
            let _ = sock.send_to(&a, from);
        }
    });
    port
}

/// Alice with the DNS stub for `*.mesh`, forwarding the rest to
/// [`fake_resolver`]. Her hosts/bob names his address, as real ones do.
fn dns_pair(netns: NetNs, tmp: &TmpGuard) -> TunPair {
    let port = fake_resolver();
    ondemand_pair_with(
        netns,
        tmp,
        &format!("DNSAddress = {DNS_ADDR}\nDNSSuffix = mesh\nDNSForward = 127.0.0.1:{port}\n"),
        "Subnet = 10.42.0.2/32\n",
    )
}

/// One A query to the stub; asserts a single answer `want`.
fn dns_ask(name: &str, want: [u8; 4], alice: &Node) {
    let mut q = vec![0x42, 0x42, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        q.push(u8::try_from(label.len()).unwrap());
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    let sock = UdpSocket::bind("0.0.0.0:0").expect("bind client");
    sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    sock.send_to(&q, (DNS_ADDR, 53)).expect("send query");
    let mut buf = [0u8; 512];
    let n = sock
        .recv(&mut buf)
        .unwrap_or_else(|e| panic!("no answer for {name}: {e}\n{}", alice.log()));
    let a = &buf[..n];
    assert_eq!(a[..2], [0x42, 0x42], "id");
    assert_eq!(a[3] & 0x0F, 0, "rcode for {name}");
    assert_eq!(a[6..8], [0, 1], "ancount for {name}");
    assert_eq!(a[n - 4..], want, "address for {name}");
}

/// Asleep, alice answers her own name and bob's (from hosts/bob: she has
/// not met him) and forwards a foreign one without waking. A TCP retry
/// to `DNSAddress` (unsupported) fails and does not wake her either.
#[test]
fn ondemand_dns_does_not_wake() {
    let Some(netns) = enter_netns("ondemand::ondemand_dns_does_not_wake") else {
        return;
    };
    let tmp = tmp!("ondemand-dns");
    let pair = dns_pair(netns, &tmp);
    thread::sleep(Duration::from_secs(1));

    dns_ask("alice.mesh", [10, 42, 0, 1], &pair.alice);
    dns_ask("bob.mesh", [10, 42, 0, 2], &pair.alice);
    dns_ask("example.com", [192, 0, 2, 7], &pair.alice);
    let addr: SocketAddr = format!("{DNS_ADDR}:53").parse().unwrap();
    assert!(TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_err());
    assert_quiet(&pair.alice, 2);

    let (alice_log, _) = pair.finish();
    assert!(!alice_log.contains("Waking up"), "{alice_log}");
}

/// Lookups, local and forwarded, do not keep alice awake.
#[test]
fn ondemand_dns_does_not_keep_awake() {
    let Some(netns) = enter_netns("ondemand::ondemand_dns_does_not_keep_awake") else {
        return;
    };
    let tmp = tmp!("ondemand-dns-idle");
    let pair = dns_pair(netns, &tmp);
    first_ping_ok(&pair.alice, &pair.bob);
    // IdleTimeout = 3, checked every second; lookups every 0.3 s meanwhile.
    let slept = try_poll(Duration::from_secs(8), || {
        dns_ask("alice.mesh", [10, 42, 0, 1], &pair.alice);
        dns_ask("example.com", [192, 0, 2, 7], &pair.alice);
        thread::sleep(Duration::from_millis(300));
        (peer_conns(&pair.alice) == 0).then_some(())
    });
    assert!(
        slept.is_some(),
        "DNS kept alice awake\n{}",
        pair.alice.log()
    );
    let (alice_log, _) = pair.finish();
    assert!(alice_log.contains("going to sleep"), "{alice_log}");
}

#[test]
fn ondemand_sleep_wake_sleep() {
    let Some(netns) = enter_netns("ondemand::ondemand_sleep_wake_sleep") else {
        return;
    };
    let tmp = tmp!("ondemand");
    let pair = ondemand_pair(netns, &tmp);

    // Device up, address set, nothing dialled.
    thread::sleep(Duration::from_secs(1));
    assert_quiet(&pair.alice, 3);

    first_ping_ok(&pair.alice, &pair.bob);
    assert!(pair.alice.has_active_peer("bob"), "{}", pair.alice.log());

    // IdleTimeout = 3, checked every second.
    assert!(
        try_poll(Duration::from_secs(8), || (peer_conns(&pair.alice) == 0)
            .then_some(()))
        .is_some(),
        "still connected after IdleTimeout\n{}",
        pair.alice.log()
    );
    // Let the FIN exchange drain, then nothing.
    thread::sleep(Duration::from_millis(500));
    assert_quiet(&pair.alice, 3);

    // Second wake from sleep (not from startup) works the same.
    first_ping_ok(&pair.alice, &pair.bob);

    let (alice_log, _) = pair.finish();
    assert!(alice_log.contains("Waking up"), "{alice_log}");
    assert!(alice_log.contains("going to sleep"), "{alice_log}");
}

/// Traffic keeps alice awake past `IdleTimeout`.
#[test]
fn ondemand_traffic_keeps_awake() {
    let Some(netns) = enter_netns("ondemand::ondemand_traffic_keeps_awake") else {
        return;
    };
    let tmp = tmp!("ondemand-busy");
    let pair = ondemand_pair(netns, &tmp);

    first_ping_ok(&pair.alice, &pair.bob);
    // 6 s of one ping per second, twice the timeout.
    let out = ping(&["-c", "6", "-i", "1", "-W", "2"], "10.42.0.2");
    assert!(out.status.success(), "{}", pair.alice.log());
    assert!(pair.alice.has_active_peer("bob"), "{}", pair.alice.log());
    let (alice_log, _) = pair.finish();
    assert!(!alice_log.contains("going to sleep"), "{alice_log}");
}

/// Runs `script` in bob's netns until dropped, after checking that what
/// it sends reaches alice (her packet counter for bob grows).
fn bob_sends(pair: &TunPair, script: &str) -> KillOnDrop {
    let (before, _) = TunPair::traffic(&pair.alice);
    let child = KillOnDrop(
        Command::new("ip")
            .args(["netns", "exec", "bobside", "bash", "-c", script])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sender"),
    );
    thread::sleep(Duration::from_secs(1));
    let (after, _) = TunPair::traffic(&pair.alice);
    assert!(after >= before + 3, "not delivered: {before} -> {after}");
    child
}

/// Multicast discovery chatter from a peer (SSDP- and IGMP-like) is
/// delivered but does not keep alice awake.
#[test]
fn ondemand_multicast_does_not_keep_awake() {
    let Some(netns) = enter_netns("ondemand::ondemand_multicast_does_not_keep_awake") else {
        return;
    };
    let tmp = tmp!("ondemand-mcast");
    let pair = ondemand_pair(netns, &tmp);
    first_ping_ok(&pair.alice, &pair.bob);
    run_ip_in("bobside", &["route", "add", "224.0.0.0/4", "dev", "tinc1"]);
    let _chatter = bob_sends(
        &pair,
        "while :; do echo x > /dev/udp/239.255.255.250/1900; \
         echo x > /dev/udp/224.0.0.22/9; sleep 0.3; done",
    );
    // IdleTimeout = 3, checked every second.
    let slept = try_poll(Duration::from_secs(8), || {
        (peer_conns(&pair.alice) == 0).then_some(())
    });
    assert!(
        slept.is_some(),
        "multicast kept alice awake\n{}",
        pair.alice.log()
    );
    let (alice_log, _) = pair.finish();
    assert!(alice_log.contains("going to sleep"), "{alice_log}");
}

/// Directed unicast from a peer (pings to alice's own address) keeps
/// alice awake past `IdleTimeout`. Her kernel ignores echo requests,
/// so she sends nothing and only the inbound side is counted.
#[test]
fn ondemand_directed_unicast_keeps_awake() {
    let Some(netns) = enter_netns("ondemand::ondemand_directed_unicast_keeps_awake") else {
        return;
    };
    let tmp = tmp!("ondemand-ucast");
    let pair = ondemand_pair(netns, &tmp);
    first_ping_ok(&pair.alice, &pair.bob);
    fs::write("/proc/sys/net/ipv4/icmp_echo_ignore_all", "1").expect("netns sysctl");
    let pings = bob_sends(&pair, "exec ping -i 0.3 10.42.0.1");
    // Twice the timeout.
    thread::sleep(Duration::from_secs(6));
    assert!(pair.alice.has_active_peer("bob"), "{}", pair.alice.log());
    drop(pings);
    let (alice_log, _) = pair.finish();
    assert!(!alice_log.contains("going to sleep"), "{alice_log}");
}

/// Carol (think: a peer whose `AutoConnect` picked alice while she was
/// awake) holds an outgoing slot to alice and redials the moment alice's
/// idle close drops it. That redial must not wake alice; if it does, alice
/// races her `ConnectTo` again and dials bob within a second of going to
/// sleep, every `IdleTimeout`.
#[test]
fn ondemand_redial_after_idle_close_does_not_wake() {
    let Some(netns) = enter_netns("ondemand::ondemand_redial_after_idle_close_does_not_wake")
    else {
        return;
    };
    let tmp = tmp!("ondemand-redial");
    let mut pair = TunPair::new(netns, &tmp, "AutoConnect = no\n");
    let mut carol = Node::new(tmp.path(), "carol", 0xCC).with_conf("AutoConnect = no\n");
    pair.alice = pair.alice.with_conf("OnDemand = yes\nIdleTimeout = 5\n");
    pair.bob.write_config(&pair.alice, false);
    pair.bob.start();
    pair.alice
        .write_config_multi(&[&pair.bob, &carol], &[&pair.bob]);
    pair.alice.start();
    pair.netns.place_devices();

    first_ping_ok(&pair.alice, &pair.bob);
    carol.write_config(&pair.alice, true);
    carol.start();
    pair.alice
        .wait_for_peer("carol", true, Duration::from_secs(5));

    assert!(
        try_poll(Duration::from_secs(15), || pair
            .alice
            .log()
            .contains("going to sleep")
            .then_some(()))
        .is_some(),
        "never idled out\n{}",
        pair.alice.log()
    );
    // Carol redials within a second of the close; give her time.
    thread::sleep(Duration::from_secs(4));
    assert_eq!(peer_conns(&pair.alice), 0, "{}", pair.alice.log());
    let carol_log = carol.stop();
    let (alice_log, _) = pair.finish();
    assert_eq!(
        alice_log.matches("Waking up").count(),
        1,
        "woke again after the idle close\n{alice_log}\n=== carol ===\n{carol_log}"
    );
    assert!(
        alice_log.contains("Refusing connection from"),
        "carol never redialed\n{alice_log}\n=== carol ===\n{carol_log}"
    );
}

/// Context switches of every thread of `pid`.
fn ctx_switches(pid: i32) -> u64 {
    let mut total = 0;
    for task in fs::read_dir(format!("/proc/{pid}/task")).expect("task dir") {
        let status = fs::read_to_string(task.unwrap().path().join("status")).unwrap_or_default();
        total += status
            .lines()
            .filter(|l| l.starts_with("voluntary_ctxt_switches") || l.starts_with("nonvoluntary"))
            .filter_map(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok())
            .sum::<u64>();
    }
    total
}

fn measure(label: &str, alice: &Node, secs: u64) {
    let pid = alice.pid().as_raw();
    let (c0, p0) = (ctx_switches(pid), lo_packets());
    thread::sleep(Duration::from_secs(secs));
    let (c1, p1) = (ctx_switches(pid), lo_packets());
    eprintln!(
        "MEASURE {label}: {secs}s, alice context switches {}, packets on lo {}",
        c1 - c0,
        p1 - p0
    );
}

/// Idle cost of a hub connection with default timers vs. asleep.
/// `ONDEMAND_MEASURE_SECS` (default 60); run with `--ignored --nocapture`.
#[test]
#[ignore = "takes two minutes; prints measurements"]
fn ondemand_idle_cost() {
    let Some(netns) = enter_netns("ondemand::ondemand_idle_cost") else {
        return;
    };
    let secs = env::var("ONDEMAND_MEASURE_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(60);
    let tmp = tmp!("ondemand-cost");
    // Defaults: PingInterval 60, PingTimeout 5 (beats the rig's 1).
    let defaults = "AutoConnect = no\nPingTimeout = 5\n";
    let mut pair = TunPair::new(netns, &tmp, defaults);
    pair.start_direct();
    pair.wait_validkey();
    thread::sleep(Duration::from_secs(2));
    measure("connected (default timers)", &pair.alice, secs);
    pair.alice.stop();

    let dir = tmp.path().join("sleepy");
    let mut alice = tun_node(&dir, "alice", 0xCA, "tinc0")
        .with_conf(defaults)
        .with_conf("OnDemand = yes\nIdleTimeout = 300\n");
    alice.write_config(&pair.bob, true);
    alice.start();
    thread::sleep(Duration::from_secs(2));
    measure("on-demand asleep", &alice, secs);
    assert_eq!(peer_conns(&alice), 0);
    first_ping_ok(&alice, &pair.bob);
    alice.stop();
    pair.bob.stop();
}

/// alice's end of the "far" link (another netns behind netem delay).
const FAR_OUTER: &str = "10.78.0.1";
const FAR_HUB: &str = "10.78.0.2";
const FAR_PORT: u16 = 6551;

/// alice and bob on the "LAN" (both listen on 127.0.0.1, ~0 RTT), and
/// `hub` in netns `far` behind 50 ms of netem each way. bob is
/// connected to hub; alice is asleep with `ConnectTo = hub` and, with
/// `near`, `ConnectTo = bob`.
struct NearFar {
    _far: ChildNetNs,
    _delay: Netem,
    pair: TunPair,
    hub: Node,
}

impl NearFar {
    fn start(netns: NetNs, tmp: &TmpGuard, near: bool) -> Self {
        let far = ChildNetNs::new("far");
        run_ip(&[
            "link", "add", "veth-o", "type", "veth", "peer", "name", "veth-f",
        ]);
        run_ip(&["link", "set", "veth-f", "netns", "far"]);
        run_ip(&["addr", "add", &format!("{FAR_OUTER}/24"), "dev", "veth-o"]);
        run_ip(&["link", "set", "veth-o", "up"]);
        run_ip_in(
            "far",
            &["addr", "add", &format!("{FAR_HUB}/24"), "dev", "veth-f"],
        );
        run_ip_in("far", &["link", "set", "veth-f", "up"]);
        let delay = Netem::apply("veth-o", "delay 50ms");
        let out = Command::new("ip")
            .args([
                "netns", "exec", "far", "tc", "qdisc", "add", "dev", "veth-f",
            ])
            .args(["root", "netem", "delay", "50ms"])
            .output()
            .expect("spawn tc");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );

        // PingTimeout 5: the rig's 1 s would time out the far handshake.
        let quiet = "AutoConnect = no\nPingTimeout = 5\n";
        let mut pair = TunPair::new(netns, tmp, quiet);
        pair.alice = pair
            .alice
            .with_conf("OnDemand = yes\nIdleTimeout = 30\nConnectTo = hub\n");
        let mut hub = Node::new(tmp.path(), "hub", 0xCD).with_conf(quiet);
        hub.port = FAR_PORT;
        hub.write_config_multi(&[&pair.alice, &pair.bob], &[]);
        start_in(&mut hub, Some("far"));

        pair.bob.write_config_multi(&[&pair.alice, &hub], &[]);
        set_address(&pair.bob, &hub, FAR_HUB, FAR_PORT);
        let conf = pair.bob.confbase.join("tinc.conf");
        let text = fs::read_to_string(&conf).unwrap() + "ConnectTo = hub\n";
        fs::write(conf, text).unwrap();
        pair.bob.start();
        pair.bob.wait_for_peer("hub", true, Duration::from_secs(10));

        // Without `near`, alice only learns bob's address via hub.
        let dial: &[&Node] = if near { &[&pair.bob] } else { &[] };
        pair.alice.write_config_multi(&[&pair.bob, &hub], dial);
        set_address(&pair.alice, &hub, FAR_HUB, FAR_PORT);
        pair.alice.start();
        pair.netns.place_devices();
        Self {
            _far: far,
            _delay: delay,
            pair,
            hub,
        }
    }

    fn logs(&self) -> String {
        format!(
            "=== alice ===\n{}\n=== bob ===\n{}\n=== hub ===\n{}",
            self.pair.alice.log(),
            self.pair.bob.log(),
            self.hub.log()
        )
    }

    fn finish(mut self) {
        self.hub.stop();
        self.pair.finish();
    }
}

/// Names of alice's peer connections, without a dormant doorbell (status
/// bit 20), as in [`peer_conns`].
fn conn_names(node: &Node) -> Vec<String> {
    node.ctl()
        .dump(6)
        .iter()
        .filter_map(|row| row.strip_prefix("18 6 "))
        .filter(|b| {
            b.split_whitespace()
                .last()
                .and_then(|s| u32::from_str_radix(s, 16).ok())
                .is_some_and(|status| status & (1 << 20) == 0)
        })
        .filter_map(|b| b.split_whitespace().next())
        .filter(|name| *name != "<control>")
        .map(str::to_owned)
        .collect()
}

/// Largest RTT of `count` pings to bob, in ms.
fn max_rtt(count: &str) -> f64 {
    let out = ping(&["-c", count, "-i", "0.2", "-W", "2"], "10.42.0.2");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}");
    stdout
        .lines()
        .find_map(|l| l.split(" = ").nth(1)?.split('/').nth(2)?.parse().ok())
        .unwrap_or_else(|| panic!("no rtt line in:\n{stdout}"))
}

/// With a near and a far `ConnectTo`, the start-up doorbell race keeps
/// the near one and the wake reuses it; the far hub is used for neither
/// meta nor data.
#[test]
fn ondemand_wake_prefers_near_peer() {
    let Some(netns) = enter_netns("ondemand::ondemand_wake_prefers_near_peer") else {
        return;
    };
    let tmp = tmp!("ondemand-near");
    let mesh = NearFar::start(netns, &tmp, true);
    thread::sleep(Duration::from_millis(500));
    assert!(conn_names(&mesh.pair.alice).is_empty(), "{}", mesh.logs());

    first_ping_ok(&mesh.pair.alice, &mesh.pair.bob);
    // Long enough for the far handshake to have finished had it run.
    thread::sleep(Duration::from_secs(2));
    assert_eq!(conn_names(&mesh.pair.alice), ["bob"], "{}", mesh.logs());
    let rtt = max_rtt("5");
    assert!(
        rtt < 50.0,
        "max rtt {rtt} ms: detour via hub?\n{}",
        mesh.logs()
    );
    // Raced at start for the doorbell, which the wake then reuses.
    let alice_log = mesh.pair.alice.log();
    assert!(
        alice_log.contains("Asking bob to hold our doorbell") && !alice_log.contains("Asking hub"),
        "{}",
        mesh.logs()
    );
    mesh.finish();
}

/// Only the far hub is a `ConnectTo`: meta goes there, but data to bob
/// (on the LAN) switches to direct UDP instead of riding the hub.
#[test]
fn ondemand_data_goes_direct() {
    let Some(netns) = enter_netns("ondemand::ondemand_data_goes_direct") else {
        return;
    };
    let tmp = tmp!("ondemand-direct");
    let mesh = NearFar::start(netns, &tmp, false);
    first_ping_ok(&mesh.pair.alice, &mesh.pair.bob);
    assert_eq!(conn_names(&mesh.pair.alice), ["hub"], "{}", mesh.logs());
    // UDP confirmed (status bit 0x80) to bob within a few pings.
    let udp = try_poll(Duration::from_secs(10), || {
        ping_once("10.42.0.2");
        node_status(&mesh.pair.alice.ctl().dump(3), "bob")
            .is_some_and(|s| s & 0x80 != 0)
            .then_some(())
    });
    assert!(udp.is_some(), "no direct UDP to bob\n{}", mesh.logs());
    // Via hub every echo takes >= 2 x 100 ms.
    let rtt = max_rtt("5");
    assert!(
        rtt < 50.0,
        "max rtt {rtt} ms: detour via hub?\n{}",
        mesh.logs()
    );
    mesh.finish();
}
