//! Waking a sleeping `OnDemand` node from outside
//! (`docs/design/ondemand.md`): alice (`OnDemand`, tinc0, 10.42.0.1)
//! keeps a dormant connection to a relay when she sleeps; bob (tinc1 in
//! `bobside`, 10.42.0.2) pings her and the relay rings.

use std::env;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use super::common::linux::run_ip_in;
use super::common::node::has_subnet;
use super::common::{KillOnDrop, TmpGuard, node_status, try_poll};
use super::rig::{NetNs, Node, TunPair, enter_bwrap, enter_netns, ping, ping_once, ping_received};

/// `dump connections` status bits.
const ACTIVE: u32 = 1 << 1;
const DORMANT: u32 = 1 << 20;

/// Control requests a front end sends.
const REQ_RETRY: u8 = 10;
const REQ_KEEPALIVE: u8 = 18;

/// `(name, status)` of each peer connection.
fn conns(node: &Node) -> Vec<(String, u32)> {
    node.ctl()
        .dump(6)
        .iter()
        .filter_map(|row| {
            let body = row.strip_prefix("18 6 ")?;
            let name = body.split_whitespace().next()?;
            let status = u32::from_str_radix(body.split_whitespace().last()?, 16).ok()?;
            (name != "<control>").then(|| (name.to_owned(), status))
        })
        .collect()
}

fn logs(nodes: &[&Node]) -> String {
    nodes.iter().fold(String::new(), |mut out, n| {
        let _ = writeln!(out, "=== {} ===\n{}", n.name, n.log());
        out
    })
}

/// alice's traffic to bob wakes her and must get through.
fn wake_alice(nodes: &[&Node]) {
    let out = ping(&["-c", "1", "-W", "5"], "10.42.0.2");
    assert!(
        out.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        logs(nodes)
    );
}

/// Waits until alice's only peer connection is a doorbell at `relay`.
fn wait_doorbell(alice: &Node, relay: &str, timeout: Duration, nodes: &[&Node]) {
    let parked = try_poll(timeout, || {
        let c = conns(alice);
        (c.len() == 1 && c[0].0 == relay && c[0].1 & DORMANT != 0 && c[0].1 & ACTIVE == 0)
            .then_some(())
    });
    assert!(
        parked.is_some(),
        "no doorbell at {relay}: {:?}\n{}",
        conns(alice),
        logs(nodes)
    );
}

/// `ping ARGS DEST` from bob's netns.
fn ping_from_bob(args: &[&str], dest: &str) -> Output {
    Command::new("ip")
        .args(["netns", "exec", "bobside", "ping"])
        .args(args)
        .arg(dest)
        .output()
        .expect("spawn ping")
}

/// Packets `node` received from `peer` (`dump traffic`).
fn packets_in(node: &Node, peer: &str) -> u64 {
    node.ctl()
        .dump(13)
        .iter()
        .find_map(|row| {
            let mut f = row.strip_prefix("18 13 ")?.split_whitespace();
            (f.next()? == peer).then(|| f.next()?.parse().ok())?
        })
        .unwrap_or(0)
}

/// Polls until `node` has a reachable `peer` in its graph.
fn wait_reachable(node: &Node, peer: &str, nodes: &[&Node]) {
    let seen = try_poll(Duration::from_secs(10), || {
        node_status(&node.ctl().dump(3), peer)
            .is_some_and(|s| s & 0x10 != 0)
            .then_some(())
    });
    assert!(
        seen.is_some(),
        "{} never saw {peer}\n{}",
        node.name,
        logs(nodes)
    );
}

const QUIET: &str = "AutoConnect = no\n";

fn relay(tmp: &TmpGuard, name: &str, seed: u8) -> Node {
    Node::new(tmp.path(), name, seed).with_conf(QUIET)
}

fn sleepy(pair: &mut TunPair, idle: u32) {
    let _ = writeln!(
        pair.alice.extra_conf,
        "OnDemand = yes\nIdleTimeout = {idle}"
    );
}

/// hub (no device) with bob and alice both dialling it.
fn hub_mesh(netns: NetNs, tmp: &TmpGuard, alice_subnet: Option<&str>) -> (TunPair, Node) {
    let mut pair = TunPair::new(netns, tmp, QUIET);
    sleepy(&mut pair, 3);
    if let Some(s) = alice_subnet {
        pair.alice.subnets.push(s.to_owned());
    }
    let mut hub = relay(tmp, "hub", 0xCE);
    hub.write_config_multi(&[&pair.alice, &pair.bob], &[]);
    hub.start();
    pair.bob.write_config_multi(&[&pair.alice, &hub], &[&hub]);
    pair.bob.start();
    pair.alice.write_config_multi(&[&pair.bob, &hub], &[&hub]);
    pair.alice.start();
    pair.netns.place_devices();
    pair.bob.wait_for_peer("hub", true, Duration::from_secs(10));
    (pair, hub)
}

/// alice talks to bob once, idles, and parks a doorbell at hub, which
/// then stands in for her subnet.
fn park_at_hub(pair: &TunPair, hub: &Node) {
    let all = [&pair.alice, &pair.bob, hub];
    wake_alice(&all);
    wait_doorbell(&pair.alice, "hub", Duration::from_secs(10), &all);
    let fallback = try_poll(Duration::from_secs(5), || {
        has_subnet(&pair.bob.ctl().dump(5), "10.42.0.1#1010", "hub").then_some(())
    });
    assert!(
        fallback.is_some(),
        "bob never routed alice via hub: {:?}\n{}",
        pair.bob.ctl().dump(5),
        logs(&all)
    );
}

/// alice has just started and never sends anything. She parks a doorbell
/// at hub right away, without waking, and hub stands in for the subnet
/// its hosts/alice grants her (nobody has gossiped it: she was never
/// active). bob's ping reaches her through it.
#[test]
fn doorbell_right_after_start() {
    let Some(netns) = enter_netns("doorbell::doorbell_right_after_start") else {
        return;
    };
    let tmp = tmp!("doorbell-start");
    let mut pair = TunPair::new(netns, &tmp, QUIET);
    sleepy(&mut pair, 3);
    // As distributed host files do: hub's copy of hosts/alice has it.
    pair.alice = pair.alice.with_host_conf("Subnet = 10.42.0.1/32\n");
    let mut hub = relay(&tmp, "hub", 0xCE);
    hub.write_config_multi(&[&pair.alice, &pair.bob], &[]);
    hub.start();
    pair.bob.write_config_multi(&[&pair.alice, &hub], &[&hub]);
    pair.bob.start();
    pair.bob.wait_for_peer("hub", true, Duration::from_secs(10));
    pair.alice.write_config_multi(&[&pair.bob, &hub], &[&hub]);
    pair.alice.start();
    pair.netns.place_devices();
    let all = [&pair.alice, &pair.bob, &hub];

    wait_doorbell(&pair.alice, "hub", Duration::from_secs(10), &all);
    let fallback = try_poll(Duration::from_secs(5), || {
        has_subnet(&pair.bob.ctl().dump(5), "10.42.0.1#1010", "hub").then_some(())
    });
    assert!(
        fallback.is_some(),
        "{:?}\n{}",
        pair.bob.ctl().dump(5),
        logs(&all)
    );
    assert!(!pair.alice.log().contains("Waking up"), "{}", logs(&all));

    let out = ping_from_bob(&["-c", "1", "-W", "10"], "10.42.0.1");
    assert!(
        out.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        logs(&all)
    );
    let alice_log = pair.alice.log();
    assert_eq!(alice_log.matches("Waking up").count(), 1, "{}", logs(&all));
    assert!(
        alice_log.contains("Waking up: woken by relay hub"),
        "{}",
        logs(&all)
    );
}

/// bob's first echo request to the sleeping alice is held at hub, wakes
/// her through the doorbell and gets its reply.
#[test]
fn doorbell_wakes_on_ping() {
    let Some(netns) = enter_netns("doorbell::doorbell_wakes_on_ping") else {
        return;
    };
    let tmp = tmp!("doorbell-wake");
    let (pair, hub) = hub_mesh(netns, &tmp, None);
    park_at_hub(&pair, &hub);

    let started = Instant::now();
    let out = ping_from_bob(&["-c", "1", "-W", "10"], "10.42.0.1");
    let all = [&pair.alice, &pair.bob, &hub];
    assert!(
        out.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        logs(&all)
    );
    eprintln!("first ping to the sleeper: {:?}", started.elapsed());
    assert!(pair.alice.has_active_peer("hub"), "{}", logs(&all));
    let alice_log = pair.alice.log();
    assert!(
        alice_log.contains("Waking up: woken by relay hub"),
        "{}",
        logs(&all)
    );
    assert!(
        hub.log()
            .contains("Waking alice: ICMP 10.42.0.2 -> 10.42.0.1 type 8"),
        "{}",
        logs(&all)
    );
    // Woken without a new handshake.
    assert_eq!(
        alice_log
            .matches("SPTPS handshake completed with hub")
            .count(),
        1,
        "{alice_log}"
    );
}

/// Multicast and the broadcast address of alice's /24 reach hub while
/// alice sleeps, and never ring.
#[test]
fn doorbell_multicast_does_not_ring() {
    let Some(netns) = enter_netns("doorbell::doorbell_multicast_does_not_ring") else {
        return;
    };
    let tmp = tmp!("doorbell-mcast");
    let (pair, hub) = hub_mesh(netns, &tmp, Some("10.43.0.0/24"));
    park_at_hub(&pair, &hub);
    let all = [&pair.alice, &pair.bob, &hub];

    run_ip_in("bobside", &["route", "add", "224.0.0.0/4", "dev", "tinc1"]);
    run_ip_in("bobside", &["route", "add", "10.43.0.0/24", "dev", "tinc1"]);
    let before = packets_in(&hub, "bob");
    let chatter = KillOnDrop(
        Command::new("ip")
            .args(["netns", "exec", "bobside", "bash", "-c"])
            .arg(
                "while :; do echo x > /dev/udp/239.255.255.250/1900; \
                 echo x > /dev/udp/224.0.0.22/9; echo x > /dev/udp/10.43.0.255/9; \
                 sleep 0.2; done",
            )
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sender"),
    );
    thread::sleep(Duration::from_secs(4));
    drop(chatter);
    let after = packets_in(&hub, "bob");
    assert!(
        after >= before + 5,
        "chatter never reached hub: {before} -> {after}"
    );
    wait_doorbell(&pair.alice, "hub", Duration::ZERO, &all);
    assert!(!hub.log().contains("Waking alice"), "{}", logs(&all));
    assert_eq!(
        pair.alice.log().matches("Waking up").count(),
        1,
        "{}",
        logs(&all)
    );
}

/// hub restarts while alice sleeps: her doorbell comes back (with
/// backoff), and bob's ping wakes her through it.
#[test]
fn doorbell_survives_relay_restart() {
    let Some(netns) = enter_netns("doorbell::doorbell_survives_relay_restart") else {
        return;
    };
    let tmp = tmp!("doorbell-restart");
    let (pair, mut hub) = hub_mesh(netns, &tmp, None);
    park_at_hub(&pair, &hub);

    let old_log = hub.stop();
    hub.start();
    let all = [&pair.alice, &pair.bob, &hub];
    let back = try_poll(Duration::from_secs(20), || {
        (hub.log().contains("Holding a doorbell for alice")
            && has_subnet(&hub.ctl().dump(5), "10.42.0.1#1010", "hub")
            && pair.bob.has_active_peer("hub"))
        .then_some(())
    });
    assert!(
        back.is_some(),
        "doorbell not back\n{}\n=== hub before ===\n{old_log}",
        logs(&all)
    );
    assert!(
        pair.alice.log().contains("Doorbell connection lost"),
        "{}",
        logs(&all)
    );
    wait_doorbell(&pair.alice, "hub", Duration::ZERO, &all);
    // The keepalive caller learns of the loss once, then all is well.
    assert_eq!(pair.alice.ctl().request(REQ_KEEPALIVE), 1, "{}", logs(&all));
    assert_eq!(pair.alice.ctl().request(REQ_KEEPALIVE), 0, "{}", logs(&all));

    let out = ping_from_bob(&["-c", "1", "-W", "10"], "10.42.0.1");
    assert!(
        out.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        logs(&all)
    );
    assert!(
        pair.alice.log().contains("woken by relay hub"),
        "{}",
        logs(&all)
    );
}

/// A network change (`tinc retry`) races for the closest doorbell again
/// and moves it to a fresh connection without waking alice; the
/// keepalive pings it.
#[test]
fn doorbell_moves_on_retry() {
    let Some(netns) = enter_netns("doorbell::doorbell_moves_on_retry") else {
        return;
    };
    let tmp = tmp!("doorbell-retry");
    let (pair, hub) = hub_mesh(netns, &tmp, None);
    park_at_hub(&pair, &hub);
    let all = [&pair.alice, &pair.bob, &hub];
    assert_eq!(pair.alice.ctl().request(REQ_KEEPALIVE), 0, "{}", logs(&all));

    let held = || hub.log().matches("Holding a doorbell for alice").count();
    let before = held();
    assert_eq!(pair.alice.ctl().request(REQ_RETRY), 0);
    let moved = try_poll(Duration::from_secs(10), || (held() > before).then_some(()));
    assert!(moved.is_some(), "{}", logs(&all));
    wait_doorbell(&pair.alice, "hub", Duration::from_secs(5), &all);
    assert!(
        hub.log().contains("No longer holding a doorbell for alice"),
        "{}",
        logs(&all)
    );
    assert_eq!(
        pair.alice.log().matches("Waking up").count(),
        1,
        "{}",
        logs(&all)
    );
    assert_eq!(pair.alice.ctl().request(REQ_KEEPALIVE), 0, "{}", logs(&all));

    let out = ping_from_bob(&["-c", "1", "-W", "10"], "10.42.0.1");
    assert!(out.status.success(), "{}", logs(&all));
}

/// hub1 is full (`TINCD_MAX_DORMANT=0`, debug builds only) and refuses
/// alice's doorbell; she parks it at hub2 instead.
#[test]
fn doorbell_full_relay_refuses() {
    let Some(netns) = enter_netns("doorbell::doorbell_full_relay_refuses") else {
        return;
    };
    let tmp = tmp!("doorbell-full");
    let mut pair = TunPair::new(netns, &tmp, QUIET);
    sleepy(&mut pair, 4);
    let mut hub1 = relay(&tmp, "hub1", 0xC1);
    let mut hub2 = relay(&tmp, "hub2", 0xC2);
    hub2.reserve_port();
    hub1.write_config_multi(&[&pair.alice, &pair.bob, &hub2], &[]);
    let mut cmd = hub1.command();
    cmd.env("TINCD_MAX_DORMANT", "0");
    hub1.start_command(cmd);
    pair.bob
        .write_config_multi(&[&pair.alice, &hub1, &hub2], &[&hub1]);
    pair.bob.start();
    pair.alice
        .write_config_multi(&[&pair.bob, &hub1, &hub2], &[&hub1, &hub2]);
    pair.alice.start();
    pair.netns.place_devices();
    pair.bob
        .wait_for_peer("hub1", true, Duration::from_secs(10));

    // hub2 is down: alice's meta connection goes to hub1.
    wake_alice(&[&pair.alice, &pair.bob, &hub1]);
    hub2.write_config_multi(&[&pair.alice, &pair.bob, &hub1], &[&pair.bob]);
    hub2.start();
    let all = [&pair.alice, &pair.bob, &hub1, &hub2];
    // Keep alice awake until she has heard of hub2.
    let seen = try_poll(Duration::from_secs(10), || {
        ping_once("10.42.0.2");
        node_status(&pair.alice.ctl().dump(3), "hub2")
            .is_some_and(|s| s & 0x10 != 0)
            .then_some(())
    });
    assert!(seen.is_some(), "alice never saw hub2\n{}", logs(&all));
    assert_eq!(conns(&pair.alice)[0].0, "hub1", "{}", logs(&all));

    wait_doorbell(&pair.alice, "hub2", Duration::from_secs(15), &all);
    // The answer to `DORMANT` may still be on its way.
    let held = try_poll(Duration::from_secs(5), || {
        pair.alice
            .log()
            .contains("hub2 holds our doorbell")
            .then_some(())
    });
    assert!(held.is_some(), "{}", logs(&all));
    assert!(
        pair.alice
            .log()
            .contains("hub1 refused to hold our doorbell"),
        "{}",
        logs(&all)
    );

    let out = ping_from_bob(&["-c", "1", "-W", "10"], "10.42.0.1");
    assert!(out.status.success(), "{}", logs(&all));
    assert!(
        pair.alice.log().contains("woken by relay hub2"),
        "{}",
        logs(&all)
    );
}

fn c_tincd() -> PathBuf {
    PathBuf::from(env::var_os("TINC_C_TINCD").expect("TINC_C_TINCD"))
}

/// SKIP unless `TINC_C_TINCD` names a C tincd (no doorbell bit).
fn enter_with_c(test_name: &str) -> Option<NetNs> {
    if env::var_os("BWRAP_INNER").is_none() && env::var_os("TINC_C_TINCD").is_none() {
        eprintln!("SKIP {test_name}: TINC_C_TINCD not set (nix develop sets it)");
        return None;
    }
    enter_bwrap(test_name).then(|| NetNs::setup(false))
}

/// alice's meta connection is to `old`, a C tincd without the doorbell
/// bit. She does not ask it; she dials hub, which the graph shows capable.
#[test]
fn doorbell_skips_old_relay() {
    let Some(netns) = enter_with_c("doorbell::doorbell_skips_old_relay") else {
        return;
    };
    let tmp = tmp!("doorbell-old");
    let mut pair = TunPair::new(netns, &tmp, QUIET);
    sleepy(&mut pair, 4);
    let mut old = relay(&tmp, "old", 0xC0).c_tincd(c_tincd());
    let mut hub = relay(&tmp, "hub", 0xCE);
    hub.reserve_port();
    old.write_config_multi(&[&pair.alice, &pair.bob, &hub], &[]);
    old.start();
    pair.bob
        .write_config_multi(&[&pair.alice, &old, &hub], &[&old]);
    pair.bob.start();
    pair.alice
        .write_config_multi(&[&pair.bob, &old, &hub], &[&old, &hub]);
    pair.alice.start();
    pair.netns.place_devices();
    pair.bob.wait_for_peer("old", true, Duration::from_secs(10));

    // hub is down: alice's meta connection goes to old.
    wake_alice(&[&pair.alice, &pair.bob, &old]);
    hub.write_config_multi(&[&pair.alice, &pair.bob, &old], &[&pair.bob]);
    hub.start();
    let all = [&pair.alice, &pair.bob, &old, &hub];
    let seen = try_poll(Duration::from_secs(10), || {
        ping_once("10.42.0.2");
        node_status(&pair.alice.ctl().dump(3), "hub")
            .is_some_and(|s| s & 0x10 != 0)
            .then_some(())
    });
    assert!(seen.is_some(), "alice never saw hub\n{}", logs(&all));
    assert_eq!(conns(&pair.alice)[0].0, "old", "{}", logs(&all));

    wait_doorbell(&pair.alice, "hub", Duration::from_secs(15), &all);
    assert!(!pair.alice.log().contains("Asking old"), "{}", logs(&all));
    assert!(!old.log().contains("Unknown request"), "{}", logs(&all));

    let out = ping_from_bob(&["-c", "1", "-W", "10"], "10.42.0.1");
    assert!(out.status.success(), "{}", logs(&all));
}

/// bob reaches hub only through `old` (C): hub's stand-in subnet crosses
/// old, and so do bob's packets that ring alice's doorbell.
#[test]
fn doorbell_through_old_node() {
    let Some(netns) = enter_with_c("doorbell::doorbell_through_old_node") else {
        return;
    };
    let tmp = tmp!("doorbell-mixed");
    let mut pair = TunPair::new(netns, &tmp, QUIET);
    sleepy(&mut pair, 3);
    let mut old = relay(&tmp, "old", 0xC0).c_tincd(c_tincd());
    let mut hub = relay(&tmp, "hub", 0xCE);
    hub.write_config_multi(&[&pair.alice, &pair.bob, &old], &[]);
    hub.start();
    old.write_config_multi(&[&pair.alice, &pair.bob, &hub], &[&hub]);
    old.start();
    pair.bob
        .write_config_multi(&[&pair.alice, &old, &hub], &[&old]);
    pair.bob.start();
    pair.alice
        .write_config_multi(&[&pair.bob, &old, &hub], &[&hub]);
    pair.alice.start();
    pair.netns.place_devices();
    let all = [&pair.alice, &pair.bob, &old, &hub];
    wait_reachable(&pair.bob, "hub", &all);

    // old relays nothing to alice before it has her key, so bob's first
    // reply may be lost (C behaviour, not the doorbell's).
    let out = ping(&["-c", "4", "-i", "0.5", "-W", "3"], "10.42.0.2");
    assert!(ping_received(&out) >= 1, "{}", logs(&all));
    wait_doorbell(&pair.alice, "hub", Duration::from_secs(10), &all);
    let fallback = try_poll(Duration::from_secs(5), || {
        has_subnet(&pair.bob.ctl().dump(5), "10.42.0.1#1010", "hub").then_some(())
    });
    assert!(fallback.is_some(), "{}", logs(&all));

    // bob has no key for hub yet and may drop the first request.
    let out = ping_from_bob(&["-c", "5", "-i", "1", "-W", "10"], "10.42.0.1");
    assert!(
        ping_received(&out) >= 1,
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        logs(&all)
    );
    assert!(
        pair.alice.log().contains("woken by relay hub"),
        "{}",
        logs(&all)
    );
}
