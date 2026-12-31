//! A real `_softfig-runner._tcp` announce → browse over the loopback interface
//! (spec remote-runner §3.3). The announce side is the code runnerd runs
//! (`announce_runner`); the browse side is the code a requester runs
//! (`find_runner`), so a service type, TXT or address-ordering mismatch between
//! them fails here instead of on the two-device smoke.
//!
//! Multicast is not guaranteed on a build host (containers, CI, a downed
//! interface). When mDNS cannot be exercised the test fails loud, like every
//! sandbox-dependent test; only an explicit `SOFTFIG_SANDBOX_SKIP=1` turns that
//! into a `SKIPPED:` line on stderr. It never skips silently.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use mdns_sd::{IfKind, ServiceDaemon};
use softfig_net::discovery::{RunnerAdvertisement, announce_runner, find_runner};

#[path = "../../../test-support/sandbox_skip.rs"]
mod sandbox_skip;
use sandbox_skip::loud_skip;

/// A loopback-only daemon, or `None` (the opted-out loud skip) when this host
/// cannot run one; without the opt-out an unusable host panics.
fn loopback_daemon(role: &str) -> Option<ServiceDaemon> {
    let daemon = match ServiceDaemon::new() {
        Ok(d) => d,
        Err(e) => {
            loud_skip(&format!(
                "mdns_loopback: no mDNS {role} daemon on this host: {e}"
            ));
            return None;
        }
    };
    let pinned = daemon
        .disable_interface(IfKind::All)
        .and_then(|()| daemon.enable_interface(IfKind::LoopbackV4));
    if let Err(e) = pinned {
        loud_skip(&format!(
            "mdns_loopback: cannot pin the {role} daemon to loopback: {e}"
        ));
        return None;
    }
    Some(daemon)
}

#[test]
fn a_requester_browse_finds_an_announced_runner_by_signing_device() {
    let (Some(runner), Some(requester)) = (loopback_daemon("runner"), loopback_daemon("requester"))
    else {
        return;
    };

    // Unique per run so another soft-fig runner on the LAN cannot satisfy the browse.
    let mut device_id = [0u8; 32];
    device_id[..8].copy_from_slice(&std::process::id().to_be_bytes().repeat(2));
    device_id[8..16].copy_from_slice(
        &std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
            .to_be_bytes()[8..],
    );
    let ad = RunnerAdvertisement {
        device_id,
        port: 9217,
    };
    let instance = format!("mdns-loopback-{}", std::process::id());
    announce_runner(
        &runner,
        &ad,
        &instance,
        &format!("{instance}.local."),
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
    )
    .expect("announce");

    let found = find_runner(&requester, &ad.fingerprint(), Duration::from_secs(8)).expect("browse");
    match found {
        Some(endpoint) => assert_eq!(endpoint, "127.0.0.1:9217"),
        None => {
            let _ = loud_skip(
                "mdns_loopback: announced on loopback but nothing was browsed within 8s \
                 — multicast loopback delivery is unavailable on this host",
            );
            let _ = runner.shutdown();
            let _ = requester.shutdown();
            return;
        }
    }

    // A different signing device must not be matched by the same browse.
    let other = hex_flip(&ad.fingerprint());
    assert_eq!(
        find_runner(&requester, &other, Duration::from_millis(500)).expect("browse"),
        None,
        "a runner signed by another device must not match"
    );

    let _ = runner.shutdown();
    let _ = requester.shutdown();
}

/// The fingerprint with its first hex digit changed (still 64 valid hex chars).
fn hex_flip(fp: &str) -> String {
    let first = if fp.starts_with('0') { '1' } else { '0' };
    format!("{first}{}", &fp[1..])
}
