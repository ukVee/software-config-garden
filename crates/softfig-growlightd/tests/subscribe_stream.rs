//! Integration: boot growlightd on a real Unix socket, open a `subscribe`
//! stream, push events through the hub (standing in for the future agent
//! backend), and read them back as newline-framed `Event` frames. Proves the
//! first multi-frame verb works end to end and that fan-out reaches independent
//! socket connections.
//!
//! No keeperd and no agents are involved — the garden root is injected directly
//! and events are published via the daemon's hub, exactly the seam the slice-004
//! e2e test swaps a fake agent backend into.
//!
//! Every stream opens with a `FleetStatus` + `Baton` snapshot
//! (tui-split-subscribe D3), so the tests read it before the live events.

use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use softfig_growlightd::fleet::FleetConfig;
use softfig_growlightd::{Daemon, GrowlightdConfig, spawn_state_feed};
use softfig_ipc::Request;
use softfig_ipc::connect;
use softfig_ipc::growlightd::{
    AgentDeltaKind, BatonReply, Event, FleetStatusReply, PausedReply, ScheduleSummary, op,
};

/// Boot with the runtime baton read from `<garden>/../runtime`, never the
/// environment's real one.
fn boot(socket: PathBuf, garden: PathBuf) -> softfig_growlightd::DaemonHandle {
    let runtime = garden.with_file_name("runtime");
    Daemon::new(GrowlightdConfig::new(socket, garden).with_runtime_dir(runtime))
        .start()
        .expect("daemon boots")
}

fn read_event(reader: &mut BufReader<UnixStream>) -> Event {
    let mut line = String::new();
    let n = reader.read_line(&mut line).expect("read event frame");
    assert!(n > 0, "stream closed early");
    serde_json::from_str(line.trim_end()).expect("decode Event frame")
}

/// The two frames every subscription opens with.
fn read_snapshot(reader: &mut BufReader<UnixStream>) -> (FleetStatusReply, BatonReply) {
    match (read_event(reader), read_event(reader)) {
        (Event::FleetStatus { status }, Event::Baton { baton }) => (*status, baton),
        other => panic!("expected status then baton, got {other:?}"),
    }
}

fn call_ok<T: serde::de::DeserializeOwned>(socket: &std::path::Path, op: &str) -> T {
    let mut stream = connect(socket).expect("client connects");
    let resp = softfig_ipc::call(&mut stream, &Request::new(op, serde_json::json!({})))
        .expect("verb round-trip");
    serde_json::from_value(resp.into_result().expect("verb ok")).expect("reply decodes")
}

fn send_subscribe(stream: &mut std::os::unix::net::UnixStream) {
    let mut bytes =
        serde_json::to_vec(&Request::new(op::SUBSCRIBE, serde_json::Value::Null)).unwrap();
    bytes.push(b'\n');
    stream.write_all(&bytes).unwrap();
    stream.flush().unwrap();
}

fn wait_until(mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("condition not met within timeout");
}

#[test]
fn subscribe_streams_events_over_the_socket() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("growlightd.sock");
    let handle = boot(socket.clone(), dir.path().join("garden"));

    let mut stream = connect(&socket).expect("client connects");
    send_subscribe(&mut stream);

    // Wait for the server side to register the subscription before publishing —
    // otherwise the events would race ahead of the subscriber and be dropped.
    wait_until(|| handle.daemon.hub.subscriber_count() >= 1);

    let events = vec![
        Event::agent_delta("loop-1", AgentDeltaKind::Assistant, "hello"),
        Event::agent_delta("loop-1", AgentDeltaKind::Thinking, "let me think"),
        Event::agent_delta("loop-1", AgentDeltaKind::ToolCall, "edit(server.rs)"),
    ];
    for e in &events {
        handle.daemon.hub.publish(e.clone());
    }

    // Read them back as newline-framed Event JSON, in order, after the snapshot.
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    read_snapshot(&mut reader);
    for expected in &events {
        assert_eq!(&read_event(&mut reader), expected);
    }

    handle.shutdown();
    handle.join().expect("accept loop exits cleanly");
}

#[test]
fn two_subscribers_both_receive_over_the_socket() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("growlightd.sock");
    let handle = boot(socket.clone(), dir.path().join("garden"));

    let mut s1 = connect(&socket).unwrap();
    let mut s2 = connect(&socket).unwrap();
    send_subscribe(&mut s1);
    send_subscribe(&mut s2);
    wait_until(|| handle.daemon.hub.subscriber_count() >= 2);

    let event = Event::agent_delta("loop-1", AgentDeltaKind::Assistant, "broadcast");
    handle.daemon.hub.publish(event.clone());

    for s in [&s1, &s2] {
        let mut reader = BufReader::new(s.try_clone().unwrap());
        read_snapshot(&mut reader);
        assert_eq!(
            read_event(&mut reader),
            event,
            "every socket subscriber gets the event"
        );
    }

    handle.shutdown();
    handle.join().unwrap();
}

#[test]
fn a_subscribe_stream_ends_when_the_daemon_stops() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("growlightd.sock");
    let handle = boot(socket.clone(), dir.path().join("garden"));

    let mut stream = connect(&socket).unwrap();
    send_subscribe(&mut stream);
    wait_until(|| handle.daemon.hub.subscriber_count() >= 1);

    // No events ever flow; shutting the daemon down must end the stream (client
    // sees EOF) rather than hang.
    handle.shutdown();
    handle.join().expect("accept loop exits cleanly");

    let mut reader = BufReader::new(stream.try_clone().unwrap());
    read_snapshot(&mut reader);
    let mut line = String::new();
    let n = reader.read_line(&mut line).expect("read after shutdown");
    assert_eq!(n, 0, "the stream closes (EOF) once the daemon stops");
}

#[test]
fn a_new_subscriber_gets_status_then_baton_first() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("growlightd.sock");
    let garden = dir.path().join("garden");
    std::fs::create_dir_all(dir.path().join("runtime")).unwrap();
    std::fs::write(dir.path().join("runtime/baton.md"), "# NEXT ACTION\ngo\n").unwrap();
    let handle = boot(socket.clone(), garden.clone());

    let mut stream = connect(&socket).unwrap();
    send_subscribe(&mut stream);
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let (status, baton) = read_snapshot(&mut reader);
    // The snapshot is what `status` and `baton` would answer.
    assert_eq!(status, call_ok::<FleetStatusReply>(&socket, op::STATUS));
    assert_eq!(status.garden_root, garden.display().to_string());
    assert_eq!(baton, call_ok::<BatonReply>(&socket, op::BATON));
    assert_eq!(
        (baton.agent, baton.text.as_str()),
        (None, "# NEXT ACTION\ngo\n")
    );

    // Live events follow the snapshot.
    wait_until(|| handle.daemon.hub.subscriber_count() >= 1);
    let delta = Event::agent_delta("loop-1", AgentDeltaKind::Assistant, "after");
    handle.daemon.hub.publish(delta.clone());
    assert_eq!(read_event(&mut reader), delta);

    handle.shutdown();
    handle.join().unwrap();
}

#[test]
fn a_subscriber_attaching_mid_run_gets_the_current_state_first() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("growlightd.sock");
    let handle = boot(socket.clone(), dir.path().join("garden"));

    let mut early = connect(&socket).unwrap();
    send_subscribe(&mut early);
    let mut early = BufReader::new(early);
    let (status, baton) = read_snapshot(&mut early);
    assert!(!status.paused);
    assert_eq!(baton.text, "", "no runtime baton yet");

    // The run moves on: events flow, the fleet is paused, a baton is written.
    wait_until(|| handle.daemon.hub.subscriber_count() >= 1);
    let delta = Event::agent_delta("loop-1", AgentDeltaKind::ToolCall, "edit(x)");
    handle.daemon.hub.publish(delta.clone());
    assert_eq!(read_event(&mut early), delta);
    assert!(call_ok::<PausedReply>(&socket, op::PAUSE).paused);
    std::fs::create_dir_all(dir.path().join("runtime")).unwrap();
    std::fs::write(
        dir.path().join("runtime/baton.md"),
        "# NEXT ACTION\nlater\n",
    )
    .unwrap();

    // A late subscriber starts from now, not from an empty header.
    let mut late = connect(&socket).unwrap();
    send_subscribe(&mut late);
    let (status, baton) = read_snapshot(&mut BufReader::new(late));
    assert!(status.paused, "the snapshot carries the pause");
    assert_eq!(baton.text, "# NEXT ACTION\nlater\n");

    handle.shutdown();
    handle.join().unwrap();
}

#[test]
fn an_idle_armed_daemon_publishes_no_status_frame() {
    // tui-split-subscribe R1: a quiet fleet must not stream. The drive loop's
    // own re-store of the schedule block is pinned by the unit tests
    // `an_idle_status_block_does_not_move_between_edges` and
    // `an_idle_projection_does_not_move_with_the_clock`.
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("growlightd.sock");
    let handle = boot(socket.clone(), dir.path().join("garden"));
    let mut fleet = FleetConfig::disabled();
    fleet.enabled = true;
    handle.daemon.set_fleet_config(fleet);
    handle.daemon.record_schedule_summary(Some(ScheduleSummary {
        open: true,
        current_windows: vec!["23:00-07:00".into()],
        zone: "UTC".into(),
        ..Default::default()
    }));

    // Two `status` reads of a quiet daemon compare equal.
    let first = call_ok::<FleetStatusReply>(&socket, op::STATUS);
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(first, call_ok::<FleetStatusReply>(&socket, op::STATUS));

    let mut stream = connect(&socket).unwrap();
    send_subscribe(&mut stream);
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let (status, _) = read_snapshot(&mut reader);
    assert_eq!(status, first);

    // Start the feed once the subscriber is in, so its one baseline frame (it
    // has nothing to compare with yet) is deterministic. Then: silence.
    wait_until(|| handle.daemon.hub.subscriber_count() >= 1);
    let feed = spawn_state_feed(handle.daemon.clone(), Duration::from_millis(10)).unwrap();
    match read_event(&mut reader) {
        Event::FleetStatus { status } => assert_eq!(*status, first),
        other => panic!("expected the baseline status frame, got {other:?}"),
    }
    stream
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let mut line = String::new();
    let err = reader
        .read_line(&mut line)
        .expect_err("no frame from a quiet fleet");
    let quiet = matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut);
    assert!(quiet, "{err:?}; read {line:?}");

    handle.shutdown();
    let _ = feed.join();
    handle.join().unwrap();
}
