//! The TUI's growlightd `subscribe` stream (tui-split-subscribe slice 003).
//!
//! The fleet header, the runtime baton and live bus frames come from
//! growlightd's event stream instead of a 1.5 s `status`/`baton` poll. A worker
//! thread runs the reconnecting [`run_subscribe`] driver and forwards each
//! [`ClientEvent`] over an mpsc channel. The UI thread only ever calls the
//! non-blocking [`FleetStream::drain`]; it never touches the socket.
//!
//! Lifetime follows the Growlight tab (D7): the event loop starts a stream when
//! the tab becomes active and drops it when the tab is left. `Drop` cancels the
//! subscription through the client crate's [`Canceller`] (which shuts the held
//! socket down so a blocked read returns, and wakes the backoff sleep) and
//! joins the worker.

use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::JoinHandle;

use softfig_growlightd_client::{
    CancellableSleeper, Canceller, ClientEvent, ReconnectPolicy, UnixConnector, run_subscribe,
};

/// A live (or detached test-double) growlightd subscription.
pub struct FleetStream {
    rx: Receiver<ClientEvent>,
    canceller: Option<Canceller>,
    worker: Option<JoinHandle<()>>,
}

impl FleetStream {
    /// Subscribe to growlightd at `socket` on a `softfig-tui-fleet` thread.
    /// Returns at once: an absent daemon shows up later as a `Reconnecting`
    /// event, never as a blocked caller. Retries forever with the default
    /// 200 ms → 5 s backoff until the stream is dropped.
    pub fn start(socket: impl Into<PathBuf>) -> Self {
        let (tx, rx) = mpsc::channel();
        let mut connector = UnixConnector::new(socket);
        let canceller = connector.canceller();
        let worker_canceller = canceller.clone();
        let worker = std::thread::Builder::new()
            .name("softfig-tui-fleet".into())
            .spawn(move || {
                let mut sleeper = CancellableSleeper::new(worker_canceller.clone());
                let stop = || worker_canceller.is_cancelled();
                let mut sink = |ev: ClientEvent| {
                    // The receiver is gone only when the stream is being
                    // dropped, which cancels us anyway.
                    let _ = tx.send(ev);
                };
                run_subscribe(
                    &mut connector,
                    ReconnectPolicy::default(),
                    &mut sleeper,
                    &stop,
                    &mut sink,
                );
            })
            .ok();
        Self {
            rx,
            canceller: Some(canceller),
            worker,
        }
    }

    /// A stream with no worker and no socket: the returned sender plays
    /// growlightd. Mirrors [`crate::ipc::IpcClient::detached`].
    pub fn detached() -> (Self, Sender<ClientEvent>) {
        let (tx, rx) = mpsc::channel();
        (
            Self {
                rx,
                canceller: None,
                worker: None,
            },
            tx,
        )
    }

    /// Every event received since the last drain, in order. Never blocks.
    pub fn drain(&self) -> Vec<ClientEvent> {
        self.rx.try_iter().collect()
    }
}

impl Drop for FleetStream {
    fn drop(&mut self) {
        if let Some(c) = &self.canceller {
            c.cancel();
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use softfig_protocol_growlightd::growlightd::{Event, FleetStatusReply};
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::time::{Duration, Instant};

    fn status(state: &str) -> Event {
        let reply: FleetStatusReply = serde_json::from_value(serde_json::json!({
            "state": state,
            "garden_root": "/g",
            "protocol_version": 1,
            "policy": {
                "max_concurrent_agents": 2, "ctx_roll_pct": 50, "ctx_handoff_pct": 60,
                "session_5h_halt_pct": 85, "session_7d_halt_pct": 90
            }
        }))
        .unwrap();
        Event::FleetStatus {
            status: Box::new(reply),
        }
    }

    /// Accept one subscriber, read its request line, write `frame`. The
    /// caller closes the returned connection.
    fn serve_once(listener: &UnixListener, frame: &Event) -> UnixStream {
        let (mut conn, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(conn.try_clone().unwrap())
            .read_line(&mut line)
            .unwrap();
        let mut out = serde_json::to_string(frame).unwrap();
        out.push('\n');
        conn.write_all(out.as_bytes()).unwrap();
        conn
    }

    /// Drain until `pred` holds over everything collected, or 10 s pass.
    fn collect_until(s: &FleetStream, pred: impl Fn(&[ClientEvent]) -> bool) -> Vec<ClientEvent> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut got = Vec::new();
        while Instant::now() < deadline {
            got.extend(s.drain());
            if pred(&got) {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        got
    }

    #[test]
    fn a_daemon_restart_reconnects_and_delivers_the_new_snapshot() {
        let dir = std::env::temp_dir().join(format!("softfig-tui-fs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("g.sock");
        let _ = std::fs::remove_file(&sock);
        let (a, b) = (status("a"), status("b"));

        let listener = UnixListener::bind(&sock).unwrap();
        let stream = FleetStream::start(&sock);
        let conn = serve_once(&listener, &a);
        // The daemon "restarts": the socket goes away, then the connection
        // closes (so the re-dial can't reach the old listener), then it is back.
        drop(listener);
        std::fs::remove_file(&sock).unwrap();
        drop(conn);
        let listener = UnixListener::bind(&sock).unwrap();
        let _conn = serve_once(&listener, &b);

        let want_b = ClientEvent::Event(b.clone());
        let got = collect_until(&stream, |g| g.contains(&want_b));
        drop(stream);
        let _ = std::fs::remove_dir_all(&dir);

        // Reconnect attempts may repeat while the socket is gone, so compare
        // the shape with the retries folded.
        let mut shape: Vec<&str> = Vec::new();
        for ev in &got {
            let tag = match ev {
                ClientEvent::Connected => "connected",
                ClientEvent::Event(e) if *e == a => "A",
                ClientEvent::Event(e) if *e == b => "B",
                ClientEvent::Disconnected | ClientEvent::Reconnecting { .. } => "down",
                other => panic!("unexpected {other:?}"),
            };
            if shape.last() != Some(&tag) {
                shape.push(tag);
            }
        }
        assert_eq!(shape, ["connected", "A", "down", "connected", "B"]);
    }

    #[test]
    fn growlightd_absent_never_blocks_drain() {
        let t = Instant::now();
        let s = FleetStream::start("/nonexistent/softfig-tui-test/growlightd.sock");
        let _ = s.drain();
        assert!(
            t.elapsed() < Duration::from_millis(200),
            "start + drain must not block"
        );
        let got = collect_until(&s, |g| !g.is_empty());
        assert!(
            matches!(got.first(), Some(ClientEvent::Reconnecting { .. })),
            "a missing daemon reads as Reconnecting: {got:?}"
        );
    }

    #[test]
    fn dropping_the_stream_joins_its_thread_within_a_second() {
        // Absent daemon: the worker is parked in a backoff sleep.
        let s = FleetStream::start("/nonexistent/softfig-tui-test/growlightd.sock");
        std::thread::sleep(Duration::from_millis(50));
        let t = Instant::now();
        drop(s);
        assert!(
            t.elapsed() < Duration::from_secs(1),
            "backoff sleep is cancellable"
        );

        // Live but quiet daemon: the worker is parked in a blocking read.
        let dir = std::env::temp_dir().join(format!("softfig-tui-fsq-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("g.sock");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();
        let s = FleetStream::start(&sock);
        let (_conn, _) = listener.accept().unwrap();
        collect_until(&s, |g| g.contains(&ClientEvent::Connected));
        let t = Instant::now();
        drop(s);
        assert!(
            t.elapsed() < Duration::from_secs(1),
            "a blocked read is cancellable"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
