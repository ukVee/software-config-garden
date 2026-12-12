//! One iteration of the terminal run loop, lifted out of `main.rs` so its
//! order can be tested without a terminal.
//!
//! The binary owns the terminal and the crossterm event source and hands both
//! in as closures: `draw` paints a frame, `next_event` waits (up to the poll
//! interval) for one input event. The order of the steps below is what makes
//! the [`RedrawGate`] work, so the tests at the bottom pin it: drain, poll the
//! fleet, draw if dirty, then block on input.

use std::time::{Duration, Instant};

use anyhow::Result;
use crossterm::event::{Event, KeyEventKind};

use crate::app::App;
use crate::ipc::IpcClient;
use crate::redraw::RedrawGate;

/// How often the live fleet header is repolled while the Growlight tab is the
/// active view (spec: ~1–2 s). Off-tab the poll is skipped entirely, so
/// growlightd is never hammered from another tab.
pub const FLEET_POLL_INTERVAL: Duration = Duration::from_millis(1500);

/// How long one iteration waits for input before looping back to the drains.
/// It is how IPC replies (an mpsc channel crossterm can't wait on) are noticed.
pub const INPUT_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// The loop's own state: the redraw gate and the fleet-poll clock.
#[derive(Debug, Default)]
pub struct EventLoop {
    /// Draw only when something visible can have changed (report 093): the
    /// unconditional per-iteration `draw` was ~8 % of a core while idle.
    gate: RedrawGate,
    /// `None` whenever we're off the Growlight tab, so re-entering it polls the
    /// fleet header immediately instead of waiting out the interval.
    last_fleet_poll: Option<Instant>,
}

impl EventLoop {
    pub fn new() -> Self {
        Self::default()
    }

    /// Run one iteration. Returns `Ok(false)` once the app asked to quit.
    ///
    /// `next_event` is the only call that may block; it returns `None` when the
    /// poll interval passes with no input.
    pub fn step(
        &mut self,
        app: &mut App,
        ipc: &mut IpcClient,
        growlightd: &mut IpcClient,
        mut draw: impl FnMut(&mut App) -> Result<()>,
        next_event: impl FnOnce() -> Result<Option<Event>>,
    ) -> Result<bool> {
        let replies = ipc.drain();
        self.gate.on_replies(replies.len());
        for reply in replies {
            app.apply_reply(reply, ipc);
        }
        // The growlightd channel only ever carries `FleetStatus` replies; route
        // them through the same sink (the keeperd `ipc` is unused by that arm).
        // An unreachable socket comes back as an `Err` and soft-fails there.
        let fleet_replies = growlightd.drain();
        self.gate.on_replies(fleet_replies.len());
        for reply in fleet_replies {
            app.apply_reply(reply, ipc);
        }
        self.poll_fleet(app, growlightd);

        // Paint after everything above has had its say and right before the one
        // call that blocks, so a reply drained this iteration doesn't wait out the
        // poll for pixels. `take` consumes the flag: one draw per change, and an
        // idle iteration still draws nothing. An event handled below marks the
        // gate and is painted at this point of the next iteration, with only
        // the non-blocking drains in between.
        if self.gate.take() {
            draw(app)?;
        }

        // The 100 ms poll stays: it is how IPC replies are noticed. It is
        // cheap; the draw above is not.
        if let Some(ev) = next_event()? {
            self.gate.on_event(&ev);
            match ev {
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    app.handle_key(key, ipc);
                }
                Event::Mouse(me) => app.handle_mouse(me, ipc),
                _ => {}
            }
        }

        Ok(!app.should_quit)
    }

    /// The growlightd polls. `tui-split-subscribe` retires this: frames replace
    /// the poll, so everything fleet-shaped is kept in here.
    fn poll_fleet(&mut self, app: &mut App, growlightd: &mut IpcClient) {
        // Poll the live fleet header on a ~1.5 s cadence, but only while the
        // Growlight tab is the active, enabled view (mirrors the view-gated
        // loads) — and immediately on entry so the header isn't blank for a tick.
        if app.should_poll_fleet() {
            let due = self
                .last_fleet_poll
                .is_none_or(|t| t.elapsed() >= FLEET_POLL_INTERVAL);
            if due {
                app.poll_fleet_status(growlightd);
                // The live runtime baton rides the same growlightd channel + cadence
                // (slice 004); both soft-fail independently in `apply_reply`.
                app.poll_runtime_baton(growlightd);
                self.last_fleet_poll = Some(Instant::now());
            }
        } else {
            self.last_fleet_poll = None;
        }

        // The queue-v2 two-lane snapshot (slice 007) is a heavier garden read
        // than the status poll, so it is one-shot: fired when marked stale (tab
        // entry / refresh / a confirmed action), then the run loop clears the
        // mark. It rides the same growlightd channel as the fleet/baton poll.
        if app.should_poll_queue_v2() {
            app.poll_queue_v2(growlightd);
            app.growlight_v2_stale = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{Reply, Tag};
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use std::sync::mpsc::Sender;

    /// An `App` and both clients, plus the senders that play the two daemons.
    struct Harness {
        app: App,
        ipc: IpcClient,
        growlightd: IpcClient,
        keeperd: Sender<Reply>,
        fleet: Sender<Reply>,
        event_loop: EventLoop,
        /// What the loop did, in order: `"draw"` and `"poll"`.
        log: Vec<&'static str>,
    }

    impl Harness {
        fn new() -> Self {
            let (ipc, keeperd) = IpcClient::detached();
            let (growlightd, fleet) = IpcClient::detached();
            Self {
                app: App::new(),
                ipc,
                growlightd,
                keeperd,
                fleet,
                event_loop: EventLoop::new(),
                log: Vec::new(),
            }
        }

        /// One iteration whose input poll times out.
        fn step(&mut self) {
            self.step_with(None);
        }

        fn step_with(&mut self, ev: Option<Event>) {
            let log = &mut self.log;
            let log = std::cell::RefCell::new(log);
            self.event_loop
                .step(
                    &mut self.app,
                    &mut self.ipc,
                    &mut self.growlightd,
                    |_| {
                        log.borrow_mut().push("draw");
                        Ok(())
                    },
                    || {
                        log.borrow_mut().push("poll");
                        Ok(ev)
                    },
                )
                .unwrap();
        }

        fn draws(&self) -> usize {
            self.log.iter().filter(|l| **l == "draw").count()
        }

        fn reply(tag: Tag) -> Reply {
            Reply {
                id: 1,
                tag,
                result: Err((softfig_protocol_keeperd::ErrorKind::Io, "scripted".into())),
            }
        }
    }

    fn press(c: char) -> Event {
        Event::Key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE))
    }

    #[test]
    fn the_first_iteration_draws() {
        let mut h = Harness::new();
        h.step();
        assert_eq!(
            h.draws(),
            1,
            "the gate starts dirty, so frame one is painted"
        );
    }

    /// The revert check for report 093: with no input, no replies and no mark,
    /// the loop must idle without drawing.
    #[test]
    fn an_idle_iteration_draws_nothing() {
        let mut h = Harness::new();
        h.step();
        let after_first = h.draws();
        for _ in 0..50 {
            h.step();
        }
        assert_eq!(h.draws(), after_first, "idle iterations must not redraw");
        assert_eq!(h.log.iter().filter(|l| **l == "poll").count(), 51);
    }

    /// Fails if `gate.on_replies(len)` is dropped from the keeperd drain.
    #[test]
    fn a_keeperd_reply_is_painted_in_the_iteration_that_drained_it() {
        let mut h = Harness::new();
        h.step();
        h.log.clear();
        h.keeperd.send(Harness::reply(Tag::Status)).unwrap();
        h.step();
        assert_eq!(
            h.log,
            ["draw", "poll"],
            "painted before the loop blocks again"
        );
        h.step();
        assert_eq!(h.draws(), 1, "and the next idle iteration draws nothing");
    }

    /// Fails if `gate.on_replies(len)` is dropped from the growlightd drain.
    #[test]
    fn a_growlightd_reply_is_painted_in_the_iteration_that_drained_it() {
        let mut h = Harness::new();
        h.step();
        h.log.clear();
        h.fleet.send(Harness::reply(Tag::FleetStatus)).unwrap();
        h.step();
        assert_eq!(
            h.log,
            ["draw", "poll"],
            "painted before the loop blocks again"
        );
        h.step();
        assert_eq!(h.draws(), 1, "and the next idle iteration draws nothing");
    }

    /// The pre-blocking draw point: every draw precedes the poll of its own
    /// iteration. Fails if the draw moves to the tail of the iteration.
    #[test]
    fn the_draw_comes_before_the_blocking_poll() {
        let mut h = Harness::new();
        h.step();
        assert_eq!(h.log, ["draw", "poll"]);
    }

    /// Input must not lose a frame against the old head-of-loop draw: a key
    /// handled at the bottom of one iteration is painted at the pre-poll point of
    /// the next, before that iteration blocks.
    #[test]
    fn a_key_press_is_painted_before_the_next_poll() {
        let mut h = Harness::new();
        h.step();
        h.log.clear();
        h.step_with(Some(press('j')));
        assert_eq!(h.log, ["poll"], "handled after the poll, not yet painted");
        h.step();
        assert_eq!(h.log, ["poll", "draw", "poll"]);
        h.step();
        assert_eq!(h.draws(), 1, "one draw per change");
    }

    #[test]
    fn step_reports_quit() {
        let mut h = Harness::new();
        h.app.should_quit = true;
        let mut keep_going = true;
        let (a, i, g) = (&mut h.app, &mut h.ipc, &mut h.growlightd);
        keep_going &= h.event_loop.step(a, i, g, |_| Ok(()), || Ok(None)).unwrap();
        assert!(!keep_going);
    }
}
