//! One iteration of the terminal run loop, lifted out of `main.rs` so its
//! order can be tested without a terminal.
//!
//! The binary owns the terminal and the crossterm event source and hands both
//! in as closures: `draw` paints a frame, `next_event` waits (up to the poll
//! interval) for one input event. The order of the steps below is what makes
//! the [`RedrawGate`] work, so the tests at the bottom pin it: drain, poll the
//! fleet, draw if dirty, then block on input.

use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};
use crossterm::event::{Event, KeyEventKind};

use crate::app::App;
use crate::fleet_stream::FleetStream;
use crate::ipc::IpcClient;
use crate::redraw::RedrawGate;
use crate::stage::front::StageFront;
use softfig_growlightd_client::ClientEvent;

/// How long one iteration waits for input. It is also how often the reply
/// channels and the fleet stream are drained, so it bounds the time from a
/// stream frame to its pixels at 100 ms.
pub const INPUT_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Starts the growlightd subscription when the Growlight tab becomes active.
/// Production dials the socket; tests hand back a detached stream.
type StreamFactory = Box<dyn FnMut() -> FleetStream>;

/// Which front the binary runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FrontKind {
    /// The tab UI, kept while the stage lacks Browse, History and the editor.
    Classic,
    #[default]
    Stage,
}

impl FrontKind {
    /// The word `--front` and the preferences file use.
    pub fn name(self) -> &'static str {
        match self {
            Self::Classic => "classic",
            Self::Stage => "stage",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        [Self::Classic, Self::Stage]
            .into_iter()
            .find(|k| k.name() == name)
    }
}

/// What the command line says about the front.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FrontArgs {
    /// `--front stage|classic`, for this run.
    pub front: Option<FrontKind>,
    /// `--remember`: also save it as the front to start from now on.
    pub remember: bool,
}

impl FrontArgs {
    /// Read `--front stage|classic` (or `--front=…`) and `--remember` from the
    /// arguments after the program name. The last `--front` wins.
    pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Self> {
        let mut out = Self::default();
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            if arg == "--remember" {
                out.remember = true;
                continue;
            }
            let value = match arg.strip_prefix("--front") {
                Some("") => args.next().unwrap_or_default(),
                Some(rest) => match rest.strip_prefix('=') {
                    Some(v) => v.to_string(),
                    None => continue,
                },
                None => continue,
            };
            let Some(kind) = FrontKind::from_name(&value) else {
                bail!("--front takes `stage` or `classic`, not `{value}`");
            };
            out.front = Some(kind);
        }
        if out.remember && out.front.is_none() {
            bail!("--remember saves the `--front` given with it; give one");
        }
        Ok(out)
    }

    /// The front to run: the flag's, else the saved one, else the default.
    pub fn resolve(self, saved: Option<FrontKind>) -> FrontKind {
        self.front.or(saved).unwrap_or_default()
    }
}

/// The front the loop drives.
pub enum Front {
    /// The tab UI, stepped by [`EventLoop::step`].
    Classic(Box<App>),
    /// The stage redesign, stepped by [`EventLoop::step_stage`].
    Stage(Box<StageFront>),
}

/// The loop's own state: the redraw gate and the growlightd stream.
#[derive(Default)]
pub struct EventLoop {
    /// Draw only when something visible can have changed (report 093): the
    /// unconditional per-iteration `draw` was ~8 % of a core while idle.
    gate: RedrawGate,
    /// The live growlightd subscription, held only while the Growlight tab is
    /// active (D7). Dropping it cancels the stream and joins its thread, and
    /// re-entering the tab is instant because the first frame is a snapshot.
    fleet: Option<FleetStream>,
    start_fleet: Option<StreamFactory>,
    /// When the stage front last advanced its animations.
    last_tick: Option<Instant>,
}

impl EventLoop {
    /// A loop with no growlightd stream (the fleet header stays `Unknown`).
    pub fn new() -> Self {
        Self::default()
    }

    /// A loop that subscribes to growlightd at `socket` while the Growlight
    /// tab is active.
    pub fn with_fleet_socket(socket: PathBuf) -> Self {
        Self::with_fleet_factory(move || FleetStream::start(socket.clone()))
    }

    /// A loop whose fleet stream comes from `factory`, called each time the
    /// Growlight tab becomes active.
    pub fn with_fleet_factory(factory: impl FnMut() -> FleetStream + 'static) -> Self {
        Self {
            start_fleet: Some(Box::new(factory)),
            ..Self::default()
        }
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
        self.fold_fleet_stream(app, ipc);
        self.poll_queue_v2(app, growlightd);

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

    /// [`EventLoop::step`] for the stage front. It has no growlightd request
    /// channel: everything it shows of the fleet comes over the stream.
    pub fn step_stage(
        &mut self,
        stage: &mut StageFront,
        ipc: &mut IpcClient,
        mut draw: impl FnMut(&mut StageFront) -> Result<()>,
        next_event: impl FnOnce() -> Result<Option<Event>>,
    ) -> Result<bool> {
        let at = unix_now();
        let replies = ipc.drain();
        self.gate.on_replies(replies.len());
        for reply in replies {
            stage.apply_reply(at, reply);
        }
        self.fold_stage_stream(stage, at);
        if stage.expire(at) {
            self.gate.mark();
        }
        // The input tick is the stage's only timer: a held press fires here.
        let now = Instant::now();
        if stage.poll(now) {
            self.gate.mark();
        }
        let dt = self
            .last_tick
            .replace(now)
            .map_or(0.0, |t| now.duration_since(t).as_secs_f32().min(0.25));
        if stage.step(dt) {
            self.gate.mark();
        }

        if self.gate.take() {
            draw(stage)?;
        }

        if let Some(ev) = next_event()? {
            self.gate.on_event(&ev);
            let relit = match ev {
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    stage.key(key);
                    false
                }
                Event::Mouse(me) => stage.mouse(me, Instant::now()),
                _ => false,
            };
            // A hover is invisible to the gate, but it can relight the
            // stage's hint bar.
            if relit {
                self.gate.mark();
            }
        }

        stage.send_requests(ipc);
        Ok(!stage.should_quit)
    }

    /// The stage holds the stream whenever keeperd says growlight is on. Usage
    /// is re-read when a frame arrives, so an idle fleet causes no reads.
    fn fold_stage_stream(&mut self, stage: &mut StageFront, at: i64) {
        if !stage.should_stream_fleet() {
            self.fleet = None;
            return;
        }
        if self.fleet.is_none() {
            self.fleet = self.start_fleet.as_mut().map(|f| f());
        }
        let Some(stream) = &self.fleet else { return };
        let (mut changed, mut heard) = (false, false);
        for ev in stream.drain() {
            heard |= matches!(ev, ClientEvent::Event(_));
            changed |= stage.apply_fleet(at, &ev);
        }
        if heard {
            changed |= stage.refresh_usage(at);
        }
        if changed {
            self.gate.mark();
        }
    }

    /// The growlightd polls. `tui-split-subscribe` retires this: frames replace
    /// the poll, so everything fleet-shaped is kept in here.
    /// Hold the stream while the tab wants it, fold its frames, and mark the
    /// gate once if any frame changed what the page renders (D6). A re-dial
    /// marks the bus stale, which is re-tailed on the keeperd channel here.
    fn fold_fleet_stream(&mut self, app: &mut App, ipc: &mut IpcClient) {
        if !app.should_stream_fleet() {
            self.fleet = None;
            return;
        }
        if self.fleet.is_none() {
            self.fleet = self.start_fleet.as_mut().map(|f| f());
        }
        let Some(stream) = &self.fleet else { return };
        let mut changed = false;
        for ev in stream.drain() {
            changed |= app.apply_fleet_event(ev);
        }
        if changed {
            self.gate.mark();
        }
        app.retail_bus_if_stale(ipc);
    }

    /// The queue-v2 snapshot stays a one-shot `queue_show` on the growlightd
    /// request channel, fetched when marked stale.
    fn poll_queue_v2(&mut self, app: &mut App, growlightd: &mut IpcClient) {
        if app.should_poll_queue_v2() {
            app.poll_queue_v2(growlightd);
            app.growlight_v2_stale = false;
        }
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{FleetHeader, View};
    use crate::ipc::{Reply, SentOps, Tag};
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use softfig_protocol_growlightd::{AgentDeltaKind, Event as GrowlightEvent, FleetStatusReply};
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::sync::mpsc::Sender;

    /// An `App` and both clients, plus the senders that play the two daemons.
    struct Harness {
        app: App,
        ipc: IpcClient,
        growlightd: IpcClient,
        keeperd: Sender<Reply>,
        fleet: Sender<Reply>,
        /// Every op sent on the growlightd request channel.
        fleet_ops: SentOps,
        /// Plays growlightd's subscribe stream: the sender of the detached
        /// stream the loop started most recently.
        stream: Rc<RefCell<Option<Sender<ClientEvent>>>>,
        /// How many streams the loop has started.
        streams_started: Rc<RefCell<usize>>,
        event_loop: EventLoop,
        /// What the loop did, in order: `"draw"` and `"poll"`.
        log: Vec<&'static str>,
    }

    impl Harness {
        fn new() -> Self {
            let (ipc, keeperd) = IpcClient::detached();
            let (growlightd, fleet, fleet_ops) = IpcClient::detached_logged();
            let stream = Rc::new(RefCell::new(None));
            let streams_started = Rc::new(RefCell::new(0));
            let (slot, count) = (stream.clone(), streams_started.clone());
            let event_loop = EventLoop::with_fleet_factory(move || {
                let (s, tx) = FleetStream::detached();
                *slot.borrow_mut() = Some(tx);
                *count.borrow_mut() += 1;
                s
            });
            Self {
                app: App::new(),
                ipc,
                growlightd,
                keeperd,
                fleet,
                fleet_ops,
                stream,
                streams_started,
                event_loop,
                log: Vec::new(),
            }
        }

        /// On the Growlight tab, stepped once so the loop holds a stream.
        fn on_growlight_tab() -> Self {
            let mut h = Self::new();
            h.app.view = View::Growlight;
            h.app.growlight_enabled = Some(true);
            h.step();
            h.log.clear();
            h
        }

        /// Send a frame as growlightd would. Fails if the loop dropped the
        /// stream (the receiver is gone).
        fn frame(&self, ev: ClientEvent) -> bool {
            self.stream
                .borrow()
                .as_ref()
                .is_some_and(|tx| tx.send(ev).is_ok())
        }

        fn ops(&self) -> Vec<String> {
            self.fleet_ops.take()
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
        h.fleet
            .send(Harness::reply(Tag::GrowlightQueueShow))
            .unwrap();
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

    fn snapshot(state: &str) -> ClientEvent {
        let status: FleetStatusReply = serde_json::from_value(serde_json::json!({
            "state": state, "garden_root": "/g", "protocol_version": 1,
            "policy": { "max_concurrent_agents": 2, "ctx_roll_pct": 50, "ctx_handoff_pct": 60,
                        "session_5h_halt_pct": 85, "session_7d_halt_pct": 90 }
        }))
        .unwrap();
        ClientEvent::Event(GrowlightEvent::FleetStatus {
            status: Box::new(status),
        })
    }

    #[test]
    fn a_fleet_snapshot_frame_is_painted_in_the_iteration_that_drained_it() {
        let mut h = Harness::on_growlight_tab();
        assert!(h.frame(ClientEvent::Connected));
        assert!(h.frame(snapshot("running")));
        h.step();
        assert!(matches!(h.app.fleet, FleetHeader::Live(_)));
        assert_eq!(
            h.log,
            ["draw", "poll"],
            "painted before the loop blocks again"
        );
    }

    #[test]
    fn an_agent_delta_frame_does_not_redraw() {
        let mut h = Harness::on_growlight_tab();
        h.frame(snapshot("running"));
        h.step();
        h.log.clear();
        for _ in 0..20 {
            h.frame(ClientEvent::Event(GrowlightEvent::agent_delta(
                "a",
                AgentDeltaKind::Assistant,
                "tok",
            )));
            h.step();
        }
        assert_eq!(h.draws(), 0);
    }

    #[test]
    fn an_unchanged_fleet_snapshot_does_not_redraw() {
        let mut h = Harness::on_growlight_tab();
        h.frame(snapshot("running"));
        h.step();
        h.log.clear();
        h.frame(snapshot("running"));
        h.step();
        assert_eq!(h.draws(), 0);
    }

    #[test]
    fn no_status_or_baton_request_is_sent_while_the_stream_is_live() {
        let mut h = Harness::on_growlight_tab();
        h.frame(ClientEvent::Connected);
        h.frame(snapshot("running"));
        for _ in 0..50 {
            h.step();
        }
        assert_eq!(h.ops(), ["queue_show"], "only the one-shot v2 snapshot");
        assert_eq!(*h.streams_started.borrow(), 1);
    }

    #[test]
    fn leaving_the_growlight_tab_drops_the_stream() {
        let mut h = Harness::on_growlight_tab();
        assert!(h.frame(snapshot("running")));
        h.app.view = View::Browse;
        h.step();
        assert!(!h.frame(snapshot("running")), "the stream was dropped");
        h.app.view = View::Growlight;
        h.step();
        assert_eq!(*h.streams_started.borrow(), 2, "re-entry subscribes again");
    }

    #[test]
    fn a_reconnect_re_tails_the_bus_on_the_keeperd_channel() {
        let mut h = Harness::on_growlight_tab();
        h.app.growlight_bus_stale = false;
        h.frame(ClientEvent::Connected);
        h.step();
        assert!(!h.app.growlight_bus_stale, "the re-tail was sent");
    }

    // ─── the stage front ────────────────────────────────────────────

    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use softfig_protocol_keeperd::{PROTOCOL_VERSION, StatusReply};

    struct StageHarness {
        stage: StageFront,
        ipc: IpcClient,
        stream: Rc<RefCell<Option<Sender<ClientEvent>>>>,
        event_loop: EventLoop,
        term: Terminal<TestBackend>,
        draws: usize,
    }

    impl StageHarness {
        /// An unlocked, growlight-enabled garden, stepped until the loop holds
        /// a stream and has painted.
        fn new() -> Self {
            let (ipc, keeperd) = IpcClient::detached();
            let stream = Rc::new(RefCell::new(None));
            let slot = stream.clone();
            let event_loop = EventLoop::with_fleet_factory(move || {
                let (s, tx) = FleetStream::detached();
                *slot.borrow_mut() = Some(tx);
                s
            });
            let status = StatusReply {
                state: "unlocked".into(),
                tip: None,
                garden_root: "/g".into(),
                state_dir: "/g".into(),
                protocol_version: PROTOCOL_VERSION,
                relock_pending: false,
                relock_expires_at: None,
                relock_enabled: false,
                growlight_enabled: true,
                shared_key_divergence: None,
                axes: None,
                exe: None,
            };
            keeperd
                .send(Reply {
                    id: 1,
                    tag: Tag::Status,
                    result: Ok(serde_json::to_value(status).unwrap()),
                })
                .unwrap();
            let mut h = Self {
                stage: StageFront::new(),
                ipc,
                stream,
                event_loop,
                term: Terminal::new(TestBackend::new(100, 40)).unwrap(),
                draws: 0,
            };
            h.step();
            h
        }

        fn frame(&self, ev: ClientEvent) -> bool {
            self.stream
                .borrow()
                .as_ref()
                .is_some_and(|tx| tx.send(ev).is_ok())
        }

        fn step(&mut self) {
            self.step_with(None);
        }

        fn step_with(&mut self, ev: Option<Event>) -> bool {
            let (term, draws) = (&mut self.term, &mut self.draws);
            self.event_loop
                .step_stage(
                    &mut self.stage,
                    &mut self.ipc,
                    |stage| {
                        *draws += 1;
                        term.draw(|f| {
                            let area = f.area();
                            stage.draw(f.buffer_mut(), area);
                        })?;
                        Ok(())
                    },
                    || Ok(ev),
                )
                .unwrap()
        }

        fn row(&self, y: u16) -> String {
            let buf = self.term.backend().buffer();
            (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect()
        }
    }

    #[test]
    fn a_fleet_snapshot_changes_a_rail_pill() {
        let mut h = StageHarness::new();
        assert!(!h.row(1).contains("disarmed"));
        assert!(h.frame(snapshot("running")), "the stage subscribes");
        h.step();
        // The fixture's snapshot leaves the fleet disarmed.
        assert!(h.row(1).contains("disarmed"), "{}", h.row(1));
    }

    #[test]
    fn a_bus_message_bumps_the_badge() {
        let mut h = StageHarness::new();
        assert!(!h.row(1).contains(" 1 "));
        h.frame(ClientEvent::Event(GrowlightEvent::BusMessage {
            from: "@a".into(),
            to: "@human".into(),
            kind: "note".into(),
            body: "hello".into(),
            number: Some(1),
        }));
        h.step();
        assert!(h.row(1).contains(" 1 "), "{}", h.row(1));
    }

    #[test]
    fn an_idle_stage_draws_nothing_and_q_quits() {
        let mut h = StageHarness::new();
        let painted = h.draws;
        for _ in 0..50 {
            h.step();
        }
        assert_eq!(h.draws, painted);
        assert!(!h.step_with(Some(press('q'))));
    }

    #[test]
    fn the_front_flag_wins_over_the_saved_front() {
        let parse = |args: &[&str]| FrontArgs::parse(args.iter().map(|a| a.to_string()));
        let front = |args: &[&str]| parse(args).unwrap().front;
        assert_eq!(front(&[]), None);
        assert_eq!(front(&["--front", "stage"]), Some(FrontKind::Stage));
        assert_eq!(front(&["--front=stage"]), Some(FrontKind::Stage));
        assert_eq!(front(&["--front=classic"]), Some(FrontKind::Classic));
        assert!(parse(&["--front", "tabs"]).is_err());
        assert!(parse(&["--front"]).is_err());
        assert!(parse(&["--remember"]).is_err());
        assert!(parse(&["--front=stage", "--remember"]).unwrap().remember);

        let none = FrontArgs::default();
        assert_eq!(none.resolve(None), FrontKind::Stage);
        assert_eq!(none.resolve(Some(FrontKind::Classic)), FrontKind::Classic);
        let classic = parse(&["--front=classic"]).unwrap();
        assert_eq!(classic.resolve(Some(FrontKind::Stage)), FrontKind::Classic);
    }
}
