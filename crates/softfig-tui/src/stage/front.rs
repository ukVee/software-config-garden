//! The stage front's state: how feeds and input reach it, and the frame it
//! draws.
//!
//! The front reads no clock and owns no socket. The event loop hands it the
//! time, the keeperd replies and the growlightd frames.

use std::path::PathBuf;
use std::time::Instant;

use crossterm::event::{KeyCode, KeyEvent, MouseEvent};
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use serde_json::json;
use softfig_client::usage::UsageSnapshot;
use softfig_growlightd_client::ClientEvent;

use super::kit::{
    Hit, Hits, Target, Theme, Toast, UiCmd, button, clear, fg, fgb, hint, hints, hrule, put, put_c,
    vrule,
};
use super::model::{Model, Subject};
use super::rail;
use super::touch::{Gesture, Modality, Recognizer};
use crate::ipc::{IpcClient, Reply, Tag};

/// From this width the watch list is a column beside the stage; below it, a
/// shelf under the stage.
const WIDE: u16 = 110;
/// From this height the rail and the touch dock take three rows.
const ROOMY: u16 = 30;
const SHELF_ROWS: u16 = 3;

/// The stage front: the model, the pointer state and the last frame's hit map.
pub struct StageFront {
    pub model: Model,
    pub th: Theme,
    rec: Recognizer,
    hits: Hits<Subject>,
    toast: Toast,
    /// `usage.json`, the only live source of the 5h/7d windows.
    usage_path: Option<PathBuf>,
    pub should_quit: bool,
}

impl Default for StageFront {
    fn default() -> Self {
        Self::new()
    }
}

impl StageFront {
    pub fn new() -> Self {
        Self {
            model: Model::new(),
            th: Theme::crimson(),
            rec: Recognizer::new(),
            hits: Hits::default(),
            toast: Toast::default(),
            usage_path: None,
            should_quit: false,
        }
    }

    pub fn with_usage_path(mut self, path: PathBuf) -> Self {
        self.usage_path = Some(path);
        self
    }

    pub fn modality(&self) -> Modality {
        self.rec.modality
    }

    // ─── feeds ──────────────────────────────────────────────────────

    /// First contact: ask keeperd for its state.
    pub fn bootstrap(&mut self, ipc: &mut IpcClient) {
        ipc.send("status", json!({}), Tag::Status);
    }

    /// Whether the event loop should hold the growlightd subscription: keeperd
    /// is unlocked and says growlight is on.
    pub fn should_stream_fleet(&self) -> bool {
        self.model
            .keeper()
            .is_some_and(|k| k.state == "unlocked" && k.growlight_enabled)
    }

    /// A keeperd reply that arrived at `at` (unix seconds).
    pub fn apply_reply(&mut self, at: i64, reply: Reply) {
        if !matches!(reply.tag, Tag::Status) {
            return;
        }
        match reply.result {
            Ok(v) => {
                self.model.apply_status(at, &v);
            }
            Err((_, m)) => self.toast.show(format!("status failed: {m}")),
        }
    }

    /// One growlightd stream observation. Returns whether to redraw.
    pub fn apply_fleet(&mut self, at: i64, ev: &ClientEvent) -> bool {
        self.model.apply_fleet(at, ev)
    }

    /// Re-read `usage.json`. Returns whether a reading changed. An absent or
    /// unreadable file leaves the readings as they are; [`Self::expire`] drops
    /// them when their windows reset.
    pub fn refresh_usage(&mut self, now: i64) -> bool {
        let Some(path) = &self.usage_path else {
            return false;
        };
        match UsageSnapshot::load(path) {
            Ok(Some(usage)) => self.model.apply_usage(now, &usage),
            _ => false,
        }
    }

    /// Drop readings that stopped being true by `now`.
    pub fn expire(&mut self, now: i64) -> bool {
        self.model.expire(now)
    }

    // ─── input ──────────────────────────────────────────────────────

    pub fn key(&mut self, key: KeyEvent) {
        self.rec.key();
        // Esc pops one level and never quits; at the root there is none.
        if key.code == KeyCode::Char('q') {
            self.should_quit = true;
        }
    }

    /// Returns whether to redraw: a gesture did something, or the hint bar's
    /// modality changed.
    pub fn mouse(&mut self, ev: MouseEvent, now: Instant) -> bool {
        let before = self.rec.modality;
        let mut changed = false;
        for g in self.rec.mouse(ev, now) {
            changed |= self.gesture(g);
        }
        changed || self.rec.modality != before
    }

    /// Fire the timer-driven gestures. Returns whether to redraw.
    pub fn poll(&mut self, now: Instant) -> bool {
        self.rec.poll(now).is_some_and(|g| self.gesture(g))
    }

    fn gesture(&mut self, g: Gesture) -> bool {
        let (Gesture::Tap { x, y } | Gesture::DoubleTap { x, y }) = g else {
            return false;
        };
        match self.hits.near(x, y, 1, 1).map(|h| h.t) {
            Some(Target::Ui(UiCmd::Quit)) => {
                self.should_quit = true;
                true
            }
            _ => false,
        }
    }

    /// Advance animations by `dt` seconds. Returns whether anything moved.
    pub fn step(&mut self, dt: f32) -> bool {
        self.toast.step(dt)
    }

    // ─── draw ───────────────────────────────────────────────────────

    pub fn draw(&mut self, buf: &mut Buffer, area: Rect) {
        self.hits.clear();
        let th = self.th;
        clear(buf, area, th.bg);
        if area.width < 20 || area.height < 6 {
            return;
        }
        let m = self.rec.modality;
        let roomy = area.height >= ROOMY;
        let rail_h = if roomy { 3 } else { 1 };
        let dock_h = if roomy && m == Modality::Touch { 3 } else { 1 };
        rail::draw(
            buf,
            Rect {
                height: rail_h,
                ..area
            },
            &self.model,
            &th,
            &mut self.hits,
        );

        let hint_r = Rect {
            y: area.y + area.height - 1,
            height: 1,
            ..area
        };
        let dock_r = Rect {
            y: hint_r.y.saturating_sub(dock_h),
            height: dock_h,
            ..area
        };
        let top = area.y + rail_h;
        let body = Rect {
            y: top,
            height: dock_r.y.saturating_sub(top),
            ..area
        };
        if body.width >= WIDE {
            let sw = (f32::from(body.width) * 0.64).round() as u16;
            self.draw_stage(buf, Rect { width: sw, ..body });
            vrule(buf, body.x + sw, body.y, body.height, fg(th.line), "│");
            self.draw_watch(
                buf,
                Rect {
                    x: body.x + sw + 1,
                    width: body.width - sw - 1,
                    ..body
                },
            );
        } else {
            let sh = SHELF_ROWS.min(body.height / 2);
            self.draw_stage(
                buf,
                Rect {
                    height: body.height - sh,
                    ..body
                },
            );
            self.draw_watch(
                buf,
                Rect {
                    y: body.y + body.height - sh,
                    height: sh,
                    ..body
                },
            );
        }
        self.draw_dock(buf, dock_r);
        let items = [hint("q", "tap ✕", "click ✕", "quit")];
        hints(buf, hint_r, &th, m, &items, th.name);
        self.toast.draw(buf, area, &th);
    }

    fn draw_stage(&mut self, buf: &mut Buffer, r: Rect) {
        if r.height == 0 {
            return;
        }
        let th = self.th;
        clear(buf, r, th.surface);
        put(
            buf,
            r.x + 1,
            r.y,
            r.width.saturating_sub(2),
            "◆ OVERVIEW",
            fgb(th.text),
        );
        if r.height > 1 {
            hrule(buf, r.x, r.y + 1, r.width, th.accent, "━");
        }
    }

    fn draw_watch(&mut self, buf: &mut Buffer, r: Rect) {
        if r.height == 0 {
            return;
        }
        let th = self.th;
        clear(buf, r, th.bg);
        put(
            buf,
            r.x + 1,
            r.y,
            r.width.saturating_sub(2),
            "WATCHING 0",
            fgb(th.accent),
        );
        if r.height > 1 {
            put_c(
                buf,
                r,
                r.y + r.height / 2,
                "nothing watched yet",
                fg(th.sub),
            );
        }
    }

    fn draw_dock(&mut self, buf: &mut Buffer, r: Rect) {
        let th = self.th;
        clear(buf, r, th.bg);
        let w = 10.min(r.width);
        let quit = Rect {
            x: r.x + r.width - w,
            width: w,
            ..r
        };
        button(
            buf,
            quit,
            "✕",
            "quit",
            Some("q"),
            th.body,
            th.raised,
            self.rec.modality,
            &th,
        );
        self.hits.push(
            quit,
            Hit {
                slot: 0,
                t: Target::Ui(UiCmd::Quit),
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyModifiers, MouseButton, MouseEventKind};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    /// The frame as one string per row.
    fn render(front: &mut StageFront, w: u16, h: u16) -> Vec<String> {
        let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
        term.draw(|f| {
            let area = f.area();
            front.draw(f.buffer_mut(), area);
        })
        .unwrap();
        let buf = term.backend().buffer();
        (0..h)
            .map(|y| (0..w).map(|x| buf[(x, y)].symbol()).collect())
            .collect()
    }

    /// Row and column (in cells) of the first occurrence of `needle`.
    fn find(rows: &[String], needle: &str) -> (usize, usize) {
        rows.iter()
            .enumerate()
            .find_map(|(y, r)| r.find(needle).map(|i| (y, r[..i].chars().count())))
            .unwrap_or_else(|| panic!("{needle:?} not drawn:\n{}", rows.join("\n")))
    }

    fn assert_shell(rows: &[String]) {
        for s in Source::ALL.into_iter().filter(|s| s.fed()) {
            assert_eq!(find(rows, s.name()).0, 0, "{} pill on the rail", s.name());
        }
        for s in Source::ALL.into_iter().filter(|s| !s.fed()) {
            assert!(!rows[0].contains(s.name()), "{} has no feed", s.name());
        }
        find(rows, BELL);
        find(rows, "OVERVIEW");
        find(rows, "nothing watched yet");
        find(rows, "✕ quit");
        assert!(rows.last().unwrap().contains("TOUCH"));
    }

    const BELL: &str = "\u{f0f3}";

    use crate::stage::registry::Source;

    #[test]
    fn wide_shell_puts_the_watch_list_beside_the_stage() {
        let rows = render(&mut StageFront::new(), 200, 62);
        assert_shell(&rows);
        let stage = find(&rows, "OVERVIEW");
        let watch = find(&rows, "WATCHING 0");
        assert_eq!(watch.0, stage.0, "same top row");
        assert!(watch.1 > 120, "right of the stage: {watch:?}");
    }

    #[test]
    fn narrow_shell_puts_the_watch_list_under_the_stage() {
        let rows = render(&mut StageFront::new(), 100, 40);
        assert_shell(&rows);
        let stage = find(&rows, "OVERVIEW");
        let watch = find(&rows, "WATCHING 0");
        assert!(watch.0 > stage.0 + 10, "below the stage: {watch:?}");
        assert!(watch.1 < 5);
    }

    #[test]
    fn any_size_draws_without_panicking() {
        let mut front = StageFront::new();
        front
            .toast
            .show("status failed: a long message for a small screen");
        for w in [1, 2, 10, 20, 21, 40, 60, 109, 110, 250] {
            for h in [1, 2, 5, 6, 7, 10, 29, 30, 70] {
                render(&mut front, w, h);
            }
        }
    }

    fn mouse(kind: MouseEventKind, x: u16, y: u16) -> MouseEvent {
        MouseEvent {
            kind,
            column: x,
            row: y,
            modifiers: KeyModifiers::NONE,
        }
    }

    #[test]
    fn q_and_the_quit_button_quit_and_esc_does_not() {
        let key = |c| KeyEvent::new(c, KeyModifiers::NONE);
        let mut front = StageFront::new();
        front.key(key(KeyCode::Esc));
        assert!(!front.should_quit);
        assert_eq!(front.modality(), Modality::Keys);
        front.key(key(KeyCode::Char('q')));
        assert!(front.should_quit);

        let mut front = StageFront::new();
        let rows = render(&mut front, 100, 40);
        let (y, x) = find(&rows, "✕ quit");
        let down = MouseEventKind::Down(MouseButton::Left);
        front.mouse(mouse(down, x as u16, y as u16), Instant::now());
        let up = MouseEventKind::Up(MouseButton::Left);
        front.mouse(mouse(up, x as u16, y as u16), Instant::now());
        assert!(front.should_quit);
    }

    #[test]
    fn a_hover_lights_the_mouse_hints_once() {
        let mut front = StageFront::new();
        let now = Instant::now();
        let mut hover = |x| front.mouse(mouse(MouseEventKind::Moved, x, 1), now);
        // The recognizer wants three hovers before it believes in a mouse.
        assert_eq!(
            [hover(1), hover(2), hover(3), hover(4)],
            [false, false, true, false]
        );
        let rows = render(&mut front, 100, 40);
        assert!(rows.last().unwrap().contains("MOUSE"));
    }

    #[test]
    fn a_failed_status_shows_a_toast_that_expires() {
        let mut front = StageFront::new();
        front.apply_reply(
            1,
            Reply {
                id: 1,
                tag: Tag::Status,
                result: Err((softfig_protocol_keeperd::ErrorKind::Io, "scripted".into())),
            },
        );
        find(&render(&mut front, 100, 40), "status failed: scripted");
        assert!(front.step(10.0), "the frame that clears it");
        assert!(!front.step(0.1), "then nothing moves");
    }
}
