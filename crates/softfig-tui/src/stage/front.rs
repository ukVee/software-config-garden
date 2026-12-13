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
    Hit, Hits, Pane, Target, Theme, Toast, UiCmd, button, clear, fg, fgb, hint, hints, hrule, put,
    shorten, vrule,
};
use super::model::{Model, Subject};
use super::overview::{self, View};
use super::rail;
use super::registry::Source;
use super::touch::{Dir, Gesture, Modality, Recognizer};
use super::watch::{self, WatchList};
use crate::ipc::{IpcClient, Reply, Tag};

/// From this width the watch list is a column beside the stage; below it, a
/// shelf under the stage.
const WIDE: u16 = 110;
/// From this height the rail and the touch dock take three rows.
const ROOMY: u16 = 30;
const SHELF_ROWS: u16 = 3;

/// Whether two taps are near enough to be one double tap, as the recognizer
/// judges it.
fn same_spot((ax, ay): (u16, u16), (bx, by): (u16, u16)) -> bool {
    ax.abs_diff(bx) <= 2 && ay.abs_diff(by) <= 1
}

/// A press that is sliding, and where it went down.
#[derive(Clone, Copy, Debug)]
struct Drag {
    origin: (u16, u16),
    kind: DragKind,
}

#[derive(Clone, Copy, Debug)]
enum DragKind {
    /// The stage pane's scroll when the drag began.
    Scroll(i32),
    /// The watch list's.
    List(i32),
    /// A tile sliding out of the list, and how far.
    Tile(Subject, i32),
    /// A card or row on its way to the list, and where the pointer is.
    Toss(Subject, u16, u16),
}

/// The stage front: the model, the pointer state and the last frame's hit map.
pub struct StageFront {
    pub model: Model,
    pub th: Theme,
    rec: Recognizer,
    hits: Hits<Subject>,
    toast: Toast,
    /// `usage.json`, the only live source of the 5h/7d windows.
    usage_path: Option<PathBuf>,
    /// Unix seconds as of the last [`Self::expire`].
    now: i64,
    /// The stage column's view, and the ones drilled through to reach it.
    pane: Pane<Subject>,
    back: Vec<Pane<Subject>>,
    /// What the pointer selected on this view; a second tap on it opens it.
    picked: Option<Subject>,
    /// Where a tap just acted: the double tap that may follow there is spent.
    spent: Option<(u16, u16)>,
    /// The tile the last tap selected and where it landed. The second tap of a
    /// double tap means that tile, wherever the list has moved it since.
    tapped: Option<((u16, u16), Subject)>,
    drag: Option<Drag>,
    pub watch: WatchList,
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
            now: 0,
            pane: Pane::new(Subject::Overview),
            back: Vec::new(),
            picked: None,
            spent: None,
            tapped: None,
            drag: None,
            watch: WatchList::default(),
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

    /// Take `now` and drop readings that stopped being true by it. Returns
    /// whether the frame changed: a reading left, or the keeperd card's age
    /// ticked over.
    pub fn expire(&mut self, now: i64) -> bool {
        let at = self.model.as_of(Source::Keeperd);
        let aged = overview::age(at, self.now) != overview::age(at, now);
        self.now = now;
        self.model.expire(now) || aged
    }

    // ─── input ──────────────────────────────────────────────────────

    pub fn key(&mut self, key: KeyEvent) {
        self.rec.key();
        self.drag = None;
        self.tapped = None;
        self.spent = None;
        match key.code {
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Tab | KeyCode::BackTab => {
                if self.watch.active {
                    self.watch.active = false;
                } else {
                    self.watch.focus(&self.model, self.now);
                }
            }
            KeyCode::PageDown if self.watch.active => {
                self.watch.scroll_by(self.watch.page());
            }
            KeyCode::PageUp if self.watch.active => {
                self.watch.scroll_by(-self.watch.page());
            }
            code if self.watch.active => self.watch_key(code),
            // Esc pops one level and never quits; at the root there is none.
            KeyCode::Esc | KeyCode::Backspace => {
                self.pop();
            }
            KeyCode::Char('h') | KeyCode::Left => self.pane.move_cursor(-1),
            KeyCode::Char('l') | KeyCode::Right => self.pane.move_cursor(1),
            KeyCode::Char('j') | KeyCode::Down => self.move_row(1),
            KeyCode::Char('k') | KeyCode::Up => self.move_row(-1),
            KeyCode::PageDown => self.pane.scroll_by(i32::from(self.pane.view_h / 2)),
            KeyCode::PageUp => self.pane.scroll_by(-i32::from(self.pane.view_h / 2)),
            KeyCode::Enter => {
                if let Some(s) = self.pane.current() {
                    self.drill(s);
                }
            }
            // A view with no rows of its own stands for itself.
            KeyCode::Char('s') => {
                let s = self.pane.current().unwrap_or(self.pane.subject);
                self.watch_subject(s);
            }
            _ => {}
        }
    }

    /// A key while the watch list has them.
    fn watch_key(&mut self, code: KeyCode) {
        let cursor = self.watch.cursor();
        match code {
            // The list is one level: Esc gives the keys back to the stage.
            KeyCode::Esc | KeyCode::Backspace => self.watch.active = false,
            KeyCode::Char('j' | 'l') | KeyCode::Down | KeyCode::Right => {
                self.watch.move_cursor(1, &self.model, self.now);
            }
            KeyCode::Char('k' | 'h') | KeyCode::Up | KeyCode::Left => {
                self.watch.move_cursor(-1, &self.model, self.now);
            }
            KeyCode::Enter => {
                if let Some(s) = cursor {
                    self.promote(s);
                }
            }
            KeyCode::Char('x') => {
                if let Some(s) = cursor {
                    self.dismiss(s);
                }
            }
            KeyCode::Char('p') => {
                if let Some(s) = cursor {
                    self.pin(s);
                }
            }
            _ => {}
        }
    }

    // ─── the watch list ─────────────────────────────────────────────

    /// Put `s` on the watch list.
    fn watch_subject(&mut self, s: Subject) {
        if s == Subject::Overview {
            self.toast.show("the overview lives on the stage");
        } else if self.watch.add(s, &self.model, self.now) {
            self.model.habits.opened(s);
            self.toast
                .show(format!("watching · {}", self.model.title(s)));
        } else {
            self.toast.show("already watching");
        }
    }

    fn dismiss(&mut self, s: Subject) {
        if self.model.habits.pinned(s) {
            self.toast.show("pinned — unpin ★ to dismiss");
            self.watch.flash(s);
        } else {
            self.watch.remove(s, &self.model, self.now);
        }
    }

    fn pin(&mut self, s: Subject) {
        let pinned = self.model.habits.toggle_pin(s);
        self.toast.show(if pinned { "pinned" } else { "unpinned" });
    }

    /// Give the tile of `s` the stage. A pinned tile stays on the list; any
    /// other leaves it, and a drilled view it displaces takes its place.
    fn promote(&mut self, s: Subject) {
        self.watch.active = false;
        let old = self.pane.subject;
        if s == old {
            return;
        }
        let pinned = self.model.habits.pinned(s);
        if pinned || old == Subject::Overview {
            if !pinned {
                self.watch.remove(s, &self.model, self.now);
            }
            self.drill(s);
            return;
        }
        self.watch.swap(s, old, &self.model, self.now);
        if self.back.last().is_some_and(|below| below.subject == s) {
            self.pop();
        } else {
            self.pane = Pane::new(s);
            self.picked = None;
        }
        self.model.habits.opened(s);
    }

    /// Move the selection to the row above or below, staying in its column
    /// when cards sit side by side. With nothing that way, scroll instead.
    fn move_row(&mut self, d: i32) {
        let pane = &self.pane;
        let Some(&(y, _)) = pane.item_y.get(pane.cursor) else {
            self.pane.scroll_by(d);
            return;
        };
        let beyond = pane
            .item_y
            .iter()
            .map(|&(iy, _)| iy)
            .filter(|&iy| if d > 0 { iy > y } else { iy < y });
        let Some(row) = (if d > 0 { beyond.min() } else { beyond.max() }) else {
            self.pane.scroll_by(d);
            return;
        };
        let column = pane.item_y[..pane.cursor]
            .iter()
            .filter(|&&(iy, _)| iy == y)
            .count();
        let in_row: Vec<usize> = (0..pane.item_y.len())
            .filter(|&i| pane.item_y[i].0 == row)
            .collect();
        let next = in_row[column.min(in_row.len() - 1)];
        self.pane.cursor = next;
        self.pane.follow = true;
    }

    /// Open `s` in the stage column.
    fn drill(&mut self, s: Subject) {
        if s == self.pane.subject {
            return;
        }
        let below = std::mem::replace(&mut self.pane, Pane::new(s));
        self.back.push(below);
        self.picked = None;
        self.watch.active = false;
        self.model.habits.opened(s);
    }

    /// One level back. Returns whether there was one.
    fn pop(&mut self) -> bool {
        let Some(below) = self.back.pop() else {
            return false;
        };
        self.pane = below;
        self.picked = None;
        true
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
        match g {
            Gesture::Tap { x, y } => self.press(x, y, false),
            Gesture::DoubleTap { x, y } => self.press(x, y, true),
            Gesture::Scroll { x, y, dx, dy } => {
                if self.watch.covers(x, y) {
                    self.watch.scroll_by(3 * if dx != 0 { dx } else { dy })
                } else {
                    self.over_pane(x, y) && self.scroll_to_by(dy * 3)
                }
            }
            Gesture::Pan { x0, y0, dx, dy } => self.pan((x0, y0), dx, dy),
            Gesture::PanEnd {
                x0,
                y0,
                dx,
                dy,
                swipe,
                ..
            } => {
                let to = |at: u16, d: i32| (i32::from(at) + d).clamp(0, i32::from(u16::MAX)) as u16;
                self.pan_end(to(x0, dx), to(y0, dy), dx, swipe)
            }
            // A toss begins with the slide: a press that stays put does nothing.
            Gesture::Hold { .. } | Gesture::Hover { .. } => false,
        }
    }

    /// What a slide from `origin` that began by moving `dx`, `dy` takes hold of.
    fn grab(&self, origin: (u16, u16), dx: i32, dy: i32) -> Option<DragKind> {
        let (x, y) = origin;
        let sideways = dx.abs() >= dy.abs() * 2;
        let hits = self.hits.all_at(x, y);
        let tile = hits.iter().find_map(|h| match h.t {
            Target::Slot | Target::SlotClose | Target::Pin(_) => self.watch.subject(h.slot),
            _ => None,
        });
        if let Some(s) = tile {
            // Across the list, not along it.
            let out = if self.watch.shelf() {
                !sideways && dy > 0
            } else {
                sideways
            };
            return Some(if out {
                DragKind::Tile(s, 0)
            } else {
                DragKind::List(self.watch.scroll())
            });
        }
        if self.watch.covers(x, y) {
            return Some(DragKind::List(self.watch.scroll()));
        }
        let card = hits.iter().find_map(|h| match h.t {
            Target::Open(s) => Some(s),
            _ => None,
        });
        match card {
            Some(s) if sideways && dx > 0 => Some(DragKind::Toss(s, x, y)),
            _ => self
                .over_pane(x, y)
                .then_some(DragKind::Scroll(self.pane.scroll)),
        }
    }

    fn pan(&mut self, origin: (u16, u16), dx: i32, dy: i32) -> bool {
        // A slide ends any run of taps.
        self.tapped = None;
        self.spent = None;
        if self.drag.is_none_or(|d| d.origin != origin) {
            self.drag = self.grab(origin, dx, dy).map(|kind| Drag { origin, kind });
        }
        let Some(mut drag) = self.drag else {
            return false;
        };
        let shelf = self.watch.shelf();
        let moved = match &mut drag.kind {
            DragKind::Scroll(start) => self.scroll_to_by(*start - dy - self.pane.scroll),
            DragKind::List(start) => self.watch.scroll_to(*start - if shelf { dx } else { dy }),
            DragKind::Tile(_, d) => {
                let to = if shelf { dy } else { dx };
                std::mem::replace(d, to) != to
            }
            DragKind::Toss(_, x, y) => {
                *x = (i32::from(origin.0) + dx).clamp(0, i32::from(u16::MAX)) as u16;
                *y = (i32::from(origin.1) + dy).clamp(0, i32::from(u16::MAX)) as u16;
                true
            }
        };
        self.drag = Some(drag);
        moved
    }

    /// The slide was let go at `x`, `y`.
    fn pan_end(&mut self, x: u16, y: u16, dx: i32, swipe: Option<Dir>) -> bool {
        let Some(drag) = self.drag.take() else {
            return false;
        };
        match drag.kind {
            DragKind::Tile(s, d) => {
                let far = if self.watch.shelf() {
                    d >= 2 || swipe == Some(Dir::Down)
                } else {
                    d.abs() >= 10 || matches!(swipe, Some(Dir::Left | Dir::Right))
                };
                if far {
                    self.dismiss(s);
                }
                true
            }
            DragKind::Toss(s, ..) => {
                if dx >= 8 || self.watch.covers(x, y) {
                    self.watch_subject(s);
                }
                true
            }
            DragKind::Scroll(_) | DragKind::List(_) => false,
        }
    }

    fn over_pane(&self, x: u16, y: u16) -> bool {
        self.hits
            .all_at(x, y)
            .iter()
            .any(|h| h.slot != watch::PANE_SLOT && matches!(h.t, Target::Pane))
    }

    fn scroll_to_by(&mut self, d: i32) -> bool {
        let before = self.pane.scroll;
        self.pane.scroll_by(d);
        self.pane.scroll != before
    }

    /// Tap selects; a double tap, or a tap on the selection, opens. A tile's
    /// ★ and ✕ act at once.
    fn press(&mut self, x: u16, y: u16, double: bool) -> bool {
        self.drag = None;
        let spent = self
            .spent
            .take()
            .is_some_and(|at| double && same_spot(at, (x, y)));
        let tapped = self.tapped.take();
        if double
            && !spent
            && let Some((at, s)) = tapped
            && same_spot(at, (x, y))
        {
            self.promote(s);
            return true;
        }
        let Some(hit) = self.hits.near(x, y, 1, 1) else {
            return false;
        };
        match hit.t {
            Target::Open(s) => {
                let idx = usize::from(hit.slot);
                let again = self.picked == Some(s) && self.pane.cursor == idx;
                self.watch.active = false;
                self.pane.cursor = idx;
                self.picked = Some(s);
                if (double && !spent) || (!double && again) {
                    self.drill(s);
                    self.spent = (!double).then_some((x, y));
                }
                true
            }
            Target::Slot => {
                let Some(s) = self.watch.subject(hit.slot).filter(|_| !spent) else {
                    return false;
                };
                let again = self.watch.active && self.watch.cursor() == Some(s);
                self.picked = None;
                self.watch.select(s);
                if double || again {
                    self.promote(s);
                    self.spent = (!double).then_some((x, y));
                } else {
                    self.tapped = Some(((x, y), s));
                }
                true
            }
            // A second tap here would hit whatever slid into the place.
            Target::SlotClose if !double => {
                let Some(s) = self.watch.subject(hit.slot) else {
                    return false;
                };
                self.dismiss(s);
                self.spent = Some((x, y));
                true
            }
            Target::Pin(s) if !double => {
                self.pin(s);
                self.spent = Some((x, y));
                true
            }
            Target::Source(s) => {
                self.watch.active = false;
                self.drill(Subject::Source(s));
                true
            }
            Target::Back => self.pop(),
            Target::Ui(UiCmd::Quit) => {
                self.should_quit = true;
                true
            }
            _ => false,
        }
    }

    /// Advance animations by `dt` seconds. Returns whether anything moved.
    pub fn step(&mut self, dt: f32) -> bool {
        self.toast.step(dt) | self.watch.step(&self.model, self.now, dt)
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
            let list = Rect {
                x: body.x + sw + 1,
                width: body.width - sw - 1,
                ..body
            };
            self.draw_watch(buf, list, false);
        } else {
            let sh = SHELF_ROWS.min(body.height / 2);
            self.draw_stage(
                buf,
                Rect {
                    height: body.height - sh,
                    ..body
                },
            );
            let shelf = Rect {
                y: body.y + body.height - sh,
                height: sh,
                ..body
            };
            self.draw_watch(buf, shelf, true);
        }
        self.draw_dock(buf, dock_r);
        self.draw_hints(buf, hint_r);
        self.draw_toss(buf, area);
        self.toast.draw(buf, area, &th);
    }

    /// Only what works from where the keys are.
    fn draw_hints(&self, buf: &mut Buffer, r: Rect) {
        let th = self.th;
        let mut items = if self.watch.active {
            vec![
                hint("hjkl", "tap", "click", "select"),
                hint("⏎", "tap twice", "double-click", "to stage"),
                hint("x", "✕ · slide", "✕ · drag", "dismiss"),
                hint("p", "★", "click ★", "pin"),
                hint("esc", "tap stage", "click stage", "stage"),
            ]
        } else {
            let mut items = vec![
                hint("hjkl", "tap", "click", "select"),
                hint("⏎", "tap twice", "double-click", "open"),
                hint("s", "hold + slide →", "drag →", "watch"),
            ];
            if !self.watch.is_empty() {
                items.push(hint("tab", "tap tile", "click tile", "list"));
            }
            if !self.back.is_empty() {
                items.push(hint("esc", "tap ◂", "click ◂", "back"));
            }
            items
        };
        items.push(hint("q", "tap ✕", "click ✕", "quit"));
        hints(buf, r, &th, self.rec.modality, &items, th.name);
    }

    /// The card or row under the pointer on its way to the list.
    fn draw_toss(&self, buf: &mut Buffer, area: Rect) {
        let Some(Drag {
            kind: DragKind::Toss(s, x, y),
            ..
        }) = self.drag
        else {
            return;
        };
        let th = self.th;
        let label = format!(" ⇥ watch {} ", shorten(&self.model.title(s), 24));
        let w = (label.chars().count() as u16).min(area.width);
        let left = x
            .saturating_sub(w / 2)
            .clamp(area.x, area.x + area.width - w);
        let top = y.saturating_sub(1).clamp(area.y, area.y + area.height - 3);
        let (f, b) = if self.watch.covers(x, y) {
            (th.ink, th.accent)
        } else {
            (th.text, th.sel)
        };
        clear(buf, Rect::new(left, top, w, 3), b);
        put(buf, left, top + 1, w, &label, fgb(f).bg(b));
    }

    fn draw_stage(&mut self, buf: &mut Buffer, r: Rect) {
        if r.height == 0 {
            return;
        }
        let th = self.th;
        let modality = self.rec.modality;
        clear(buf, r, th.surface);
        // A drilled view in touch needs a back button a finger can hit.
        let drilled = !self.back.is_empty();
        let head = if drilled && modality == Modality::Touch && r.height >= 6 {
            3
        } else {
            2
        };
        let mut x = r.x + 1;
        if drilled {
            let back = Rect {
                x,
                width: 8.min(r.width.saturating_sub(1)),
                height: (head - 1).min(r.height),
                ..r
            };
            button(
                buf,
                back,
                "◂",
                "back",
                Some("esc"),
                th.text,
                th.sel,
                modality,
                &th,
            );
            self.hits.push(
                back,
                Hit {
                    slot: 0,
                    t: Target::Back,
                },
            );
            x += 9;
        }
        let room = (r.x + r.width).saturating_sub(x + 1);
        let subject = self.pane.subject;
        let title = match (subject, self.model.source_of(subject)) {
            (Subject::Overview, _) => "◆ OVERVIEW".to_string(),
            (_, Some(s)) => format!("{} {}", s.icon(), self.model.title(subject)),
            (_, None) => self.model.title(subject),
        };
        put(buf, x, r.y, room, &title, fgb(th.text));
        if head > 2 {
            put(
                buf,
                x,
                r.y + 1,
                room,
                &self.model.crumb(subject),
                fg(th.sub),
            );
        }
        if r.height < head {
            return;
        }
        hrule(buf, r.x, r.y + head - 1, r.width, th.accent, "━");
        let body = Rect {
            y: r.y + head,
            height: r.height - head,
            ..r
        };
        let view = View {
            model: &self.model,
            th: &th,
            now: self.now,
            modality,
            picked: self.picked,
            active: !self.watch.active,
        };
        overview::draw(buf, body, &mut self.pane, &view, &mut self.hits);
    }

    fn draw_watch(&mut self, buf: &mut Buffer, r: Rect, shelf: bool) {
        let th = self.th;
        let view = View {
            model: &self.model,
            th: &th,
            now: self.now,
            modality: self.rec.modality,
            picked: None,
            active: self.watch.active,
        };
        let drag = match self.drag {
            Some(Drag {
                kind: DragKind::Tile(s, d),
                ..
            }) => Some((s, d)),
            _ => None,
        };
        self.watch.draw(buf, r, shelf, &view, drag, &mut self.hits);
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
    use std::time::Duration;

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
        let mut drilled = alerting();
        drilled.drill(Subject::Source(Source::Keeperd));
        let mut tossing = five_tiles();
        tossing.drag = Some(Drag {
            origin: (1, 1),
            kind: DragKind::Toss(Subject::Source(Source::Usage), 200, 60),
        });
        for w in [1, 2, 10, 20, 21, 40, 60, 109, 110, 250] {
            for h in [1, 2, 5, 6, 7, 10, 29, 30, 70] {
                render(&mut front, w, h);
                render(&mut alerting(), w, h);
                render(&mut drilled, w, h);
                render(&mut tossing, w, h);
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

    fn status(state: &str) -> Reply {
        Reply {
            id: 1,
            tag: Tag::Status,
            result: Ok(json!({
                "state": state,
                "tip": "0123456789abcdef",
                "garden_root": "/g",
                "protocol_version": 1,
                "shared_key_divergence": null,
            })),
        }
    }

    fn fleet(agent: &str, held: &[&str]) -> ClientEvent {
        let held: Vec<_> = held
            .iter()
            .map(|p| json!({"queue": "default", "part": p, "reason": "human only"}))
            .collect();
        let reply = serde_json::from_value(json!({
            "state": "ready",
            "garden_root": "/g",
            "protocol_version": 1,
            "fleet_enabled": true,
            "paused": false,
            "policy": {
                "max_concurrent_agents": 2, "ctx_roll_pct": 50, "ctx_handoff_pct": 60,
                "session_5h_halt_pct": 85, "session_7d_halt_pct": 70
            },
            "agents": [{"id": "fx", "status": agent, "running": agent == "running"}],
            "held": held,
        }))
        .unwrap();
        ClientEvent::Event(softfig_protocol_growlightd::Event::FleetStatus {
            status: Box::new(reply),
        })
    }

    fn healthy() -> StageFront {
        let mut front = StageFront::new();
        front.apply_reply(100, status("unlocked"));
        front.apply_fleet(100, &fleet("running", &[]));
        front.expire(100);
        front
    }

    fn alerting() -> StageFront {
        let mut front = StageFront::new();
        front.apply_reply(100, status("locked"));
        front.apply_fleet(100, &fleet("crashed", &["task-9"]));
        front.expire(100);
        front
    }

    fn click(front: &mut StageFront, (y, x): (usize, usize), now: Instant) {
        let (x, y) = (x as u16, y as u16);
        front.mouse(mouse(MouseEventKind::Down(MouseButton::Left), x, y), now);
        front.mouse(mouse(MouseEventKind::Up(MouseButton::Left), x, y), now);
    }

    fn press(front: &mut StageFront, c: KeyCode) {
        front.key(KeyEvent::new(c, KeyModifiers::NONE));
    }

    /// The first row of the card of `s`, below the SYSTEMS heading.
    fn card_title(rows: &[String], s: Source) -> (usize, usize) {
        let top = find(rows, "SYSTEMS").0;
        let (y, x) = find(&rows[top..], &s.name().to_uppercase());
        (top + y, x)
    }

    #[test]
    fn a_healthy_overview_is_all_clear_with_a_card_per_fed_source() {
        let rows = render(&mut healthy(), 200, 62);
        find(&rows, "NEEDS YOU");
        find(&rows, "all clear");
        find(&rows, "unlocked · tip 0123456");
        find(&rows, "armed · 1/2 running");
        find(&rows, "as of <1m");
        for s in Source::ALL.into_iter().filter(|s| s.fed()) {
            card_title(&rows, s);
        }
    }

    #[test]
    fn an_alerting_overview_names_what_needs_you_and_why() {
        let mut front = alerting();
        let rows = render(&mut front, 200, 62);
        let needs = find(&rows, "NEEDS YOU").0;
        let systems = find(&rows, "SYSTEMS").0;
        let strip = &rows[needs..systems];
        let row = |title: &str, why: &str| {
            let (y, _) = find(strip, title);
            assert!(strip[y].contains(why), "{title}: {}", strip[y]);
            y
        };
        let keeperd = row("keeperd", "crit");
        let fx = row("agent fx", "failed");
        let held = row("task-9", "on you");
        assert!(keeperd < fx && fx < held, "loudest first: {strip:#?}");
        // The held part and the failed member explain their systems.
        assert!(!strip.iter().any(|r| r.contains("held parts")));
        assert!(!strip.iter().any(|r| r.contains("◆ fleet")));
        assert!(!rows.iter().any(|r| r.contains("all clear")));
    }

    #[test]
    fn every_key_metric_in_the_registry_has_a_card_row() {
        let rows = render(&mut healthy(), 200, 62);
        let below = &rows[find(&rows, "SYSTEMS").0..];
        for d in crate::stage::registry::REGISTRY.iter().filter(|d| d.key) {
            find(below, d.label);
        }
    }

    #[test]
    fn a_tap_selects_a_card_and_a_double_tap_drills_it() {
        for s in Source::ALL.into_iter().filter(|s| s.fed()) {
            let mut front = healthy();
            let rows = render(&mut front, 200, 62);
            let at = card_title(&rows, s);
            let t0 = Instant::now();
            click(&mut front, at, t0);
            assert_eq!(front.picked, Some(Subject::Source(s)));
            assert_eq!(front.pane.current(), Some(Subject::Source(s)));
            assert_eq!(front.pane.subject, Subject::Overview);
            render(&mut front, 200, 62);
            click(&mut front, at, t0 + Duration::from_millis(100));
            assert_eq!(front.pane.subject, Subject::Source(s));
            let rows = render(&mut front, 200, 62);
            find(&rows, "◂ back");
            press(&mut front, KeyCode::Esc);
            assert_eq!(front.pane.subject, Subject::Overview);
            assert_eq!(front.pane.current(), Some(Subject::Source(s)), "kept");
        }
    }

    #[test]
    fn tapping_the_selection_again_opens_it_once() {
        let mut front = healthy();
        let rows = render(&mut front, 200, 62);
        let at = card_title(&rows, Source::Fleet);
        let t0 = Instant::now();
        click(&mut front, at, t0);
        // Too late to be a double tap.
        let t1 = t0 + Duration::from_secs(1);
        click(&mut front, at, t1);
        assert_eq!(front.pane.subject, Subject::Source(Source::Fleet));
        // The quick tap after it opens nothing on the new view.
        render(&mut front, 200, 62);
        click(&mut front, at, t1 + Duration::from_millis(100));
        assert_eq!(front.back.len(), 1);
    }

    #[test]
    fn the_back_button_and_a_rail_pill_navigate() {
        let mut front = healthy();
        let rows = render(&mut front, 200, 62);
        let pill = find(&rows, Source::Usage.name());
        assert_eq!(pill.0, 0);
        click(&mut front, pill, Instant::now());
        assert_eq!(front.pane.subject, Subject::Source(Source::Usage));
        let rows = render(&mut front, 200, 62);
        click(&mut front, find(&rows, "back"), Instant::now());
        assert_eq!(front.pane.subject, Subject::Overview);
    }

    #[test]
    fn keys_move_between_cards_open_and_pop_one_level_at_a_time() {
        let mut front = alerting();
        render(&mut front, 200, 62);
        let first = front.pane.current().unwrap();
        assert_eq!(first, Subject::Source(Source::Keeperd));
        // Three NEEDS YOU rows, then the cards side by side.
        for _ in 0..3 {
            press(&mut front, KeyCode::Down);
        }
        assert_eq!(front.pane.current(), Some(Subject::Source(Source::Keeperd)));
        assert_eq!(front.pane.cursor, 3, "the card, not the strip row");
        press(&mut front, KeyCode::Char('l'));
        assert_eq!(
            front.pane.current(),
            Some(Subject::Source(Source::Growlightd))
        );
        press(&mut front, KeyCode::Char('k'));
        assert_eq!(front.pane.cursor, 2, "back up into the strip");
        press(&mut front, KeyCode::Char('j'));
        press(&mut front, KeyCode::Char('l'));
        press(&mut front, KeyCode::Enter);
        assert_eq!(front.pane.subject, Subject::Source(Source::Growlightd));
        render(&mut front, 200, 62);
        press(&mut front, KeyCode::Enter);
        assert!(matches!(front.pane.subject, Subject::Metric(_)));
        press(&mut front, KeyCode::Esc);
        assert_eq!(front.pane.subject, Subject::Source(Source::Growlightd));
        press(&mut front, KeyCode::Esc);
        press(&mut front, KeyCode::Esc);
        assert_eq!(front.pane.subject, Subject::Overview);
        assert!(!front.should_quit);
    }

    #[test]
    fn a_short_stage_scrolls_to_the_selection_and_by_wheel_and_drag() {
        let mut front = healthy();
        let rows = render(&mut front, 100, 16);
        let usage = Source::Usage.name().to_uppercase();
        assert!(!rows.iter().any(|r| r.contains(&usage)));
        for _ in 0..3 {
            press(&mut front, KeyCode::Right);
        }
        let rows = render(&mut front, 100, 16);
        find(&rows, &usage);
        assert!(front.pane.scroll > 0);

        let (y, x) = find(&rows, &usage);
        let (x, y) = (x as u16, y as u16);
        let now = Instant::now();
        front.mouse(mouse(MouseEventKind::ScrollUp, x, y), now);
        assert!(front.pane.scroll < front.pane.content_h - i32::from(front.pane.view_h));

        front.pane.scroll = 0;
        render(&mut front, 100, 16);
        let drag = MouseEventKind::Drag(MouseButton::Left);
        front.mouse(mouse(MouseEventKind::Down(MouseButton::Left), 5, 8), now);
        let later = now + Duration::from_millis(300);
        front.mouse(mouse(drag, 5, 7), later);
        front.mouse(mouse(drag, 5, 5), later);
        assert_eq!(front.pane.scroll, 3, "content follows the finger");
    }

    #[test]
    fn the_keeperd_age_redraws_only_when_its_text_changes() {
        let mut front = healthy();
        assert!(!front.expire(130));
        assert!(front.expire(170), "a minute old");
        assert!(!front.expire(200));
        find(&render(&mut front, 200, 62), "as of 1m");
    }

    // ─── the watch list ─────────────────────────────────────────────

    const W: u16 = 200;
    const H: u16 = 62;
    /// The first column of the watch list in a [`W`]-wide frame.
    const LIST: usize = 129;

    fn source(s: Source) -> Subject {
        Subject::Source(s)
    }

    /// Run the animations out and draw what they end on.
    fn settle(front: &mut StageFront, w: u16, h: u16) -> Vec<String> {
        render(front, w, h);
        while front.step(1.0) {
            render(front, w, h);
        }
        render(front, w, h)
    }

    /// Like [`find`], in the watch list only.
    fn in_list(rows: &[String], needle: &str) -> (usize, usize) {
        let list: Vec<String> = rows[3..]
            .iter()
            .map(|r| r.chars().skip(LIST).collect())
            .collect();
        let (y, x) = find(&list, needle);
        (y + 3, x + LIST)
    }

    /// The ★ or ✕ of the tile headed `title`: its button's second row.
    fn on_tile(rows: &[String], title: &str, glyph: char) -> (usize, usize) {
        let y = in_list(rows, title).0 + 1;
        let x = rows[y].chars().skip(LIST).position(|c| c == glyph);
        (
            y,
            LIST + x.unwrap_or_else(|| panic!("no {glyph}: {}", rows[y])),
        )
    }

    /// Stage subject, the list as it stands, and the pins.
    fn watched(front: &StageFront) -> (Subject, Vec<Subject>, Vec<Subject>) {
        (
            front.pane.subject,
            front.watch.order(&front.model, front.now),
            front.model.habits.pins.clone(),
        )
    }

    /// Press, hold for a moment, slide and let go.
    fn slide(front: &mut StageFront, from: (usize, usize), to: (usize, usize), now: Instant) {
        let at = |(y, x): (usize, usize)| (x as u16, y as u16);
        let ((x0, y0), (x1, y1)) = (at(from), at(to));
        let drag = MouseEventKind::Drag(MouseButton::Left);
        front.mouse(mouse(MouseEventKind::Down(MouseButton::Left), x0, y0), now);
        let later = now + Duration::from_millis(250);
        // The first cell of travel says which way the slide goes.
        let step =
            |a: u16, b: u16| (i32::from(a) + (i32::from(b) - i32::from(a)).signum() * 2) as u16;
        let first_y = if x0 == x1 { step(y0, y1) } else { y0 };
        front.mouse(mouse(drag, step(x0, x1), first_y), later);
        front.mouse(mouse(drag, x1, y1), later);
        front.mouse(mouse(MouseEventKind::Up(MouseButton::Left), x1, y1), later);
    }

    /// Put the stage's cursor on the card of `s` with the keys.
    fn select_card(front: &mut StageFront, s: Source) {
        render(front, W, H);
        for _ in 0..8 {
            press(front, KeyCode::Char('h'));
        }
        for _ in 0..8 {
            if front.pane.current() == Some(source(s)) {
                return;
            }
            press(front, KeyCode::Char('l'));
        }
        panic!("no card for {}", s.name());
    }

    fn select_tile(front: &mut StageFront, s: Source) {
        for _ in 0..8 {
            press(front, KeyCode::Char('k'));
        }
        for _ in 0..8 {
            if front.watch.cursor() == Some(source(s)) {
                return;
            }
            press(front, KeyCode::Char('j'));
        }
        panic!("no tile for {}", s.name());
    }

    /// Watch fleet and usage, pin fleet, dismiss usage, watch growlightd and
    /// give it the stage.
    fn expected() -> (Subject, Vec<Subject>, Vec<Subject>) {
        let fleet = source(Source::Fleet);
        (source(Source::Growlightd), vec![fleet], vec![fleet])
    }

    #[test]
    fn the_watch_list_works_by_finger() {
        let mut front = healthy();
        let t = Instant::now();
        let secs = |n| t + Duration::from_secs(n);
        let drop = (20, LIST + 30);
        for (n, s) in [Source::Fleet, Source::Usage].into_iter().enumerate() {
            let rows = settle(&mut front, W, H);
            slide(&mut front, card_title(&rows, s), drop, secs(n as u64));
        }
        let rows = settle(&mut front, W, H);
        click(&mut front, on_tile(&rows, "fleet", '☆'), secs(2));
        let rows = settle(&mut front, W, H);
        let (y, x) = in_list(&rows, "usage");
        slide(&mut front, (y, x), (y, x + 14), secs(3));
        let rows = settle(&mut front, W, H);
        slide(
            &mut front,
            card_title(&rows, Source::Growlightd),
            drop,
            secs(4),
        );
        let rows = settle(&mut front, W, H);
        let at = in_list(&rows, "growlightd");
        click(&mut front, at, secs(5));
        assert_eq!(front.pane.subject, Subject::Overview, "one tap selects");
        settle(&mut front, W, H);
        click(&mut front, at, secs(5) + Duration::from_millis(100));
        assert_eq!(front.modality(), Modality::Touch);
        assert_eq!(watched(&front), expected());
    }

    #[test]
    fn the_watch_list_works_by_mouse() {
        let mut front = healthy();
        let t = Instant::now();
        let secs = |n| t + Duration::from_secs(n);
        let hover = |front: &mut StageFront, now| {
            for x in 0..3 {
                front.mouse(mouse(MouseEventKind::Moved, x, 1), now);
            }
        };
        let drop = (20, LIST + 30);
        for (n, s) in [Source::Fleet, Source::Usage].into_iter().enumerate() {
            let rows = settle(&mut front, W, H);
            hover(&mut front, secs(n as u64));
            slide(&mut front, card_title(&rows, s), drop, secs(n as u64));
        }
        hover(&mut front, secs(2));
        let rows = settle(&mut front, W, H);
        click(&mut front, on_tile(&rows, "fleet", '☆'), secs(2));
        hover(&mut front, secs(3));
        let rows = settle(&mut front, W, H);
        click(&mut front, on_tile(&rows, "usage", '✕'), secs(3));
        hover(&mut front, secs(4));
        let rows = settle(&mut front, W, H);
        slide(
            &mut front,
            card_title(&rows, Source::Growlightd),
            drop,
            secs(4),
        );
        hover(&mut front, secs(5));
        let rows = settle(&mut front, W, H);
        let (y, x) = in_list(&rows, "growlightd");
        let right = MouseEventKind::Down(MouseButton::Right);
        front.mouse(mouse(right, x as u16, y as u16), secs(5));
        assert_eq!(front.modality(), Modality::Mouse);
        assert_eq!(watched(&front), expected());
    }

    #[test]
    fn the_watch_list_works_by_keys() {
        let mut front = healthy();
        for s in [Source::Fleet, Source::Usage] {
            select_card(&mut front, s);
            press(&mut front, KeyCode::Char('s'));
        }
        press(&mut front, KeyCode::Tab);
        assert!(front.watch.active);
        select_tile(&mut front, Source::Fleet);
        press(&mut front, KeyCode::Char('p'));
        select_tile(&mut front, Source::Usage);
        press(&mut front, KeyCode::Char('x'));
        press(&mut front, KeyCode::Esc);
        assert!(!front.watch.active, "Esc gives the keys back");
        select_card(&mut front, Source::Growlightd);
        press(&mut front, KeyCode::Char('s'));
        press(&mut front, KeyCode::Tab);
        press(&mut front, KeyCode::Enter);
        assert_eq!(watched(&front), expected());
        assert!(!front.watch.active);
        press(&mut front, KeyCode::Esc);
        assert_eq!(front.pane.subject, Subject::Overview);
    }

    /// Keeperd locked, a crashed member and a held part, all watched along
    /// with two quiet subjects.
    fn five_tiles() -> StageFront {
        let mut front = alerting();
        let fx = Subject::Agent(front.model.intern("fx"));
        let held = Subject::Held(front.model.intern("task-9"));
        let phone = Subject::Peer(front.model.intern("phone"));
        for s in [
            source(Source::Usage),
            held,
            source(Source::Keeperd),
            fx,
            phone,
        ] {
            front.watch_subject(s);
        }
        front
    }

    #[test]
    fn pinned_tiles_lead_and_the_rest_rank_by_attention() {
        let mut front = five_tiles();
        let fx = Subject::Agent(front.model.intern("fx"));
        let held = Subject::Held(front.model.intern("task-9"));
        let phone = Subject::Peer(front.model.intern("phone"));
        let (keeperd, usage) = (source(Source::Keeperd), source(Source::Usage));
        // Two quiet ones tie: the newest first.
        assert_eq!(watched(&front).1, [keeperd, fx, held, phone, usage]);
        front.pin(usage);
        front.pin(held);
        assert_eq!(watched(&front).1, [usage, held, keeperd, fx, phone]);
        front.pin(usage);
        assert_eq!(watched(&front).1, [held, keeperd, fx, phone, usage]);
        // Watching one twice adds nothing.
        front.watch_subject(phone);
        assert_eq!(front.watch.len(), 5);
        front.watch_subject(Subject::Overview);
        assert_eq!(front.watch.len(), 5);
    }

    #[test]
    fn a_five_tile_list() {
        let mut front = five_tiles();
        let held = Subject::Held(front.model.intern("task-9"));
        front.pin(held);
        press(&mut front, KeyCode::PageUp); // dense tiles
        let rows = settle(&mut front, W, H);
        let list: Vec<String> = rows[3..33]
            .iter()
            .map(|r| {
                r.chars()
                    .skip(LIST)
                    .collect::<String>()
                    .trim_end()
                    .to_string()
            })
            .collect();
        assert_eq!(list, FIVE_TILES, "\n{}", list.join("\n"));
    }

    const FIVE_TILES: [&str; 30] = [
        " WATCHING 5",
        "",
        "▌ ✦ task-9",
        "▌   growlightd · held part                                    ★     ✕",
        "▌ human only",
        "▌",
        "▌",
        "",
        "▌ ◆ keeperd",
        "▌   system                                                    ☆     ✕",
        "▌ LOCKED · garden read-only",
        "▌ ● key split                                     —",
        "▌",
        "",
        "▌ ◉ agent fx",
        "▌   fleet · agent                                             ☆     ✕",
        "▌ crashed",
        "▌ context —",
        "▌ claude",
        "",
        "▌ ⇄ phone",
        "▌   net · peer                                                ☆     ✕",
        "▌",
        "▌",
        "▌",
        "",
        "▌ ◔ usage",
        "▌   system                                                    ☆     ✕",
        "▌ 5h — · 7d —",
        "▌ ● claude 5h                                     —",
    ];

    #[test]
    fn a_tile_lights_when_its_attention_jumps() {
        let mut front = healthy();
        front.watch_subject(source(Source::Keeperd));
        settle(&mut front, W, H);
        assert!(!front.step(0.1), "at rest");
        front.apply_reply(101, status("locked"));
        assert!(front.step(0.1), "lit");
        assert!(!front.step(0.1), "stays lit without redrawing");
        assert!(front.step(1.0), "goes out");
        assert!(!front.step(0.1));
    }

    #[test]
    fn a_double_tap_means_the_tile_the_first_tap_selected() {
        let mut front = five_tiles();
        let rows = settle(&mut front, W, H);
        let t = Instant::now();
        // Grow the top tile, so that selecting a lower one shrinks it and
        // moves everything under it up.
        click(&mut front, in_list(&rows, "keeperd"), t);
        let rows = settle(&mut front, W, H);
        let at = in_list(&rows, "task-9");
        let later = t + Duration::from_secs(1);
        click(&mut front, at, later);
        let rows = settle(&mut front, W, H);
        assert_ne!(in_list(&rows, "task-9"), at, "it moved");
        click(&mut front, at, later + Duration::from_millis(100));
        let held = Subject::Held(front.model.intern("task-9"));
        assert_eq!(front.pane.subject, held);
    }

    #[test]
    fn tapping_the_close_button_twice_removes_one_tile_and_opens_none() {
        let mut front = five_tiles();
        let rows = settle(&mut front, W, H);
        let at = on_tile(&rows, "keeperd", '✕');
        let t = Instant::now();
        click(&mut front, at, t);
        settle(&mut front, W, H);
        click(&mut front, at, t + Duration::from_millis(100));
        assert_eq!(front.watch.len(), 4);
        assert_eq!(front.pane.subject, Subject::Overview);
    }

    #[test]
    fn a_pinned_tile_is_neither_dismissed_nor_taken_off_the_list() {
        let mut front = healthy();
        let fleet = source(Source::Fleet);
        front.watch_subject(fleet);
        front.pin(fleet);
        front.dismiss(fleet);
        assert_eq!(front.watch.len(), 1);
        front.promote(fleet);
        assert_eq!(front.pane.subject, fleet);
        assert_eq!(front.watch.len(), 1);
        press(&mut front, KeyCode::Esc);
        assert_eq!(front.pane.subject, Subject::Overview);
    }

    #[test]
    fn promoting_over_a_drilled_view_swaps_it_into_the_tile() {
        let mut front = healthy();
        let (fleet, usage) = (source(Source::Fleet), source(Source::Usage));
        front.watch_subject(usage);
        front.drill(fleet);
        front.promote(usage);
        assert_eq!(watched(&front), (usage, vec![fleet], vec![]));
        // Back down the stage skips nothing and repeats nothing.
        press(&mut front, KeyCode::Esc);
        assert_eq!(front.pane.subject, Subject::Overview);
        // The tile under the stage's own view goes back a level.
        front.drill(fleet);
        front.drill(usage);
        front.promote(fleet);
        assert_eq!(watched(&front), (fleet, vec![usage], vec![]));
        assert_eq!(front.back.len(), 1);
    }

    #[test]
    fn a_slide_that_stays_on_the_stage_tosses_nothing() {
        let mut front = healthy();
        let rows = settle(&mut front, W, H);
        let (y, x) = card_title(&rows, Source::Keeperd);
        slide(&mut front, (y, x), (y, x + 5), Instant::now());
        assert!(front.watch.is_empty());
        assert!(front.drag.is_none());
    }

    #[test]
    fn the_shelf_holds_chips_and_a_slide_down_dismisses_one() {
        let mut front = healthy();
        front.watch_subject(source(Source::Usage));
        front.watch_subject(source(Source::Fleet));
        let rows = settle(&mut front, 100, 40);
        let shelf = find(&rows, "WATCHING 2").0;
        let fleet = find(&rows[shelf + 1..], "fleet");
        let usage = find(&rows[shelf + 1..], "usage");
        assert_eq!(fleet.0, usage.0, "side by side");
        let from = (shelf + 1 + usage.0, usage.1);
        slide(&mut front, from, (from.0 + 2, from.1), Instant::now());
        assert_eq!(watched(&front).1, [source(Source::Fleet)]);
    }

    #[test]
    fn a_long_list_scrolls_by_wheel_drag_and_with_the_keys() {
        let mut front = five_tiles();
        settle(&mut front, W, 20);
        assert!(front.watch.scroll() > 0, "at the tile watched last");
        front.watch.scroll_to(0);
        let rows = settle(&mut front, W, 20);
        // A short frame has a one-row rail.
        let (y, x) = find(&rows, "WATCHING");
        let (x, y) = (x as u16, y as u16 + 4);
        front.mouse(mouse(MouseEventKind::ScrollDown, x, y), Instant::now());
        assert_eq!(front.watch.scroll(), 3);
        assert_eq!(front.pane.scroll, 0, "the stage stays");
        front.mouse(mouse(MouseEventKind::ScrollUp, x, y), Instant::now());
        slide(
            &mut front,
            (usize::from(y) + 5, usize::from(x)),
            (usize::from(y), usize::from(x)),
            Instant::now(),
        );
        assert_eq!(front.watch.scroll(), 5, "tiles follow the finger");
        press(&mut front, KeyCode::Tab);
        for _ in 0..4 {
            press(&mut front, KeyCode::Down);
        }
        let rows = settle(&mut front, W, 20);
        in_list(&rows, "usage");
    }
}
