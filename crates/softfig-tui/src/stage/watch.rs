//! The watch list: live tiles in a column beside the stage (a shelf of chips
//! under it when narrow). ★-pinned tiles come first, the rest loudest first.
//!
//! Tiles are named by their [`Subject`], so a tile that moved is still the
//! same tile. Pins live in [`Habits`](super::model::Habits), not here. What a
//! tile takes to or from the stage is the front's business.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::Color;

use super::kit::{
    Anim, Hit, Hits, Target, Theme, blit_xy, button, chart, clear, fg, fgb, on, put, put_c, vrule,
    wrap,
};
use super::model::{AgentState, Model, NO_READING, Subject};
use super::overview::{View, metric_row};
use super::registry::{Level, key_metrics_of, metrics_of};
use super::touch::{Modality, contains};

/// The [`Hit::slot`] of the list's own [`Target::Pane`]; the stage's is 0.
/// A tile's hits carry its index in [`WatchList::subject`].
pub const PANE_SLOT: u16 = 1;

/// A chip's width on the shelf.
const CHIP_W: u16 = 33;
/// The shelf's label column, on a shelf at least [`LABELLED`] wide.
const LABEL_W: u16 = 12;
const LABELLED: u16 = 60;
/// Tile heights: (at rest, with the keys or the pointer on it).
const DENSE_H: (u16, u16) = (5, 10);
const TOUCH_H: (u16, u16) = (7, 15);
/// How long a tile stays lit, in seconds.
const FLASH_SECS: f32 = 0.8;
/// A rise in [`Model::attention`] that lights a tile: more than a system
/// turning from informational to a warning.
const JUMP: f32 = 20.0;
/// The window a tile's chart covers, in seconds.
const CHART_SECS: i64 = 1800;

#[derive(Debug)]
struct Tile {
    subject: Subject,
    /// Offset and size along the list: rows in the column, cells on the shelf.
    pos: Anim,
    len: Anim,
    /// Whether it has a slot to animate from.
    placed: bool,
    flash: f32,
    last_att: f32,
}

#[derive(Debug, Default)]
pub struct WatchList {
    /// Newest first; [`Self::order`] is the order on screen.
    tiles: Vec<Tile>,
    cursor: Option<Subject>,
    /// Whether the keys are on the list and not on the stage.
    pub active: bool,
    scroll: i32,
    shelf: bool,
    /// Bring the cursor's tile into sight at the next draw.
    follow: bool,
    area: Rect,
}

impl WatchList {
    pub fn len(&self) -> usize {
        self.tiles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tiles.is_empty()
    }

    pub fn cursor(&self) -> Option<Subject> {
        self.cursor
    }

    /// Whether the list was last drawn as the shelf.
    pub fn shelf(&self) -> bool {
        self.shelf
    }

    pub fn scroll(&self) -> i32 {
        self.scroll
    }

    /// The subject behind a tile's [`Hit::slot`].
    pub fn subject(&self, slot: u16) -> Option<Subject> {
        self.tiles.get(usize::from(slot)).map(|t| t.subject)
    }

    /// Whether a point is on the list as last drawn.
    pub fn covers(&self, x: u16, y: u16) -> bool {
        contains(self.area, x, y)
    }

    fn index(&self, s: Subject) -> Option<usize> {
        self.tiles.iter().position(|t| t.subject == s)
    }

    /// The subjects as they stand on screen: pinned ones in the order they were
    /// pinned, then by attention, the newest first among equals.
    pub fn order(&self, m: &Model, now: i64) -> Vec<Subject> {
        let pin = |s: Subject| {
            let at = m.habits.pins.iter().position(|p| *p == s);
            at.unwrap_or(usize::MAX)
        };
        let mut ranked: Vec<(usize, f32, Subject)> = self
            .tiles
            .iter()
            .map(|t| {
                let p = pin(t.subject);
                let att = if p == usize::MAX {
                    m.attention(t.subject, now)
                } else {
                    0.0
                };
                (p, att, t.subject)
            })
            .collect();
        ranked.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.total_cmp(&a.1)));
        ranked.into_iter().map(|(_, _, s)| s).collect()
    }

    pub fn holds(&self, s: Subject) -> bool {
        self.index(s).is_some()
    }

    /// Add a tile for `s` and put the cursor on it. Returns `false` when there
    /// was one already, which then lights up.
    pub fn add(&mut self, s: Subject, m: &Model, now: i64) -> bool {
        self.cursor = Some(s);
        self.follow = true;
        if self.index(s).is_some() {
            self.flash(s);
            return false;
        }
        self.tiles.insert(0, Self::tile(s, m, now));
        true
    }

    /// Bring back a tile of an earlier run: unlit, and the cursor stays.
    pub fn restore(&mut self, s: Subject, m: &Model) {
        if self.index(s).is_none() {
            let tile = Tile {
                flash: 0.0,
                ..Self::tile(s, m, 0)
            };
            self.tiles.push(tile);
        }
    }

    fn tile(s: Subject, m: &Model, now: i64) -> Tile {
        Tile {
            subject: s,
            pos: Anim::with_speed(0.0, 12.0),
            len: Anim::with_speed(0.0, 14.0),
            placed: false,
            flash: FLASH_SECS,
            last_att: m.attention(s, now),
        }
    }

    pub fn flash(&mut self, s: Subject) {
        if let Some(i) = self.index(s) {
            self.tiles[i].flash = FLASH_SECS;
        }
    }

    /// Drop the tile of `s`. The cursor moves to the tile that takes its place
    /// on screen; an empty list gives the keys back to the stage.
    pub fn remove(&mut self, s: Subject, m: &Model, now: i64) {
        let order = self.order(m, now);
        let Some(i) = self.index(s) else {
            return;
        };
        self.tiles.remove(i);
        if self.cursor == Some(s) {
            let at = order.iter().position(|o| *o == s).unwrap_or(0);
            let next = order.get(at + 1).or_else(|| order.get(at.wrapping_sub(1)));
            self.cursor = next.copied();
            self.follow = true;
        }
        self.active &= !self.tiles.is_empty();
    }

    /// The tile of `out` now shows `into`, which left the stage. It just goes
    /// when `into` has a tile already.
    pub fn swap(&mut self, out: Subject, into: Subject, m: &Model, now: i64) {
        if self.index(into).is_some() {
            self.remove(out, m, now);
            return;
        }
        let Some(i) = self.index(out) else {
            return;
        };
        let old = &self.tiles[i];
        let tile = Tile {
            pos: old.pos,
            len: old.len,
            placed: old.placed,
            ..Self::tile(into, m, now)
        };
        self.tiles[i] = tile;
        if self.cursor == Some(out) {
            self.cursor = Some(into);
        }
    }

    /// Move the keys and the cursor to the tile of `s`.
    pub fn select(&mut self, s: Subject) {
        self.active = true;
        self.cursor = Some(s);
        self.follow = true;
    }

    /// Move the keys to the list. Returns `false` when it has no tile.
    pub fn focus(&mut self, m: &Model, now: i64) -> bool {
        let on = self.cursor.filter(|s| self.index(*s).is_some());
        match on.or_else(|| self.order(m, now).first().copied()) {
            Some(s) => {
                self.select(s);
                true
            }
            None => false,
        }
    }

    pub fn move_cursor(&mut self, d: i32, m: &Model, now: i64) {
        let order = self.order(m, now);
        if order.is_empty() {
            return;
        }
        let at = order.iter().position(|s| Some(*s) == self.cursor);
        let to = (at.unwrap_or(0) as i32 + d).clamp(0, order.len() as i32 - 1);
        self.cursor = Some(order[to as usize]);
        self.follow = true;
    }

    /// Half a screen of the list, for PageUp/PageDown.
    pub fn page(&self) -> i32 {
        let view = if self.shelf {
            self.view()
        } else {
            self.area.height
        };
        i32::from(view / 2)
    }

    /// Scroll by `d`; the next draw clamps it. Returns whether it moved.
    pub fn scroll_by(&mut self, d: i32) -> bool {
        self.scroll_to(self.scroll + d)
    }

    pub fn scroll_to(&mut self, to: i32) -> bool {
        let max = self.content() - i32::from(self.view().max(1));
        let to = to.clamp(0, max.max(0));
        std::mem::replace(&mut self.scroll, to) != to
    }

    /// The length of all the tiles with the gaps between them.
    fn content(&self) -> i32 {
        self.tiles
            .iter()
            .map(|t| (t.pos.target + t.len.target) as i32)
            .max()
            .unwrap_or(0)
    }

    /// The length the tiles are seen through.
    fn view(&self) -> u16 {
        let r = tiles_area(self.area, self.shelf);
        if self.shelf { r.width } else { r.height }
    }

    /// Advance the animations by `dt` seconds and light the tiles whose
    /// attention jumped. Returns whether the frame changed.
    pub fn step(&mut self, m: &Model, now: i64, dt: f32) -> bool {
        let mut changed = false;
        for t in &mut self.tiles {
            let att = m.attention(t.subject, now);
            if att > t.last_att + JUMP {
                t.flash = FLASH_SECS;
                changed = true;
            }
            t.last_att = att;
            if t.flash > 0.0 {
                // Only a flash's two ends change the frame.
                t.flash = (t.flash - dt).max(0.0);
                changed |= t.flash == 0.0;
            }
            changed |= t.pos.step(dt) | t.len.step(dt);
        }
        changed
    }

    /// Give every tile its slot.
    fn layout(&mut self, m: &Model, now: i64, dense: bool) {
        let view = i32::from(self.view());
        let chip = CHIP_W.min(self.view());
        let mut at = 0;
        for s in self.order(m, now) {
            let focused = self.active && self.cursor == Some(s);
            let (rest, grown) = match (self.shelf, dense) {
                (true, _) => (chip, chip),
                (false, true) => DENSE_H,
                (false, false) => TOUCH_H,
            };
            let len = if focused { grown } else { rest };
            if self.follow && self.cursor == Some(s) {
                if at < self.scroll {
                    self.scroll = at;
                } else if at + i32::from(len) > self.scroll + view {
                    self.scroll = at + i32::from(len) - view;
                }
            }
            if let Some(i) = self.index(s) {
                let t = &mut self.tiles[i];
                if t.placed {
                    t.pos.set(at as f32);
                    t.len.set(f32::from(len));
                } else {
                    t.pos.snap(at as f32);
                    t.len.snap(f32::from(len));
                    t.placed = true;
                }
            }
            at += i32::from(len) + 1;
        }
        self.follow = false;
        self.scroll = self.scroll.clamp(0, (at - 1 - view).max(0));
    }

    /// Draw the list into `r` and record its hits. `drag` is a tile being slid
    /// out, and how far.
    pub fn draw(
        &mut self,
        buf: &mut Buffer,
        r: Rect,
        shelf: bool,
        v: &View,
        drag: Option<(Subject, i32)>,
        hits: &mut Hits<Subject>,
    ) {
        if self.shelf != shelf {
            self.shelf = shelf;
            self.scroll = 0;
            for t in &mut self.tiles {
                t.placed = false;
            }
        }
        self.area = r;
        if r.height == 0 {
            return;
        }
        let th = v.th;
        clear(buf, r, th.bg);
        hits.push(
            r,
            Hit {
                slot: PANE_SLOT,
                t: Target::Pane,
            },
        );
        let title = format!("WATCHING {}", self.len());
        // Over the column; beside the chips on the shelf, if there is room.
        if !shelf {
            put(
                buf,
                r.x + 1,
                r.y,
                r.width.saturating_sub(2),
                &title,
                fgb(th.accent),
            );
        } else if r.width >= LABELLED {
            let y = r.y + r.height / 2;
            put(buf, r.x + 1, y, LABEL_W - 1, &title, fgb(th.accent));
        }
        if self.is_empty() {
            empty(buf, r, v);
            return;
        }
        self.layout(v.scene.model, v.scene.now, !v.scene.finger);
        let area = tiles_area(r, shelf);
        if area.height == 0 {
            return;
        }
        for s in self.order(v.scene.model, v.scene.now) {
            let Some(i) = self.index(s) else {
                continue;
            };
            let t = &self.tiles[i];
            let at = t.pos.value().round() as i32 - self.scroll;
            let len = t.len.value().round().max(0.0) as u16;
            let (w, h) = if shelf {
                (len, area.height.min(3))
            } else {
                (area.width, len)
            };
            if w < 8 || h == 0 {
                continue;
            }
            let (mut dx, mut dy) = if shelf { (at, 0) } else { (0, at) };
            if let Some((_, d)) = drag.filter(|(dragged, _)| *dragged == s) {
                if shelf {
                    dy += d.max(0);
                } else {
                    dx += d;
                }
            }
            let whole = Rect::new(area.x, area.y, w, h);
            let mut tmp = Buffer::empty(whole);
            let mut zones: Hits<Subject> = Hits::default();
            let tile = TileView {
                subject: s,
                slot: u16::try_from(i).unwrap_or(u16::MAX),
                focused: self.active && self.cursor == Some(s),
                lit: t.flash > 0.0,
                shelf,
            };
            tile.draw(&mut tmp, whole, v, &mut zones);
            blit_xy(buf, &tmp, dx, dy, area);
            hits.extend_shifted(&zones, dx, dy, area);
        }
    }
}

/// Where the tiles go in a list drawn into `r`: right of the label on the
/// shelf, two rows under the header in the column.
fn tiles_area(r: Rect, shelf: bool) -> Rect {
    if shelf {
        let label = if r.width >= LABELLED { LABEL_W } else { 0 };
        return Rect {
            x: r.x + label,
            width: r.width - label,
            ..r
        };
    }
    let head = 2.min(r.height);
    Rect {
        y: r.y + head,
        height: r.height - head,
        ..r
    }
}

fn empty(buf: &mut Buffer, r: Rect, v: &View) {
    let th = v.th;
    if r.height < 2 {
        return;
    }
    let y = r.y + r.height / 2;
    put_c(buf, r, y, "nothing watched yet", fg(th.sub));
    if y + 1 < r.y + r.height {
        let how = match v.scene.modality {
            Modality::Touch => "hold a card and slide it here",
            Modality::Mouse => "drag a card here",
            Modality::Keys => "s watches the selected card",
        };
        put_c(buf, r, y + 1, how, fg(th.dim));
    }
}

/// How loud a tile's subject is. Movement alone colours nothing.
fn level_of(m: &Model, s: Subject) -> Level {
    match s {
        Subject::Metric(i) => m.level(i),
        Subject::Source(src) => m.health(src),
        Subject::Agent(id) => m.agent(id).map_or(Level::Ok, |a| match a.state() {
            AgentState::Failed => Level::Crit,
            AgentState::Waiting => Level::Warn,
            AgentState::Running | AgentState::Idle => Level::Ok,
        }),
        Subject::Held(_) => Level::Warn,
        Subject::Event(id) => m.event(id).map_or(Level::Ok, |e| e.level),
        Subject::Overview | Subject::Peer(_) | Subject::Notifs => Level::Ok,
    }
}

fn kind_line(m: &Model, s: Subject) -> String {
    let kind = match s {
        Subject::Overview => "overview",
        Subject::Source(_) => return "system".into(),
        Subject::Metric(_) => "metric",
        Subject::Agent(_) => "agent",
        Subject::Peer(_) => "peer",
        Subject::Held(_) => "held part",
        Subject::Event(_) => "event",
        Subject::Notifs => "notifications",
    };
    match m.source_of(s) {
        Some(src) => format!("{} · {kind}", src.name()),
        None => kind.into(),
    }
}

/// One line that says what a chip's subject is doing.
fn brief(m: &Model, s: Subject) -> String {
    match s {
        Subject::Metric(i) => m.full(i),
        Subject::Source(src) => m.summary(src),
        Subject::Agent(id) => m.agent(id).map_or_else(
            || "left the fleet".into(),
            |a| match a.ctx {
                Some(c) => format!("{} · ctx {c}%", a.status),
                None => a.status.clone(),
            },
        ),
        Subject::Held(id) => held_reason(m, m.name(id)),
        Subject::Event(id) => m.event(id).map_or_else(String::new, |e| e.body.clone()),
        Subject::Overview | Subject::Peer(_) | Subject::Notifs => String::new(),
    }
}

fn held_reason(m: &Model, part: &str) -> String {
    m.fleet()
        .and_then(|f| f.held.iter().find(|h| h.part == part))
        .map_or_else(|| "no longer held".into(), |h| h.reason.clone())
}

/// One tile being painted.
struct TileView {
    subject: Subject,
    slot: u16,
    focused: bool,
    lit: bool,
    shelf: bool,
}

impl TileView {
    fn hit(&self, t: Target<Subject>) -> Hit<Subject> {
        Hit { slot: self.slot, t }
    }

    fn draw(&self, buf: &mut Buffer, r: Rect, v: &View, hits: &mut Hits<Subject>) {
        let (m, th, s) = (v.scene.model, v.th, self.subject);
        let bg = if self.focused { th.sel } else { th.raised };
        clear(buf, r, bg);
        hits.push(r, self.hit(Target::Slot));
        let src = m.source_of(s);
        let own = src.map_or(th.accent, |x| th.source(x));
        let level = level_of(m, s);
        let stripe = if self.lit {
            th.accent
        } else if level >= Level::Warn {
            th.level(level)
        } else {
            own
        };
        vrule(buf, r.x, r.y, r.height, on(stripe, bg), "▌");

        // ★ and ✕: finger-sized, narrower on the shelf.
        let (bw, bh) = if self.shelf {
            (3, r.height)
        } else {
            (5, 2.min(r.height))
        };
        let face = if self.focused { th.raised } else { th.surface };
        let pinned = m.habits.pinned(s);
        let right = r.x + r.width;
        let close = Rect::new(right.saturating_sub(bw), r.y, bw, bh);
        let pin = Rect::new(right.saturating_sub(2 * bw + 1), r.y, bw, bh);
        let (star, sc) = if pinned {
            ("★", th.warn)
        } else {
            ("☆", th.sub)
        };
        // Drawn as for touch: the keys are on the hint bar, not on each tile.
        let touch = Modality::Touch;
        button(buf, close, "✕", "", None, th.crit, face, touch, th);
        button(buf, pin, star, "", None, sc, face, touch, th);
        hits.push(close, self.hit(Target::SlotClose));
        hits.push(pin, self.hit(Target::Pin(s)));

        let icon = src.map_or("◆", |x| x.icon());
        put(buf, r.x + 2, r.y, 2, icon, fgb(own));
        let tw = r.width.saturating_sub(2 * bw + 6);
        let tc = if self.lit { th.accent } else { th.text };
        put(buf, r.x + 4, r.y, tw, &m.title(s), fgb(tc));
        if r.height < 2 {
            return;
        }
        if self.shelf {
            // Left of the buttons, which are as tall as the chip.
            let w = r.width.saturating_sub(2 * bw + 4);
            let style = body_style(th, level);
            put(buf, r.x + 2, r.y + 1, w, &brief(m, s), style);
            if r.height > 2 {
                put(buf, r.x + 2, r.y + 2, w, &kind_line(m, s), fg(th.sub));
            }
            return;
        }
        put(buf, r.x + 4, r.y + 1, tw, &kind_line(m, s), fg(th.sub));
        let body = Rect::new(
            r.x + 2,
            r.y + 2,
            r.width.saturating_sub(3),
            r.height.saturating_sub(2),
        );
        if body.height > 0 {
            self.body(buf, body, v, bg);
        }
    }

    fn body(&self, buf: &mut Buffer, r: Rect, v: &View, bg: Color) {
        let (m, th, s) = (v.scene.model, v.th, self.subject);
        let row = |k: u16| Rect::new(r.x, r.y + k, r.width, 1);
        match s {
            Subject::Metric(i) => {
                metric_row(buf, row(0), v, i);
                let d = m.def(i);
                let level = m.level(i);
                let color = if level >= Level::Warn {
                    th.level(level)
                } else {
                    th.source(d.source)
                };
                let plot = Rect::new(r.x, r.y + 1, r.width, r.height - 1);
                let points = m.hist(i, v.scene.now, CHART_SECS, usize::from(r.width));
                chart(buf, plot, &points, th, color, bg, &d, "-30m");
            }
            Subject::Source(src) => {
                put(buf, r.x, r.y, r.width, &m.summary(src), fg(th.body));
                let metrics = if self.focused {
                    metrics_of(src)
                } else {
                    key_metrics_of(src)
                };
                let room = usize::from(r.height - 1);
                for (k, i) in metrics.into_iter().take(room).enumerate() {
                    metric_row(buf, row(1 + k as u16), v, i);
                }
            }
            Subject::Agent(id) => {
                let Some(a) = m.agent(id) else {
                    put(buf, r.x, r.y, r.width, "left the fleet", fg(th.sub));
                    return;
                };
                let ctx = a.ctx.map_or_else(|| NO_READING.into(), |c| format!("{c}%"));
                let mut lines = vec![a.status.clone(), format!("context {ctx}")];
                lines.push(match &a.model {
                    Some(model) => format!("{} · {model}", a.backend),
                    None => a.backend.clone(),
                });
                lines.extend(a.activity.as_ref().map(|x| x.text.clone()));
                let level = level_of(m, s);
                for (k, line) in lines.iter().take(usize::from(r.height)).enumerate() {
                    let st = if k == 0 {
                        body_style(th, level)
                    } else {
                        fg(th.body)
                    };
                    put(buf, r.x, r.y + k as u16, r.width, line, st);
                }
            }
            Subject::Held(_)
            | Subject::Event(_)
            | Subject::Peer(_)
            | Subject::Notifs
            | Subject::Overview => {
                let text = brief(m, s);
                let lines = wrap(&text, usize::from(r.width));
                for (k, line) in lines.iter().take(usize::from(r.height)).enumerate() {
                    let y = r.y + k as u16;
                    put(buf, r.x, y, r.width, line, body_style(th, level_of(m, s)));
                }
            }
        }
    }
}

fn body_style(th: &Theme, level: Level) -> ratatui::style::Style {
    fg(if level >= Level::Warn {
        th.level(level)
    } else {
        th.body
    })
}
