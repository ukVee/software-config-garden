//! The watch list: live tiles in a column beside the stage (a shelf of chips
//! under it when narrow). ★-pinned tiles come first, the rest loudest first.
//!
//! Tiles are named by their [`Subject`], so a tile that moved is still the
//! same tile. Pins live in [`Habits`](super::model::Habits), not here. What a
//! tile takes to or from the stage is the front's business.
//!
//! This file is the list's state and what its tiles say; it draws nothing.
//! How the list looks is in `watch/draw.rs`, which reads the state and
//! reports its geometry back as a [`Geom`] for [`WatchList::fit`].

use super::model::{AgentState, Model, Subject};
use super::registry::Level;
use super::state::Anim;
use super::touch::contains;

mod draw;
pub use draw::{Geom, draw, geom};

/// The [`Hit::slot`](super::state::Hit::slot) of the list's own
/// [`Target::Pane`](super::state::Target::Pane); the stage's is 0.
/// A tile's hits carry its index in [`WatchList::subject`].
pub const PANE_SLOT: u16 = 1;

/// How long a tile stays lit, in seconds.
const FLASH_SECS: f32 = 0.8;
/// A rise in [`Model::attention`] that lights a tile: more than a system
/// turning from informational to a warning.
const JUMP: f32 = 20.0;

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
    /// Whether it was last fitted as a shelf of chips.
    shelf: bool,
    /// Bring the cursor's tile into sight at the next draw.
    follow: bool,
    /// What the drawing side last reported.
    geom: Geom,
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

    /// The subject behind a tile's [`Hit::slot`](super::state::Hit::slot).
    pub fn subject(&self, slot: u16) -> Option<Subject> {
        self.tiles.get(usize::from(slot)).map(|t| t.subject)
    }

    /// Whether a point is on the list as last drawn.
    pub fn covers(&self, x: u16, y: u16) -> bool {
        contains(self.geom.area, x, y)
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
        i32::from(self.geom.page / 2)
    }

    /// Scroll by `d`; the next draw clamps it. Returns whether it moved.
    pub fn scroll_by(&mut self, d: i32) -> bool {
        self.scroll_to(self.scroll + d)
    }

    pub fn scroll_to(&mut self, to: i32) -> bool {
        let max = self.content() - i32::from(self.geom.view.max(1));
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
    fn layout(&mut self, m: &Model, now: i64) {
        let view = i32::from(self.geom.view);
        let mut at = 0;
        for s in self.order(m, now) {
            let focused = self.active && self.cursor == Some(s);
            let (rest, grown) = self.geom.tile;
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

    /// Take the geometry the drawing side reported for this frame (see
    /// [`geom`]) and give every tile its slot in it. Call before [`draw`].
    pub fn fit(&mut self, g: Geom, m: &Model, now: i64) {
        if self.shelf != g.shelf {
            self.shelf = g.shelf;
            self.scroll = 0;
            for t in &mut self.tiles {
                t.placed = false;
            }
        }
        self.geom = g;
        if g.area.height > 0 && !self.is_empty() {
            self.layout(m, now);
        }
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
        Subject::Holds if m.human_only_holds().is_empty() => Level::Ok,
        Subject::Holds => Level::Warn,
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
        Subject::Holds => "holds",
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
        Subject::Holds => m.holds_brief(),
        Subject::Event(id) => m.event(id).map_or_else(String::new, |e| e.body.clone()),
        Subject::Overview | Subject::Peer(_) | Subject::Notifs => String::new(),
    }
}

fn held_reason(m: &Model, part: &str) -> String {
    m.fleet()
        .and_then(|f| f.held.iter().find(|h| h.part == part))
        .map_or_else(|| "no longer held".into(), |h| h.reason.clone())
}

#[cfg(test)]
mod tests {
    //! The list's state, driven without drawing: geometry goes in as a
    //! [`Geom`], as the drawing side would report it.

    use ratatui::layout::Rect;

    use super::*;
    use crate::stage::registry::Source;

    fn three() -> (WatchList, Model) {
        let m = Model::default();
        let mut w = WatchList::default();
        for s in [Source::Usage, Source::Fleet, Source::Keeperd] {
            assert!(w.add(Subject::Source(s), &m, 0));
        }
        (w, m)
    }

    /// A column 14 rows tall whose tiles are seen through 12 rows.
    fn column() -> Geom {
        Geom {
            area: Rect::new(2, 3, 30, 14),
            shelf: false,
            view: 12,
            page: 14,
            tile: (5, 10),
        }
    }

    #[test]
    fn tiles_take_the_reported_lengths_and_scrolling_stays_within_them() {
        let (mut w, m) = three();
        w.fit(column(), &m, 0);
        // Three resting tiles of 5 with a gap of 1 between them.
        assert_eq!(w.content(), 17);
        assert!((0..=5).contains(&w.scroll()));
        w.scroll_to(99);
        assert_eq!(w.scroll(), 17 - 12, "the last tile ends the view");
        w.scroll_to(-4);
        assert_eq!(w.scroll(), 0);
        assert_eq!(w.page(), 7, "half the column");
        assert!(w.covers(2, 3) && w.covers(31, 16));
        assert!(!w.covers(32, 3) && !w.covers(2, 17));
    }

    #[test]
    fn the_tile_under_the_keys_grows_to_the_reported_length() {
        let (mut w, m) = three();
        w.active = true;
        w.select(Subject::Source(Source::Fleet));
        w.fit(column(), &m, 0);
        assert_eq!(w.content(), 5 + 5 + 10 + 2);
        assert_eq!(w.cursor(), Some(Subject::Source(Source::Fleet)));
    }

    #[test]
    fn turning_into_a_shelf_starts_from_the_left() {
        let (mut w, m) = three();
        w.fit(column(), &m, 0);
        w.scroll_to(5);
        let shelf = Geom {
            area: Rect::new(0, 20, 60, 3),
            shelf: true,
            view: 48,
            page: 48,
            tile: (33, 33),
        };
        w.fit(shelf, &m, 0);
        assert!(w.shelf());
        assert_eq!(w.content(), 3 * 33 + 2);
        assert!(w.scroll() <= 3 * 33 + 2 - 48);
        assert_eq!(w.page(), 24);
    }

    #[test]
    fn an_empty_or_flat_list_lays_nothing_out() {
        let (mut w, m) = three();
        w.fit(
            Geom {
                area: Rect::new(0, 0, 30, 0),
                ..column()
            },
            &m,
            0,
        );
        assert_eq!(w.content(), 0, "no slot without rows to draw in");
        let mut empty = WatchList::default();
        empty.fit(column(), &m, 0);
        assert!(empty.is_empty() && empty.content() == 0);
    }
}
