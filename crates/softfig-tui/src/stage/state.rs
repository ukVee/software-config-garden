//! The stage's non-visual vocabulary: what a hit stands for, a hint's words,
//! the toast's text and timer, scrollable panes, layout flow and easing.
//!
//! No `Buffer`, `Style`, `Color` or `Theme`: how these look is in
//! [`super::kit`].

use ratatui::layout::Rect;

use super::model::Act;
use super::registry::Source;
use super::touch::HitMap;

// ─── hit vocabulary ──────────────────────────────────────────────────

/// What a recorded zone stands for. `S` is the subject a row/card/cell opens;
/// the stage front instantiates it with its own subject type.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Target<S> {
    /// A row/card/cell that stands for a subject.
    Open(S),
    Range(u8),
    /// A dock or sheet action.
    Act(Act),
    Pin(S),
    /// A source's rail pill or card.
    Source(Source),
    /// Front-defined region (column, tile, page, sheet) — see `Hit::slot`.
    Slot,
    SlotClose,
    Pane,
    Handle,
    Scrim,
    Close,
    Back,
    Menu,
    Cmd(u16),
    Confirm,
    Cancel,
    Dismiss,
    Ui(UiCmd),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiCmd {
    Quit,
    Watch,
    Notifs,
    /// Give the sheet's subject the stage.
    Stage,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Hit<S> {
    pub slot: u16,
    pub t: Target<S>,
}

pub type Hits<S> = HitMap<Hit<S>>;

// ─── hints and the toast ─────────────────────────────────────────────

#[derive(Clone, Copy, Debug)]
pub struct Hint {
    pub key: &'static str,
    pub touch: &'static str,
    pub mouse: &'static str,
    pub label: &'static str,
}

pub const fn hint(
    key: &'static str,
    touch: &'static str,
    mouse: &'static str,
    label: &'static str,
) -> Hint {
    Hint {
        key,
        touch,
        mouse,
        label,
    }
}

#[derive(Clone, Debug, Default)]
pub struct Toast {
    pub msg: String,
    pub ttl: f32,
}

impl Toast {
    pub fn show(&mut self, s: impl Into<String>) {
        self.msg = s.into();
        self.ttl = 2.6;
    }
    pub fn step(&mut self, dt: f32) -> bool {
        if self.ttl > 0.0 {
            self.ttl -= dt;
            true
        } else {
            false
        }
    }
}

// ─── panes: scrollable subject views ─────────────────────────────────

#[derive(Clone, Debug)]
pub struct Pane<S> {
    pub subject: S,
    pub scroll: i32,
    pub cursor: usize,
    pub range: u8,
    pub items: Vec<S>,
    pub item_y: Vec<(i32, u16)>,
    pub content_h: i32,
    pub view_h: u16,
    pub follow: bool,
}

pub const RANGES: [(&str, usize); 3] = [("30m", 30), ("2h", 120), ("6h", 360)];

impl<S: Copy + PartialEq> Pane<S> {
    pub fn new(subject: S) -> Self {
        Pane {
            subject,
            scroll: 0,
            cursor: 0,
            range: 1,
            items: Vec::new(),
            item_y: Vec::new(),
            content_h: 0,
            view_h: 0,
            follow: false,
        }
    }
    /// Tap semantics: select the row; returns true if it was already selected.
    pub fn select(&mut self, s: S) -> bool {
        match self.items.iter().position(|x| *x == s) {
            Some(i) => {
                let was = self.cursor == i;
                self.cursor = i;
                was
            }
            None => false,
        }
    }
    pub fn move_cursor(&mut self, d: i32) {
        if self.items.is_empty() {
            return;
        }
        self.cursor = (self.cursor as i32 + d).clamp(0, self.items.len() as i32 - 1) as usize;
        self.follow = true;
    }
    /// Take where the drawing side put the items: each one's subject, top row
    /// and height, the rows they all take and the rows they are seen through.
    /// The cursor stays on the same subject when rows above it come and go,
    /// and a pending follow brings it into sight.
    pub fn fit(
        &mut self,
        items: impl IntoIterator<Item = (S, i32, u16)>,
        content_h: i32,
        view_h: u16,
    ) {
        let selected = self.current();
        self.items.clear();
        self.item_y.clear();
        for (s, y, h) in items {
            self.items.push(s);
            self.item_y.push((y, h));
        }
        let kept = self
            .items
            .iter()
            .enumerate()
            .filter(|(_, s)| Some(**s) == selected)
            .min_by_key(|(i, _)| i.abs_diff(self.cursor))
            .map(|(i, _)| i);
        self.cursor = kept.unwrap_or_else(|| self.cursor.min(self.items.len().saturating_sub(1)));
        self.content_h = content_h;
        self.view_h = view_h;
        if self.follow {
            self.follow = false;
            if let Some(&(y, h)) = self.item_y.get(self.cursor) {
                // Keep the heading above the first row in sight.
                if y - 2 < self.scroll {
                    self.scroll = y - 2;
                } else if y + i32::from(h) > self.scroll + i32::from(view_h) {
                    // A block taller than the view shows from its top.
                    self.scroll = (y + i32::from(h) - i32::from(view_h)).min(y);
                }
            }
        }
        self.scroll_by(0);
    }

    pub fn current(&self) -> Option<S> {
        self.items.get(self.cursor).copied()
    }
    pub fn scroll_by(&mut self, d: i32) {
        let max = (self.content_h - self.view_h as i32).max(0);
        self.scroll = (self.scroll + d).clamp(0, max);
    }
    pub fn cycle_range(&mut self) {
        self.range = (self.range + 1) % RANGES.len() as u8;
    }
}

pub struct Flow {
    pub area: Rect,
    pub y: i32,
    pub scroll: i32,
}

impl Flow {
    pub fn new(area: Rect, scroll: i32) -> Self {
        Flow { area, y: 0, scroll }
    }
    /// Reserve `h` rows; returns the on-screen rect when fully visible.
    pub fn alloc(&mut self, h: u16) -> Option<Rect> {
        let vy = self.y - self.scroll;
        self.y += h as i32;
        if vy < 0 || vy + h as i32 > self.area.height as i32 {
            return None;
        }
        Some(Rect {
            x: self.area.x,
            y: self.area.y + vy as u16,
            width: self.area.width,
            height: h,
        })
    }
    pub fn gap(&mut self, h: u16) {
        self.y += h as i32;
    }
}

// ─── easing ──────────────────────────────────────────────────────────

/// Exponential ease toward a target; `step` reports whether it moved.
#[derive(Clone, Copy, Debug)]
pub struct Anim {
    pub current: f32,
    pub target: f32,
    pub speed: f32,
}

impl Anim {
    pub fn new(v: f32) -> Self {
        Self {
            current: v,
            target: v,
            speed: 14.0,
        }
    }
    pub fn with_speed(v: f32, speed: f32) -> Self {
        Self {
            current: v,
            target: v,
            speed,
        }
    }
    pub fn set(&mut self, t: f32) {
        self.target = t;
    }
    pub fn snap(&mut self, v: f32) {
        self.current = v;
        self.target = v;
    }
    pub fn step(&mut self, dt: f32) -> bool {
        let delta = self.target - self.current;
        if delta.abs() < 0.002 {
            if self.current != self.target {
                self.current = self.target;
                return true;
            }
            return false;
        }
        let alpha = 1.0 - (-self.speed * dt).exp();
        self.current += delta * alpha;
        true
    }
    pub fn value(&self) -> f32 {
        self.current
    }
    pub fn is_animating(&self) -> bool {
        (self.target - self.current).abs() > 0.002
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_allocates_only_fully_visible_rows() {
        let area = Rect::new(2, 10, 30, 6);
        let mut f = Flow::new(area, 0);
        assert_eq!(f.alloc(2), Some(Rect::new(2, 10, 30, 2)));
        f.gap(1);
        assert_eq!(f.alloc(3), Some(Rect::new(2, 13, 30, 3)));
        assert_eq!(f.alloc(1), None, "row 6 is below the 6-row area");
        assert_eq!(f.y, 7, "content height still counts clipped rows");

        // Scrolled: rows above the viewport and a part-visible block are None.
        let mut f = Flow::new(area, 3);
        assert_eq!(f.alloc(2), None);
        assert_eq!(f.alloc(2), None, "straddles the top edge");
        assert_eq!(f.alloc(4), Some(Rect::new(2, 11, 30, 4)));
        assert_eq!(f.alloc(2), None, "straddles the bottom edge");
        assert_eq!(
            f.alloc(0),
            None,
            "a zero-height row past the bottom is off-screen"
        );
    }

    #[test]
    fn pane_select_cursor_and_scroll() {
        let mut p: Pane<u8> = Pane::new(0);
        assert_eq!(p.current(), None);
        p.move_cursor(1); // empty: no-op, no panic
        p.items = vec![10, 20, 30];
        assert!(!p.select(20), "first tap selects");
        assert!(p.select(20), "second tap on the selected row reports it");
        assert!(!p.select(99), "unknown subject");
        assert_eq!(p.current(), Some(20));
        p.move_cursor(5);
        assert_eq!(p.current(), Some(30));
        p.move_cursor(-9);
        assert_eq!(p.current(), Some(10));
        assert!(p.follow);
        p.content_h = 20;
        p.view_h = 8;
        p.scroll_by(100);
        assert_eq!(p.scroll, 12);
        p.scroll_by(-100);
        assert_eq!(p.scroll, 0);
        p.content_h = 4;
        p.scroll_by(3);
        assert_eq!(p.scroll, 0, "content shorter than the view never scrolls");
        let r0 = p.range;
        for _ in 0..RANGES.len() {
            p.cycle_range();
        }
        assert_eq!(p.range, r0);
    }

    #[test]
    fn anim_converges_and_settles() {
        let mut a = Anim::new(0.0);
        assert!(!a.step(0.016));
        a.set(1.0);
        assert!(a.is_animating());
        let mut n = 0;
        while a.step(0.016) {
            n += 1;
            assert!(n < 1000);
        }
        assert_eq!(a.value(), 1.0);
        assert!(!a.is_animating());
        a.snap(3.0);
        assert!(!a.step(0.016));
        assert_eq!(a.value(), 3.0);
    }

    #[test]
    fn toast_expires() {
        let mut t = Toast::default();
        assert!(!t.step(0.1));
        t.show("saved");
        assert!(t.step(1.0));
        assert!(t.step(1.0));
        assert!(t.step(1.0));
        assert!(!t.step(1.0));
    }

    #[test]
    fn hits_carry_generic_subjects() {
        let mut h: Hits<u8> = Hits::default();
        h.push(
            Rect::new(0, 0, 4, 1),
            Hit {
                slot: 0,
                t: Target::Open(7),
            },
        );
        h.push(
            Rect::new(0, 0, 2, 1),
            Hit {
                slot: 1,
                t: Target::Ui(UiCmd::Watch),
            },
        );
        assert_eq!(
            h.at(1, 0),
            Some(Hit {
                slot: 1,
                t: Target::Ui(UiCmd::Watch)
            })
        );
        assert_eq!(h.at(3, 0).map(|x| x.t), Some(Target::Open(7)));
    }
}

#[cfg(test)]
mod pane_fit_tests {
    //! [`Pane::fit`], driven with made-up rows and no drawing.

    use super::Pane;

    #[test]
    fn the_cursor_keeps_its_subject_when_rows_come_above_it() {
        let mut p = Pane::new(0u8);
        p.fit([(1, 2, 1), (2, 3, 1), (3, 4, 1)], 5, 10);
        p.cursor = 1;
        p.fit([(9, 2, 1), (1, 3, 1), (2, 4, 1), (3, 5, 1)], 6, 10);
        assert_eq!(p.current(), Some(2));
        p.fit([(1, 2, 1)], 3, 10);
        assert_eq!(p.cursor, 0, "a lost subject leaves the cursor in range");
    }

    #[test]
    fn a_follow_brings_the_cursor_into_sight_and_scroll_stays_in_range() {
        let mut p = Pane::new(0u8);
        let rows: Vec<_> = (0..20u8).map(|i| (i, 2 + i32::from(i) * 3, 3)).collect();
        p.fit(rows.clone(), 62, 10);
        p.cursor = 15;
        p.follow = true;
        p.fit(rows.clone(), 62, 10);
        assert!(!p.follow);
        assert_eq!(p.scroll, 47 + 3 - 10, "row 15 ends the view");
        p.scroll = 99;
        p.fit(rows, 62, 10);
        assert_eq!(p.scroll, 52, "clamped to the content");
    }
}
