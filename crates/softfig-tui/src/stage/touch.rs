//! Gesture recognition over crossterm mouse events, plus the generic hit map
//! the stage front records its geometry into.
//!
//! Lifted from the touch prototype (`softfig-tui-prototypes/src/touch.rs`).
//! It is kept apart from the classic front's `crate::hit::HitMap` (a fixed
//! `Hit` enum), so neither front changes the other.
//!
//! What actually reaches a TUI on this device (foot 1.28, touch-pointer not
//! loaded):
//!
//! | finger                        | crossterm sees                        | we emit        |
//! |-------------------------------|---------------------------------------|----------------|
//! | tap                           | Down(Left) + Up(Left), instantly      | `Tap`          |
//! | two taps < 320 ms, same spot  | two Down/Up pairs                     | `Tap`, `DoubleTap` |
//! | quick drag (flick)            | ScrollUp / ScrollDown (vertical only) | `Scroll`       |
//! | press ~200 ms, then slide     | Down + Drag(Left)… + Up               | `Pan`…, `PanEnd{swipe}` |
//! | press and stay still          | Down … Up                             | `Hold` (480 ms) |
//!
//! A mouse produces the same shapes (click, double-click, wheel, button
//! drag), and a right click — touch-pointer's double tap — is `DoubleTap`.
//!
//! The first tap of a double tap is NOT delayed: `Tap` always fires at once
//! and `DoubleTap` follows.  Designs therefore make tap = select (idempotent)
//! and double tap = activate, so the extra `Tap` is harmless and there is no
//! tap latency.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crossterm::event::{MouseButton, MouseEvent, MouseEventKind};
use ratatui::layout::Rect;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Modality {
    Touch,
    Mouse,
    Keys,
}

impl Modality {
    pub fn label(self) -> &'static str {
        match self {
            Modality::Touch => "touch",
            Modality::Mouse => "mouse",
            Modality::Keys => "keys",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    Left,
    Right,
    Up,
    Down,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Gesture {
    Tap {
        x: u16,
        y: u16,
    },
    DoubleTap {
        x: u16,
        y: u16,
    },
    Hold {
        x: u16,
        y: u16,
    },
    /// Live while the button/finger is down and moving.  `dx`/`dy` are from
    /// the press point, in cells.
    Pan {
        x0: u16,
        y0: u16,
        dx: i32,
        dy: i32,
    },
    /// Release after a pan.  `swipe` is set when the motion was decisive.
    PanEnd {
        x0: u16,
        y0: u16,
        dx: i32,
        dy: i32,
        vx: f32,
        vy: f32,
        swipe: Option<Dir>,
    },
    Scroll {
        x: u16,
        y: u16,
        dx: i32,
        dy: i32,
    },
    Hover {
        x: u16,
        y: u16,
    },
}

const DOUBLE: Duration = Duration::from_millis(320);
const HOLD: Duration = Duration::from_millis(480);

#[derive(Clone, Copy, Debug)]
struct Press {
    x0: u16,
    y0: u16,
    t0: Instant,
    last: (u16, u16, Instant),
    prev: (u16, u16, Instant),
    panning: bool,
    held: bool,
}

#[derive(Debug)]
pub struct Recognizer {
    press: Option<Press>,
    last_tap: Option<(Instant, u16, u16)>,
    hovers: VecDeque<Instant>,
    pub modality: Modality,
}

impl Default for Recognizer {
    fn default() -> Self {
        Self::new()
    }
}

/// Cells are ~1:2 (w:h), so a row counts double when comparing axes.
pub fn classify(dx: i32, dy: i32, vx: f32, vy: f32) -> Option<Dir> {
    let (ax, ay) = (dx.abs() as f32, dy.abs() as f32 * 2.0);
    let fast_x = vx.abs() > 45.0 && dx.abs() >= 3;
    let fast_y = vy.abs() > 20.0 && dy.abs() >= 2;
    if ax >= ay * 1.3 && (dx.abs() >= 6 || fast_x) {
        Some(if dx < 0 { Dir::Left } else { Dir::Right })
    } else if ay >= ax * 1.3 && (dy.abs() >= 3 || fast_y) {
        Some(if dy < 0 { Dir::Up } else { Dir::Down })
    } else {
        None
    }
}

impl Recognizer {
    pub fn new() -> Self {
        Self {
            press: None,
            last_tap: None,
            hovers: VecDeque::new(),
            modality: Modality::Touch,
        }
    }

    pub fn pressing(&self) -> bool {
        self.press.is_some()
    }

    pub fn key(&mut self) {
        self.modality = Modality::Keys;
    }

    pub fn mouse(&mut self, m: MouseEvent, now: Instant) -> Vec<Gesture> {
        let (x, y) = (m.column, m.row);
        let mut out = Vec::new();
        match m.kind {
            MouseEventKind::Moved => {
                self.hovers.push_back(now);
                while self
                    .hovers
                    .front()
                    .is_some_and(|t| now.duration_since(*t) > Duration::from_millis(700))
                {
                    self.hovers.pop_front();
                }
                if self.hovers.len() >= 3 {
                    self.modality = Modality::Mouse;
                }
                out.push(Gesture::Hover { x, y });
            }
            MouseEventKind::Down(MouseButton::Left) => {
                let recent_hover = self
                    .hovers
                    .iter()
                    .filter(|t| now.duration_since(**t) < Duration::from_millis(500))
                    .count();
                self.modality = if recent_hover >= 2 {
                    Modality::Mouse
                } else {
                    Modality::Touch
                };
                self.press = Some(Press {
                    x0: x,
                    y0: y,
                    t0: now,
                    last: (x, y, now),
                    prev: (x, y, now),
                    panning: false,
                    held: false,
                });
            }
            MouseEventKind::Drag(MouseButton::Left) => {
                if let Some(p) = &mut self.press {
                    let dx = x as i32 - p.x0 as i32;
                    let dy = y as i32 - p.y0 as i32;
                    if !p.panning && (dx.abs() >= 2 || dy.abs() >= 1) {
                        p.panning = true;
                    }
                    if (x, y) != (p.last.0, p.last.1) {
                        p.prev = p.last;
                        p.last = (x, y, now);
                    }
                    if p.panning {
                        out.push(Gesture::Pan {
                            x0: p.x0,
                            y0: p.y0,
                            dx,
                            dy,
                        });
                    }
                }
            }
            MouseEventKind::Up(MouseButton::Left) => {
                if let Some(p) = self.press.take() {
                    if p.panning {
                        let dx = x as i32 - p.x0 as i32;
                        let dy = y as i32 - p.y0 as i32;
                        let dt = now.duration_since(p.prev.2).as_secs_f32().max(0.008);
                        let (vx, vy) = if now.duration_since(p.last.2) > Duration::from_millis(90) {
                            (0.0, 0.0)
                        } else {
                            (
                                (x as f32 - p.prev.0 as f32) / dt,
                                (y as f32 - p.prev.1 as f32) / dt,
                            )
                        };
                        out.push(Gesture::PanEnd {
                            x0: p.x0,
                            y0: p.y0,
                            dx,
                            dy,
                            vx,
                            vy,
                            swipe: classify(dx, dy, vx, vy),
                        });
                        self.last_tap = None;
                    } else if !p.held {
                        let dbl = self.last_tap.is_some_and(|(t, lx, ly)| {
                            now.duration_since(t) <= DOUBLE
                                && (lx as i32 - x as i32).abs() <= 2
                                && (ly as i32 - y as i32).abs() <= 1
                        });
                        if dbl {
                            out.push(Gesture::DoubleTap { x, y });
                            self.last_tap = None;
                        } else {
                            out.push(Gesture::Tap { x, y });
                            self.last_tap = Some((now, x, y));
                        }
                    }
                }
            }
            MouseEventKind::Down(MouseButton::Right) => {
                self.last_tap = None;
                out.push(Gesture::DoubleTap { x, y });
            }
            MouseEventKind::ScrollDown => out.push(Gesture::Scroll { x, y, dx: 0, dy: 1 }),
            MouseEventKind::ScrollUp => out.push(Gesture::Scroll {
                x,
                y,
                dx: 0,
                dy: -1,
            }),
            MouseEventKind::ScrollLeft => out.push(Gesture::Scroll {
                x,
                y,
                dx: -1,
                dy: 0,
            }),
            MouseEventKind::ScrollRight => out.push(Gesture::Scroll { x, y, dx: 1, dy: 0 }),
            _ => {}
        }
        out
    }

    /// Timer-driven gestures (hold).  Call every loop iteration.
    pub fn poll(&mut self, now: Instant) -> Option<Gesture> {
        let p = self.press.as_mut()?;
        if !p.panning && !p.held && now.duration_since(p.t0) >= HOLD {
            p.held = true;
            return Some(Gesture::Hold { x: p.x0, y: p.y0 });
        }
        None
    }
}

// ─── hit map ─────────────────────────────────────────────────────────

/// Geometry recorded during render, looked up on input — a tap can never
/// drift from what is drawn.  Last pushed wins (overlays sit on top).
#[derive(Clone, Debug)]
pub struct HitMap<T: Copy> {
    zones: Vec<(Rect, T)>,
}

impl<T: Copy> Default for HitMap<T> {
    fn default() -> Self {
        Self { zones: Vec::new() }
    }
}

impl<T: Copy> HitMap<T> {
    pub fn clear(&mut self) {
        self.zones.clear();
    }
    pub fn push(&mut self, r: Rect, t: T) {
        if r.width > 0 && r.height > 0 {
            self.zones.push((r, t));
        }
    }
    pub fn at(&self, x: u16, y: u16) -> Option<T> {
        self.zones
            .iter()
            .rev()
            .find(|(r, _)| contains(*r, x, y))
            .map(|(_, t)| *t)
    }
    /// Exact hit, else the smallest zone within `sx`/`sy` cells (finger slop).
    pub fn near(&self, x: u16, y: u16, sx: u16, sy: u16) -> Option<T> {
        if let Some(t) = self.at(x, y) {
            return Some(t);
        }
        self.zones
            .iter()
            .rev()
            .filter(|(r, _)| {
                contains(
                    Rect {
                        x: r.x.saturating_sub(sx),
                        y: r.y.saturating_sub(sy),
                        width: r.width + 2 * sx,
                        height: r.height + 2 * sy,
                    },
                    x,
                    y,
                )
            })
            .min_by_key(|(r, _)| r.width as u32 * r.height as u32)
            .map(|(_, t)| *t)
    }
    /// Every target under a point, topmost first.
    pub fn all_at(&self, x: u16, y: u16) -> Vec<T> {
        self.zones
            .iter()
            .rev()
            .filter(|(r, _)| contains(*r, x, y))
            .map(|(_, t)| *t)
            .collect()
    }
    /// What was recorded, covered zones included.
    #[cfg(test)]
    pub fn zones(&self) -> impl Iterator<Item = (Rect, T)> {
        self.zones.iter().copied()
    }
    pub fn rect_of(&self, mut f: impl FnMut(&T) -> bool) -> Option<Rect> {
        self.zones.iter().rev().find(|(_, t)| f(t)).map(|(r, _)| *r)
    }
    /// Merge zones recorded off-screen, shifted (`dx`, `dy`) and clipped.
    pub fn extend_shifted(&mut self, other: &HitMap<T>, dx: i32, dy: i32, clip: Rect) {
        for (r, t) in &other.zones {
            let x0 = (r.x as i32 + dx).max(clip.x as i32);
            let x1 = (r.x as i32 + r.width as i32 + dx).min((clip.x + clip.width) as i32);
            let y0 = (r.y as i32 + dy).max(clip.y as i32);
            let y1 = (r.y as i32 + r.height as i32 + dy).min((clip.y + clip.height) as i32);
            if x1 <= x0 || y1 <= y0 {
                continue;
            }
            self.push(
                Rect {
                    x: x0 as u16,
                    y: y0 as u16,
                    width: (x1 - x0) as u16,
                    height: (y1 - y0) as u16,
                },
                *t,
            );
        }
    }
    pub fn len(&self) -> usize {
        self.zones.len()
    }
    pub fn is_empty(&self) -> bool {
        self.zones.is_empty()
    }
}

pub fn contains(r: Rect, x: u16, y: u16) -> bool {
    x >= r.x && x < r.x.saturating_add(r.width) && y >= r.y && y < r.y.saturating_add(r.height)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyModifiers;

    fn ev(kind: MouseEventKind, x: u16, y: u16) -> MouseEvent {
        MouseEvent {
            kind,
            column: x,
            row: y,
            modifiers: KeyModifiers::NONE,
        }
    }
    fn ms(t0: Instant, n: u64) -> Instant {
        t0 + Duration::from_millis(n)
    }

    #[test]
    fn tap_fires_immediately_then_double_tap() {
        let mut r = Recognizer::new();
        let t0 = Instant::now();
        r.mouse(ev(MouseEventKind::Down(MouseButton::Left), 10, 5), t0);
        assert_eq!(
            r.mouse(ev(MouseEventKind::Up(MouseButton::Left), 10, 5), ms(t0, 40)),
            vec![Gesture::Tap { x: 10, y: 5 }]
        );
        r.mouse(
            ev(MouseEventKind::Down(MouseButton::Left), 11, 5),
            ms(t0, 150),
        );
        assert_eq!(
            r.mouse(
                ev(MouseEventKind::Up(MouseButton::Left), 11, 5),
                ms(t0, 190)
            ),
            vec![Gesture::DoubleTap { x: 11, y: 5 }]
        );
    }

    #[test]
    fn slow_or_far_second_tap_is_a_tap() {
        let mut r = Recognizer::new();
        let t0 = Instant::now();
        r.mouse(ev(MouseEventKind::Down(MouseButton::Left), 10, 5), t0);
        r.mouse(ev(MouseEventKind::Up(MouseButton::Left), 10, 5), ms(t0, 30));
        r.mouse(
            ev(MouseEventKind::Down(MouseButton::Left), 10, 5),
            ms(t0, 600),
        );
        assert_eq!(
            r.mouse(
                ev(MouseEventKind::Up(MouseButton::Left), 10, 5),
                ms(t0, 630)
            ),
            vec![Gesture::Tap { x: 10, y: 5 }]
        );
        r.mouse(
            ev(MouseEventKind::Down(MouseButton::Left), 30, 9),
            ms(t0, 700),
        );
        assert_eq!(
            r.mouse(
                ev(MouseEventKind::Up(MouseButton::Left), 30, 9),
                ms(t0, 720)
            ),
            vec![Gesture::Tap { x: 30, y: 9 }]
        );
    }

    #[test]
    fn right_click_is_double_tap() {
        let mut r = Recognizer::new();
        assert_eq!(
            r.mouse(
                ev(MouseEventKind::Down(MouseButton::Right), 4, 4),
                Instant::now()
            ),
            vec![Gesture::DoubleTap { x: 4, y: 4 }]
        );
    }

    #[test]
    fn drag_pans_then_swipes() {
        let mut r = Recognizer::new();
        let t0 = Instant::now();
        r.mouse(ev(MouseEventKind::Down(MouseButton::Left), 50, 10), t0);
        let g = r.mouse(
            ev(MouseEventKind::Drag(MouseButton::Left), 44, 10),
            ms(t0, 30),
        );
        assert_eq!(
            g,
            vec![Gesture::Pan {
                x0: 50,
                y0: 10,
                dx: -6,
                dy: 0
            }]
        );
        r.mouse(
            ev(MouseEventKind::Drag(MouseButton::Left), 38, 10),
            ms(t0, 60),
        );
        let g = r.mouse(
            ev(MouseEventKind::Up(MouseButton::Left), 38, 10),
            ms(t0, 70),
        );
        match g[0] {
            Gesture::PanEnd { dx, swipe, .. } => {
                assert_eq!(dx, -12);
                assert_eq!(swipe, Some(Dir::Left));
            }
            _ => panic!("{g:?}"),
        }
    }

    #[test]
    fn small_slow_drag_is_not_a_swipe() {
        let mut r = Recognizer::new();
        let t0 = Instant::now();
        r.mouse(ev(MouseEventKind::Down(MouseButton::Left), 50, 10), t0);
        r.mouse(
            ev(MouseEventKind::Drag(MouseButton::Left), 48, 10),
            ms(t0, 200),
        );
        let g = r.mouse(
            ev(MouseEventKind::Up(MouseButton::Left), 48, 10),
            ms(t0, 600),
        );
        assert!(matches!(g[0], Gesture::PanEnd { swipe: None, .. }), "{g:?}");
    }

    #[test]
    fn vertical_swipe_counts_rows_double() {
        assert_eq!(classify(1, -3, 0.0, 0.0), Some(Dir::Up));
        assert_eq!(classify(2, 3, 0.0, 0.0), Some(Dir::Down));
        assert_eq!(classify(5, 3, 0.0, 0.0), None, "diagonal stays ambiguous");
        assert_eq!(classify(8, 2, 0.0, 0.0), Some(Dir::Right));
    }

    #[test]
    fn hold_fires_once_and_suppresses_tap() {
        let mut r = Recognizer::new();
        let t0 = Instant::now();
        r.mouse(ev(MouseEventKind::Down(MouseButton::Left), 7, 7), t0);
        assert_eq!(r.poll(ms(t0, 100)), None);
        assert_eq!(r.poll(ms(t0, 500)), Some(Gesture::Hold { x: 7, y: 7 }));
        assert_eq!(r.poll(ms(t0, 900)), None);
        assert!(
            r.mouse(ev(MouseEventKind::Up(MouseButton::Left), 7, 7), ms(t0, 950))
                .is_empty()
        );
    }

    #[test]
    fn wheel_is_scroll() {
        let mut r = Recognizer::new();
        assert_eq!(
            r.mouse(ev(MouseEventKind::ScrollDown, 1, 2), Instant::now()),
            vec![Gesture::Scroll {
                x: 1,
                y: 2,
                dx: 0,
                dy: 1
            }]
        );
    }

    #[test]
    fn modality_follows_hover() {
        let mut r = Recognizer::new();
        let t0 = Instant::now();
        r.mouse(ev(MouseEventKind::Down(MouseButton::Left), 1, 1), t0);
        r.mouse(ev(MouseEventKind::Up(MouseButton::Left), 1, 1), ms(t0, 10));
        assert_eq!(r.modality, Modality::Touch);
        for k in 0..4 {
            r.mouse(
                ev(MouseEventKind::Moved, 2 + k, 1),
                ms(t0, 100 + k as u64 * 20),
            );
        }
        assert_eq!(r.modality, Modality::Mouse);
        r.key();
        assert_eq!(r.modality, Modality::Keys);
    }

    #[test]
    fn hitmap_topmost_and_slop() {
        let mut h: HitMap<u8> = HitMap::default();
        h.push(Rect::new(0, 0, 20, 10), 1);
        h.push(Rect::new(5, 5, 3, 1), 2);
        assert_eq!(h.at(6, 5), Some(2));
        assert_eq!(h.at(1, 1), Some(1));
        assert_eq!(h.near(30, 3, 1, 0), None);
        let mut s: HitMap<u8> = HitMap::default();
        s.push(Rect::new(10, 2, 2, 1), 9);
        assert_eq!(s.near(12, 2, 1, 0), Some(9));
    }

    #[test]
    fn hitmap_ignores_empty_zones() {
        let mut h: HitMap<u8> = HitMap::default();
        h.push(Rect::new(3, 3, 0, 4), 1);
        h.push(Rect::new(3, 3, 4, 0), 2);
        assert!(h.is_empty());
        assert_eq!(h.at(3, 3), None);
    }

    #[test]
    fn hitmap_near_prefers_smallest_and_exact() {
        let mut h: HitMap<u8> = HitMap::default();
        h.push(Rect::new(0, 0, 10, 1), 1);
        h.push(Rect::new(0, 2, 2, 1), 2);
        // Row 1 lies within one row of slop of both; the smaller zone wins.
        assert_eq!(h.near(1, 1, 1, 1), Some(2));
        // An exact hit beats any slop candidate.
        assert_eq!(h.near(5, 0, 1, 1), Some(1));
        // Slop is per axis: no vertical slop means no hit off the row.
        assert_eq!(h.near(5, 1, 1, 0), None);
        // Slop saturates at the screen edge instead of wrapping.
        assert_eq!(h.near(0, 3, 3, 1), Some(2));
    }

    #[test]
    fn hitmap_all_at_is_topmost_first() {
        let mut h: HitMap<u8> = HitMap::default();
        h.push(Rect::new(0, 0, 10, 10), 1);
        h.push(Rect::new(2, 2, 4, 4), 2);
        h.push(Rect::new(3, 3, 1, 1), 3);
        assert_eq!(h.all_at(3, 3), vec![3, 2, 1]);
        assert_eq!(h.all_at(8, 8), vec![1]);
        assert!(h.all_at(20, 20).is_empty());
        assert_eq!(h.rect_of(|t| *t == 2), Some(Rect::new(2, 2, 4, 4)));
        assert_eq!(h.rect_of(|t| *t == 9), None);
    }

    #[test]
    fn hitmap_extend_shifted_clips() {
        let mut off: HitMap<u8> = HitMap::default();
        off.push(Rect::new(0, 0, 10, 2), 1); // straddles the left clip edge
        off.push(Rect::new(0, 5, 3, 1), 2); // shifted wholly outside: dropped
        off.push(Rect::new(4, 1, 2, 1), 3); // fully inside
        let mut h: HitMap<u8> = HitMap::default();
        let clip = Rect::new(10, 3, 8, 4);
        h.extend_shifted(&off, 6, 3, clip);
        assert_eq!(h.len(), 2);
        assert_eq!(h.rect_of(|t| *t == 1), Some(Rect::new(10, 3, 6, 2)));
        assert_eq!(h.rect_of(|t| *t == 3), Some(Rect::new(10, 4, 2, 1)));
        assert_eq!(h.rect_of(|t| *t == 2), None);
        // A negative shift clips at the clip rect's far edge too.
        let mut l: HitMap<u8> = HitMap::default();
        l.extend_shifted(&off, -2, 0, Rect::new(0, 0, 5, 3));
        assert_eq!(l.rect_of(|t| *t == 1), Some(Rect::new(0, 0, 5, 2)));
        assert_eq!(l.rect_of(|t| *t == 3), Some(Rect::new(2, 1, 2, 1)));
    }

    #[test]
    fn contains_is_half_open_and_saturates() {
        let r = Rect::new(2, 2, 3, 2);
        assert!(contains(r, 2, 2) && contains(r, 4, 3));
        assert!(!contains(r, 5, 2) && !contains(r, 2, 4) && !contains(r, 1, 2));
        assert!(contains(
            Rect {
                x: u16::MAX - 1,
                y: 0,
                width: 5,
                height: 1
            },
            u16::MAX - 1,
            0
        ));
    }
}
