//! What lies over the whole stage: the confirm sheet of a mutating act, the
//! passphrase form that unlocks the garden, the gesture and key help, and the
//! `:` palette. An overlay takes all input until it closes.
//!
//! The sheets keep their bottom rows empty. They cover the dock there, so a
//! second tap on the button that raised a sheet lands on nothing.
//!
//! This holds the overlays' state and what they say. How they look is in
//! `overlay/draw.rs`: [`geom`] reports the palette's list, [`Overlay::fit`]
//! keeps it, then [`draw`] paints.

use std::fmt;

use crossterm::event::KeyCode;

use super::model::{Act, Model, Subject};
use super::registry::{REGISTRY, Source};
use super::state::{Hint, Target, hint};
use super::touch::Dir;

mod draw;
pub use draw::{Geom, draw, geom};

/// The help table: what it does, then how by touch, mouse and keys.
const HELP: &[[&str; 4]] = &[
    ["select", "tap", "click", "hjkl arrows"],
    ["open", "tap again / twice", "double / right click", "enter"],
    ["back one level", "◂ back", "click ◂", "esc"],
    ["watch it", "hold + slide →", "drag →", "s"],
    ["go to the list", "tap a tile", "click a tile", "tab"],
    [
        "drill in a sheet",
        "tap again / twice",
        "double-click",
        "enter",
    ],
    [
        "close the sheet",
        "✕ / drag it down",
        "✕ / click above",
        "esc",
    ],
    [
        "taller sheet",
        "drag the handle",
        "double-click handle",
        "f",
    ],
    ["put on the stage", "⇱ in its sheet", "⇱ in its sheet", "o"],
    ["dismiss a tile", "✕ / slide it out", "✕ / drag it out", "x"],
    ["pin a tile", "★", "click ★", "p"],
    ["chart range", "tap 30m 2h 6h", "click them", "1 2 3"],
    ["scroll", "drag / flick", "wheel", "pgup pgdn"],
    [
        "open a system",
        "tap its pill",
        "click its pill",
        "enter on card",
    ],
    ["arm pause stop disarm", "dock", "dock", "a z e d"],
    ["cycle lock gate refresh", "dock", "dock", "c u g r"],
    ["all commands", "☰ more", "click ☰", ":"],
    ["notifications", "tap the bell", "click the bell", "n"],
    ["this help", "☰ then help", "☰ then help", "?"],
    ["quit", "✕ quit", "✕ quit", "q"],
];

/// A palette row.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Command {
    Act(Act),
    Open(Subject),
    Theme,
    Density,
    Help,
    Quit,
}

impl Command {
    pub fn label(self, m: &Model) -> String {
        match self {
            Command::Act(a) => a.label().into(),
            Command::Open(s) => format!("open {}", m.title(s)),
            Command::Theme => "cycle theme".into(),
            Command::Density => "cycle density: auto, compact, roomy".into(),
            Command::Help => "help: gestures + keys".into(),
            Command::Quit => "quit".into(),
        }
    }

    /// The right-hand column: where an act goes, what a jump belongs to.
    fn note(self, m: &Model) -> &'static str {
        match self {
            Command::Act(a) => a.daemon(),
            Command::Open(Subject::Source(_)) => "system",
            Command::Open(Subject::Notifs) => "view",
            Command::Open(s) => m.source_of(s).map_or("", Source::name),
            Command::Theme | Command::Density | Command::Help | Command::Quit => "view",
        }
    }
}

#[derive(Debug)]
pub struct Palette {
    /// What was in focus when it opened; its acts lead the list.
    ctx: Subject,
    query: String,
    cursor: usize,
    /// The first row shown.
    scroll: usize,
    /// Bring the cursor into sight at the next fit.
    follow: bool,
    /// Rows per item, as last fitted.
    row_h: u16,
    /// The row a finger went down on and the scroll then.
    drag: Option<(u16, usize)>,
}

impl Palette {
    pub fn new(ctx: Subject) -> Self {
        Palette {
            ctx,
            query: String::new(),
            cursor: 0,
            scroll: 0,
            follow: false,
            row_h: 1,
            drag: None,
        }
    }

    /// Every command that works now and matches the query.
    pub fn items(&self, m: &Model) -> Vec<Command> {
        let mut acts = Act::for_subject(m, self.ctx);
        for a in Act::all(m) {
            if !acts.contains(&a) {
                acts.push(a);
            }
        }
        let mut v: Vec<Command> = acts.into_iter().map(Command::Act).collect();
        let fed = Source::ALL.into_iter().filter(|s| s.fed());
        v.extend(fed.map(|s| Command::Open(Subject::Source(s))));
        // Listed on request, so they have no metric to be fed by.
        v.extend([Source::Vault, Source::Net].map(|s| Command::Open(Subject::Source(s))));
        v.push(Command::Open(Subject::Notifs));
        v.extend((0..REGISTRY.len()).map(|i| Command::Open(Subject::Metric(i))));
        v.extend([
            Command::Theme,
            Command::Density,
            Command::Help,
            Command::Quit,
        ]);
        let q = self.query.to_lowercase();
        v.retain(|c| c.label(m).to_lowercase().contains(&q) || c.note(m).contains(&q));
        v
    }

    fn move_cursor(&mut self, d: isize, len: usize) {
        self.cursor = self
            .cursor
            .saturating_add_signed(d)
            .min(len.saturating_sub(1));
        self.follow = true;
    }

    /// Keep the rows per item [`geom`] reported, and clamp the cursor and
    /// the scroll to the list; a pending follow brings the cursor into sight.
    fn fit(&mut self, g: Geom, m: &Model) {
        self.row_h = g.row_h;
        let len = self.items(m).len();
        self.cursor = self.cursor.min(len.saturating_sub(1));
        let vis = usize::from(g.list.height / g.row_h.max(1));
        if std::mem::take(&mut self.follow) {
            self.scroll = self
                .scroll
                .min(self.cursor)
                .max((self.cursor + 1).saturating_sub(vis));
        }
        self.scroll = self.scroll.min(len.saturating_sub(vis));
    }
}

/// The passphrase form, masked as the classic front's is.
#[derive(Default)]
pub struct Unlock {
    buf: String,
    /// What keeperd said to the last try.
    error: Option<String>,
    /// A request is in flight: the field takes nothing until its reply.
    pending: bool,
}

impl Unlock {
    pub fn new(pending: bool) -> Self {
        Unlock {
            pending,
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub(super) fn typed(&self) -> &str {
        &self.buf
    }

    #[cfg(test)]
    pub(super) fn pending(&self) -> bool {
        self.pending
    }

    #[cfg(test)]
    pub(super) fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// Hand over what was typed, leaving the field empty.
    pub fn submit(&mut self) -> String {
        self.error = None;
        self.pending = true;
        std::mem::take(&mut self.buf)
    }

    pub fn failed(&mut self, why: String) {
        self.buf.clear();
        self.error = Some(why);
        self.pending = false;
    }
}

/// The passphrase never reaches a log line.
impl fmt::Debug for Unlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Unlock")
            .field("error", &self.error)
            .field("pending", &self.pending)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub enum Overlay {
    Confirm(Act),
    Unlock(Unlock),
    Help,
    Palette(Palette),
}

/// What an input did to the overlay.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Out {
    Stay,
    Close,
    /// Stay up, and send the passphrase.
    Submit,
    /// Close, and dispatch the confirmed act.
    Confirm(Act),
    /// Close, and run the command.
    Run(Command),
}

impl Overlay {
    pub fn key(&mut self, code: KeyCode, m: &Model) -> Out {
        match self {
            Overlay::Confirm(a) => match code {
                KeyCode::Enter | KeyCode::Char('y') => Out::Confirm(*a),
                KeyCode::Esc | KeyCode::Backspace | KeyCode::Char('n') => Out::Close,
                KeyCode::Char('q') => Out::Run(Command::Quit),
                _ => Out::Stay,
            },
            // Every printable key is the passphrase's, `q` and `:` included.
            Overlay::Unlock(u) => match code {
                KeyCode::Esc => Out::Close,
                KeyCode::Enter => Out::Submit,
                KeyCode::Backspace if !u.pending => {
                    u.buf.pop();
                    Out::Stay
                }
                KeyCode::Char(c) if !u.pending => {
                    u.buf.push(c);
                    Out::Stay
                }
                _ => Out::Stay,
            },
            Overlay::Help => match code {
                KeyCode::Char('q') => Out::Run(Command::Quit),
                _ => Out::Close,
            },
            Overlay::Palette(p) => {
                let items = p.items(m);
                match code {
                    KeyCode::Esc => return Out::Close,
                    KeyCode::Enter => {
                        return items.get(p.cursor).map_or(Out::Stay, |c| Out::Run(*c));
                    }
                    KeyCode::Up | KeyCode::BackTab => p.move_cursor(-1, items.len()),
                    KeyCode::Down | KeyCode::Tab => p.move_cursor(1, items.len()),
                    KeyCode::PageUp => p.move_cursor(-8, items.len()),
                    KeyCode::PageDown => p.move_cursor(8, items.len()),
                    KeyCode::Backspace => {
                        p.query.pop();
                        p.cursor = 0;
                        p.follow = true;
                    }
                    KeyCode::Char(c) => {
                        p.query.push(c);
                        p.cursor = 0;
                        p.follow = true;
                    }
                    _ => {}
                }
                Out::Stay
            }
        }
    }

    /// A tap or click that landed on `t`.
    pub fn tap(&mut self, t: Option<Target<Subject>>, m: &Model) -> Out {
        match (self, t) {
            (Overlay::Help, _) => Out::Close,
            (Overlay::Confirm(a), Some(Target::Confirm)) => Out::Confirm(*a),
            (Overlay::Unlock(_), Some(Target::Confirm)) => Out::Submit,
            (
                Overlay::Confirm(_) | Overlay::Unlock(_),
                Some(Target::Cancel | Target::Close | Target::Scrim),
            ) => Out::Close,
            (Overlay::Palette(_), Some(Target::Close | Target::Scrim)) => Out::Close,
            (Overlay::Palette(p), Some(Target::Cmd(i))) => p
                .items(m)
                .get(usize::from(i))
                .map_or(Out::Stay, |c| Out::Run(*c)),
            _ => Out::Stay,
        }
    }

    /// Wheel notches. Returns whether anything moved.
    pub fn scroll(&mut self, d: i32) -> bool {
        let Overlay::Palette(p) = self else {
            return false;
        };
        let before = p.scroll;
        // The next fit clamps it to the list's length.
        p.scroll = p.scroll.saturating_add_signed(d as isize);
        p.scroll != before
    }

    /// A finger sliding since it went down on row `y0`, now `dy` rows off.
    pub fn pan(&mut self, y0: u16, dy: i32) -> bool {
        let Overlay::Palette(p) = self else {
            return false;
        };
        let start = match p.drag {
            Some((at, start)) if at == y0 => start,
            _ => p.scroll,
        };
        p.drag = Some((y0, start));
        let rows = dy / i32::from(p.row_h.max(1));
        let before = p.scroll;
        p.scroll = start.saturating_add_signed(-rows as isize);
        p.scroll != before
    }

    /// The slide was let go. A downward swipe closes a sheet; on the palette
    /// only one that began on the sheet's header, the rest scrolls its list.
    pub fn pan_end(&mut self, on_handle: bool, swipe: Option<Dir>) -> Out {
        let down = swipe == Some(Dir::Down);
        match self {
            Overlay::Palette(p) => {
                p.drag = None;
                if down && on_handle {
                    Out::Close
                } else {
                    Out::Stay
                }
            }
            _ if down => Out::Close,
            _ => Out::Stay,
        }
    }

    /// The hint bar while this is up.
    pub fn hints(&self) -> Vec<Hint> {
        let close = hint("esc", "tap above", "click above", "close");
        let quit = hint("q", "", "", "quit");
        match self {
            Overlay::Confirm(_) => vec![
                hint("⏎", "tap the button", "click the button", "confirm"),
                hint("esc", "tap above", "click above", "cancel"),
                quit,
            ],
            Overlay::Unlock(_) => vec![
                hint("⏎", "tap unlock", "click unlock", "unlock"),
                hint("esc", "tap above", "click above", "cancel"),
            ],
            Overlay::Help => vec![hint("esc", "tap", "click", "close"), quit],
            Overlay::Palette(_) => vec![
                hint("↑↓", "drag", "wheel", "move"),
                hint("⏎", "tap a row", "click a row", "run"),
                close,
            ],
        }
    }

    /// Keep what the last [`geom`] reported; only the palette keeps any.
    pub fn fit(&mut self, g: Geom, m: &Model) {
        if let Overlay::Palette(p) = self {
            p.fit(g, m);
        }
    }
}

#[cfg(test)]
mod tests {
    use ratatui::layout::Rect;

    use super::*;

    fn fitted(p: &mut Palette, m: &Model, rows: u16, row_h: u16) {
        let list = Rect::new(0, 0, 40, rows);
        p.fit(Geom { list, row_h }, m);
    }

    #[test]
    fn fit_brings_the_cursor_into_sight_and_clamps_the_scroll() {
        let m = Model::new();
        let mut p = Palette::new(Subject::Overview);
        let len = p.items(&m).len();
        assert!(len > 4, "the palette lists the view commands at least");
        p.move_cursor(isize::MAX, len);
        fitted(&mut p, &m, 3, 1);
        assert_eq!(p.cursor, len - 1);
        assert_eq!(p.scroll, len - 3, "the last item is the bottom row");
        assert_eq!(p.row_h, 1);
        // A wheel past the end is clamped back at the next fit.
        let mut o = Overlay::Palette(p);
        assert!(o.scroll(100));
        o.fit(
            Geom {
                list: Rect::new(0, 0, 40, 3),
                row_h: 1,
            },
            &m,
        );
        let Overlay::Palette(p) = o else {
            unreachable!()
        };
        assert_eq!(p.scroll, len - 3);
    }

    #[test]
    fn a_pan_moves_by_the_fitted_rows_per_item() {
        let m = Model::new();
        let mut p = Palette::new(Subject::Overview);
        fitted(&mut p, &m, 30, 3);
        let mut o = Overlay::Palette(p);
        assert!(!o.pan(10, 2), "less than an item moves nothing");
        o.pan(10, -6);
        let Overlay::Palette(p) = &o else {
            unreachable!()
        };
        assert_eq!(p.scroll, 2);
    }
}
