//! What lies over the whole stage: the confirm sheet of a mutating act, the
//! passphrase form that unlocks the garden, the gesture and key help, and the
//! `:` palette. An overlay takes all input until it closes.
//!
//! The sheets keep their bottom rows empty. They cover the dock there, so a
//! second tap on the button that raised a sheet lands on nothing.

use std::fmt;

use crossterm::event::KeyCode;
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::Color;

use super::kit::{
    Hint, Hit, Hits, Target, Theme, button, clear, fg, fgb, hint, on, put, put_r, shorten, tint,
    vrule, wrap,
};
use super::model::{Act, Model, Subject};
use super::overview::View;
use super::registry::{REGISTRY, Source};
use super::sheet::chrome;
use super::touch::{Dir, Modality};

/// Rows of a full sheet: header, two lines, a gap, the buttons, the margin.
const CONFIRM_H: u16 = 13;
/// From this height a sheet keeps the dock's rows empty.
const MARGINED: u16 = 12;
const MARGIN: u16 = 3;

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
    /// Bring the cursor into sight at the next draw.
    follow: bool,
    /// Rows per item, as last drawn.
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
        // The next draw clamps it to the list's length.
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

    /// Draw over `area` and record the hits.
    pub fn draw(&mut self, buf: &mut Buffer, area: Rect, v: &View, hits: &mut Hits<Subject>) {
        let (th, m) = (v.th, v.scene.modality);
        match self {
            Overlay::Confirm(a) => confirm(buf, area, *a, th, m, hits),
            Overlay::Unlock(u) => unlock(buf, area, u, th, m, hits),
            Overlay::Help => help(buf, area, th, m, hits),
            Overlay::Palette(p) => palette(buf, area, p, v, hits),
        }
    }
}

fn hit(t: Target<Subject>) -> Hit<Subject> {
    Hit { slot: 0, t }
}

/// A sheet of a fixed height with its title. Returns the rows for its content,
/// above the margin.
fn sheet(
    buf: &mut Buffer,
    area: Rect,
    h: u16,
    title: &str,
    th: &Theme,
    m: Modality,
    hits: &mut Hits<Subject>,
) -> Rect {
    let (head, mut body) = chrome(buf, area, h, Some("esc"), th, m, hits);
    let name = shorten(title, head.width.into());
    put(buf, head.x, head.y, head.width, &name, fgb(th.text));
    if h.min(area.height) >= MARGINED {
        body.height -= MARGIN;
    }
    body
}

fn confirm(
    buf: &mut Buffer,
    area: Rect,
    a: Act,
    th: &Theme,
    m: Modality,
    hits: &mut Hits<Subject>,
) {
    let title = format!("{} {}?", a.glyph(), a.label());
    let inner = sheet(buf, area, CONFIRM_H, &title, th, m, hits);
    if inner.height == 0 {
        return;
    }
    let bh = if inner.height >= 3 { 3 } else { 1 };
    let by = inner.y + inner.height - bh;
    let goes = format!("goes to {}", a.daemon());
    let stub = "sends nothing yet: needs directord grants (stubbed)";
    let room = inner.width.saturating_sub(4);
    for (k, (line, color)) in [(goes.as_str(), th.body), (stub, th.sub)]
        .into_iter()
        .enumerate()
    {
        let y = inner.y + k as u16;
        if y < by {
            put(buf, inner.x + 2, y, room, line, fg(color));
        }
    }

    let fill = if a.destructive() { th.crit } else { th.accent };
    let ok = (a.glyph(), a.label(), fill);
    answers(buf, inner, bh, ok, th, m, hits);
}

fn unlock(
    buf: &mut Buffer,
    area: Rect,
    u: &Unlock,
    th: &Theme,
    m: Modality,
    hits: &mut Hits<Subject>,
) {
    let a = Act::Unlock;
    let title = format!("{} {}", a.glyph(), a.label());
    let inner = sheet(buf, area, CONFIRM_H, &title, th, m, hits);
    if inner.height == 0 {
        return;
    }
    // The field comes first: a frame too short for both drops the buttons.
    let bh = match inner.height {
        4.. => 3,
        2.. => 1,
        _ => 0,
    };
    let by = inner.y + inner.height - bh;
    let room = inner.width.saturating_sub(4);
    let label = "passphrase ";
    put(buf, inner.x + 2, inner.y, room, label, fg(th.sub));
    // A long one shows its end, where the typing is.
    let room_masked = room.saturating_sub(label.len() as u16 + 1);
    let shown = u.buf.chars().count().min(room_masked.into());
    let masked = format!("{}▏", "*".repeat(shown));
    let x = inner.x + 2 + label.len() as u16;
    put(buf, x, inner.y, shown as u16 + 1, &masked, fgb(th.text));

    let (note, color) = match &u.error {
        Some(e) => (format!("error: {e}"), th.crit),
        None if u.pending => ("unlocking…".into(), th.body),
        None => (format!("goes to {}", a.daemon()), th.sub),
    };
    for (k, line) in wrap(&note, room.into()).into_iter().take(2).enumerate() {
        let y = inner.y + 1 + k as u16;
        if y < by {
            put(buf, inner.x + 2, y, room, &line, fg(color));
        }
    }

    if bh > 0 {
        answers(
            buf,
            inner,
            bh,
            (a.glyph(), "unlock", th.accent),
            th,
            m,
            hits,
        );
    }
}

/// Cancel and the button that goes ahead, `bh` rows at the foot of `inner`.
fn answers(
    buf: &mut Buffer,
    inner: Rect,
    bh: u16,
    (glyph, label, fill): (&str, &str, Color),
    th: &Theme,
    m: Modality,
    hits: &mut Hits<Subject>,
) {
    let by = inner.y + inner.height - bh;
    let w = (inner.width.saturating_sub(6) / 2).min(30);
    let mid = inner.x + inner.width / 2;
    let cancel = Rect::new(mid.saturating_sub(w + 1), by, w, bh);
    let ok = Rect::new(mid + 1, by, w, bh);
    button(
        buf,
        cancel,
        "",
        "cancel",
        Some("esc"),
        th.body,
        th.sel,
        m,
        th,
    );
    button(buf, ok, glyph, label, Some("⏎"), th.ink, fill, m, th);
    hits.push(cancel, hit(Target::Cancel));
    hits.push(ok, hit(Target::Confirm));
}

fn palette(buf: &mut Buffer, area: Rect, p: &mut Palette, v: &View, hits: &mut Hits<Subject>) {
    let (model, th, m) = (v.scene.model, v.th, v.scene.modality);
    let h = (area.height * 7 / 10).max(MARGINED);
    let title = if p.query.is_empty() {
        "commands · type to filter".to_string()
    } else {
        format!("› {}▏", p.query)
    };
    let list = sheet(buf, area, h, &title, th, m, hits);
    p.row_h = if v.scene.finger && list.height >= 3 {
        3
    } else {
        1
    };
    let items = p.items(model);
    p.cursor = p.cursor.min(items.len().saturating_sub(1));
    let vis = usize::from(list.height / p.row_h);
    if std::mem::take(&mut p.follow) {
        p.scroll = p
            .scroll
            .min(p.cursor)
            .max((p.cursor + 1).saturating_sub(vis));
    }
    p.scroll = p.scroll.min(items.len().saturating_sub(vis));
    if items.is_empty() && list.height > 0 {
        let room = list.width.saturating_sub(4);
        put(buf, list.x + 2, list.y, room, "nothing matches", fg(th.dim));
    }
    for (k, c) in items.iter().enumerate().skip(p.scroll).take(vis) {
        let y = list.y + (k - p.scroll) as u16 * p.row_h;
        let r = Rect::new(list.x + 1, y, list.width.saturating_sub(2), p.row_h);
        let selected = k == p.cursor && m != Modality::Touch;
        let bg = if selected { th.sel } else { th.raised };
        clear(buf, r, bg);
        if selected {
            vrule(buf, r.x, r.y, r.height, on(th.accent, bg), "▌");
        }
        let ty = r.y + r.height / 2;
        let (glyph, color) = match *c {
            Command::Act(a) if a.destructive() => (a.glyph(), th.crit),
            Command::Act(a) => (a.glyph(), th.accent),
            Command::Open(s) => model
                .source_of(s)
                .map_or(("◇", th.sub), |s| (s.icon(), th.source(s))),
            Command::Theme | Command::Density | Command::Help | Command::Quit => ("·", th.sub),
        };
        put(buf, r.x + 2, ty, 2, glyph, fgb(color));
        let note = c.note(model);
        let nw = note.len() as u16 + 1;
        let room = r.width.saturating_sub(5 + nw + 1);
        put(buf, r.x + 5, ty, room, &c.label(model), fgb(th.text));
        put_r(buf, r.x + r.width - 1, ty, nw, note, fg(th.sub));
        hits.push(r, hit(Target::Cmd(k as u16)));
    }
}

fn help(buf: &mut Buffer, area: Rect, th: &Theme, m: Modality, hits: &mut Hits<Subject>) {
    tint(buf, area, th.dim, th.bg);
    hits.push(area, hit(Target::Dismiss));
    let w = area.width.saturating_sub(4).clamp(area.width.min(20), 96);
    let h = (HELP.len() as u16 + 4).min(area.height);
    let r = Rect::new(
        area.x + (area.width - w) / 2,
        area.y + (area.height - h) / 2,
        w,
        h,
    );
    clear(buf, r, th.raised);
    if h < 3 {
        return;
    }
    let inner = w.saturating_sub(4);
    let cw = inner / 4;
    // The first column names the thing; the rest follow it.
    let col = |k: usize| r.x + 2 + cw * k as u16;
    put(buf, col(0), r.y, cw, "GESTURES + KEYS", fgb(th.accent));
    let lit = match m {
        Modality::Touch => 1,
        Modality::Mouse => 2,
        Modality::Keys => 3,
    };
    for (k, name) in ["DO", "TOUCH", "MOUSE", "KEYS"].into_iter().enumerate() {
        let style = if k == lit {
            fgb(th.ink).bg(th.accent)
        } else {
            fgb(th.sub)
        };
        put(buf, col(k), r.y + 2, cw.saturating_sub(1), name, style);
    }
    // A short screen shows as many rows as it has.
    for (i, row) in HELP.iter().take(usize::from(h - 3)).enumerate() {
        let y = r.y + 3 + i as u16;
        for (k, text) in row.iter().enumerate() {
            let style = match k {
                0 => fgb(th.text),
                _ if k == lit => fg(th.text),
                _ => fg(th.sub),
            };
            let room = cw.saturating_sub(1);
            put(buf, col(k), y, room, &shorten(text, room.into()), style);
        }
    }
}
