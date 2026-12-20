//! How the overlays look: the confirm, passphrase, help and palette sheets.
//! Their state is in the parent; this only reads it. [`geom`] reports the
//! palette's list to [`Overlay::fit`].

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::Color;

use super::super::kit::{
    Theme, button, clear, fg, fgb, on, put, put_r, shorten, tint, vrule, wrap,
};
use super::super::model::{Act, Subject};
use super::super::overview::View;
use super::super::sheet::{self, chrome};
use super::super::state::{Hit, Hits, Target};
use super::super::touch::Modality;
use super::{Command, HELP, Overlay, Palette, Unlock};

/// Rows of a full sheet: header, two lines, a gap, the buttons, the margin.
const CONFIRM_H: u16 = 13;
/// From this height a sheet keeps the dock's rows empty.
const MARGINED: u16 = 12;
const MARGIN: u16 = 3;

/// The geometry of an overlay drawn over `area`, reported to the state:
/// the palette's list and its rows per item. The other overlays keep none.
#[derive(Clone, Copy, Debug, Default)]
pub struct Geom {
    /// The rows the palette's items are drawn in.
    pub list: Rect,
    /// Rows per item.
    pub row_h: u16,
}

/// The palette's height over `area`.
fn palette_h(area: Rect) -> u16 {
    (area.height * 7 / 10).max(MARGINED)
}

/// Measure `o` over `area`, without drawing.
pub fn geom(area: Rect, o: &Overlay, v: &View) -> Geom {
    let Overlay::Palette(_) = o else {
        return Geom::default();
    };
    let h = palette_h(area);
    let mut list = sheet::body_of(area, h);
    if h.min(area.height) >= MARGINED {
        list.height -= MARGIN;
    }
    let row_h = if v.scene.finger && list.height >= 3 {
        3
    } else {
        1
    };
    Geom { list, row_h }
}

/// Draw `o` over `area` and record the hits.
pub fn draw(o: &Overlay, buf: &mut Buffer, area: Rect, v: &View, hits: &mut Hits<Subject>) {
    let (th, m) = (v.th, v.scene.modality);
    match o {
        Overlay::Confirm(a) => confirm(buf, area, *a, th, m, hits),
        Overlay::Unlock(u) => unlock(buf, area, u, th, m, hits),
        Overlay::Help => help(buf, area, th, m, hits),
        Overlay::Palette(p) => palette(buf, area, p, v, hits),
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

fn palette(buf: &mut Buffer, area: Rect, p: &Palette, v: &View, hits: &mut Hits<Subject>) {
    let (model, th, m) = (v.scene.model, v.th, v.scene.modality);
    let h = palette_h(area);
    let title = if p.query.is_empty() {
        "commands · type to filter".to_string()
    } else {
        format!("› {}▏", p.query)
    };
    let list = sheet(buf, area, h, &title, th, m, hits);
    let items = p.items(model);
    let vis = usize::from(list.height / p.row_h.max(1));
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
