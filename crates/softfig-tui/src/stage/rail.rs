//! The status rail: one pill per fed [`Source`] and the notification bell.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::Span;

use super::kit::{Theme, clear, fg, fgb, hrule, put, shorten, spans};
use super::model::{Model, NO_READING, Subject};
use super::registry::{Level, Source};
use super::state::{Hit, Hits, Target, UiCmd};

/// The bell glyph (Nerd Font).
pub(super) const BELL: &str = "\u{f0f3}";

/// Draw the rail into `r`: three rows when it has them (name, value, health
/// rule), else one.
pub fn draw(buf: &mut Buffer, r: Rect, model: &Model, th: &Theme, hits: &mut Hits<Subject>) {
    if r.width == 0 || r.height == 0 {
        return;
    }
    let bell_w = if r.height >= 3 { 9 } else { 6 }.min(r.width);
    let bell_r = Rect {
        x: r.x + r.width - bell_w,
        width: bell_w,
        ..r
    };
    bell(buf, bell_r, model, th, hits);

    let sources: Vec<Source> = Source::ALL.into_iter().filter(|s| s.fed()).collect();
    let width = r.width.saturating_sub(bell_w + 1);
    let Some(pw) = width.checked_div(sources.len() as u16).filter(|w| *w >= 3) else {
        return;
    };
    for (k, s) in sources.into_iter().enumerate() {
        let pr = Rect {
            x: r.x + k as u16 * pw,
            width: pw,
            ..r
        };
        pill(buf, pr, s, model, th);
        hits.push(
            pr,
            Hit {
                slot: 0,
                t: Target::Source(s),
            },
        );
    }
}

fn pill(buf: &mut Buffer, r: Rect, s: Source, model: &Model, th: &Theme) {
    let value = model.pill(s);
    let level = model.health(s);
    // A source nothing has spoken for is not healthy, it is unknown.
    let lc = if value == NO_READING {
        th.dim
    } else {
        th.level(level)
    };
    let vc = if level >= Level::Warn { lc } else { th.body };
    clear(buf, r, th.surface);
    let iw = r.width.saturating_sub(2);
    if r.height >= 3 {
        let name = shorten(s.name(), usize::from(iw.saturating_sub(2)));
        spans(
            buf,
            r.x + 1,
            r.y,
            iw,
            vec![
                Span::styled(format!("{} ", s.icon()), fgb(th.source(s))),
                Span::styled(name, fgb(th.text)),
            ],
        );
        put(buf, r.x + 1, r.y + 1, iw, &value, fg(vc));
        let glyph = if level == Level::Crit { "▀" } else { "▔" };
        let rule = if level >= Level::Warn { lc } else { th.line };
        hrule(buf, r.x, r.y + 2, r.width - 1, rule, glyph);
    } else {
        spans(
            buf,
            r.x + 1,
            r.y,
            iw,
            vec![
                Span::styled(format!("{} ", s.icon()), fg(th.source(s))),
                Span::styled(value, fg(vc)),
            ],
        );
    }
}

fn bell(buf: &mut Buffer, r: Rect, model: &Model, th: &Theme, hits: &mut Hits<Subject>) {
    let n = model.unread();
    let (f, b) = if n > 0 {
        (th.text, th.sel)
    } else {
        (th.sub, th.surface)
    };
    clear(buf, r, b);
    let y = r.y + r.height.saturating_sub(1) / 2;
    put(buf, r.x + 1, y, r.width.saturating_sub(1), BELL, fg(f));
    if n > 0 {
        let txt = if n > 99 {
            " 99+ ".to_string()
        } else {
            format!(" {n} ")
        };
        let bw = (txt.len() as u16).min(r.width);
        let bc = match model.unread_max_level() {
            Level::Crit => th.crit,
            Level::Warn => th.warn,
            _ => th.accent,
        };
        let style = Style::default()
            .fg(th.ink)
            .bg(bc)
            .add_modifier(Modifier::BOLD);
        put(buf, r.x + r.width - bw, y, bw, &txt, style);
    }
    hits.push(
        r,
        Hit {
            slot: 0,
            t: Target::Ui(UiCmd::Notifs),
        },
    );
}
