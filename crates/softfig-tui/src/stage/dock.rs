//! The thumb dock: the acts of what is in focus, then the palette and quit.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;

use super::kit::{Hit, Hits, Target, Theme, UiCmd, button, clear};
use super::model::{Act, Subject};
use super::touch::Modality;

/// The width of the palette and quit buttons.
const END_W: u16 = 10;

/// Draw `acts` from the left, as many as fit beside `☰ more` and `✕ quit`; the
/// palette holds the ones that do not.
pub fn draw(
    buf: &mut Buffer,
    r: Rect,
    acts: &[Act],
    th: &Theme,
    m: Modality,
    hits: &mut Hits<Subject>,
) {
    clear(buf, r, th.bg);
    let hit = |t| Hit { slot: 0, t };

    let w = END_W.min(r.width);
    let quit = Rect {
        x: r.x + r.width - w,
        width: w,
        ..r
    };
    button(buf, quit, "✕", "quit", Some("q"), th.body, th.raised, m, th);
    hits.push(quit, hit(Target::Ui(UiCmd::Quit)));

    let w = END_W.min(r.width - quit.width);
    let more = Rect {
        x: quit.x - w,
        width: w,
        ..r
    };
    button(buf, more, "☰", "more", Some(":"), th.ink, th.accent, m, th);
    hits.push(more, hit(Target::Menu));

    act_buttons(buf, r, more.x, acts, th, m, hits);
}

/// Lay `acts` out from the left of `r`, as many as end before `end`.
pub fn act_buttons(
    buf: &mut Buffer,
    r: Rect,
    end: u16,
    acts: &[Act],
    th: &Theme,
    m: Modality,
    hits: &mut Hits<Subject>,
) {
    let mut x = r.x + 1;
    for &a in acts {
        let w = (a.label().chars().count() as u16 + 6).max(12);
        if x + w + 1 > end {
            break;
        }
        let b = Rect { x, width: w, ..r };
        let f = if a.destructive() { th.crit } else { th.text };
        let key = a.key().to_string();
        button(buf, b, a.glyph(), a.label(), Some(&key), f, th.sel, m, th);
        hits.push(
            b,
            Hit {
                slot: 0,
                t: Target::Act(a),
            },
        );
        x += w + 1;
    }
}
