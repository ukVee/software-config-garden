//! The thumb dock: the acts of what is in focus, then the palette and quit,
//! with the watch list's button before them on a frame too small to show it.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;

use super::kit::{Theme, button, clear};
use super::model::{Act, Subject};
use super::state::{Hit, Hits, Target, UiCmd};
use super::touch::Modality;

/// The width of the palette and quit buttons.
const END_W: u16 = 10;
/// The width of the watch list's button.
const LIST_W: u16 = 12;
/// A button narrower than this shows its glyph alone.
const WORDY: u16 = 8;

/// The watch list's button: how many tiles it holds, and whether it is shown.
#[derive(Clone, Copy, Debug)]
pub struct ListButton {
    pub tiles: usize,
    pub open: bool,
}

/// Draw `acts` from the left, as many as fit beside `☰ more` and `✕ quit` (and
/// the `list` button, if any); the palette holds the ones that do not.
pub fn draw(
    buf: &mut Buffer,
    r: Rect,
    acts: &[Act],
    list: Option<ListButton>,
    th: &Theme,
    m: Modality,
    hits: &mut Hits<Subject>,
) {
    clear(buf, r, th.bg);
    let hit = |t| Hit { slot: 0, t };

    // Narrow ends share the row.
    let share = r.width / (2 + u16::from(list.is_some()));
    let w = END_W.min(share);
    let word = |w: u16, label| if w < WORDY { "" } else { label };
    let quit = Rect {
        x: r.x + r.width - w,
        width: w,
        ..r
    };
    let label = word(w, "quit");
    button(buf, quit, "✕", label, Some("q"), th.body, th.raised, m, th);
    hits.push(quit, hit(Target::Ui(UiCmd::Quit)));

    let more = Rect {
        x: quit.x - w,
        width: w,
        ..r
    };
    let label = word(w, "more");
    button(buf, more, "☰", label, Some(":"), th.ink, th.accent, m, th);
    hits.push(more, hit(Target::Menu));

    let mut end = more.x;
    if let Some(list) = list {
        let w = LIST_W.min(share);
        let b = Rect {
            x: end - w,
            width: w,
            ..r
        };
        let (f, bg) = if list.open {
            (th.ink, th.accent)
        } else {
            (th.text, th.sel)
        };
        let label = if w < LIST_W {
            list.tiles.to_string()
        } else {
            format!("watch {}", list.tiles)
        };
        // No key badge: three letters would cover the label.
        button(buf, b, "≡", &label, None, f, bg, m, th);
        hits.push(b, hit(Target::Ui(UiCmd::Watch)));
        end = b.x;
    }

    act_buttons(buf, r, end, acts, th, m, hits);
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
