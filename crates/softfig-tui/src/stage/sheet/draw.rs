//! How a sheet looks: the chrome every sheet shares (scrim, raised ground,
//! handle, ✕), the stack's header buttons, and the action row at its foot.
//! The stack's state is [`Sheet`]; this only reads it. [`geom`] reports the
//! lengths the state keeps.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;

use super::super::content;
use super::super::dock;
use super::super::kit::{Theme, bg_only, button, clear, fg, fgb, hrule, put, put_c, shorten, tint};
use super::super::model::Subject;
use super::super::overview::{self, Placed, View};
use super::super::state::{Hit, Hits, Target, UiCmd};
use super::super::touch::Modality;
use super::{Sheet, acts_of};

/// From this height a sheet has a grab handle and header buttons.
const HEADED: u16 = 8;
/// The header rows of a headed sheet: edge, handle and buttons.
const HEADER_H: u16 = 4;
/// The ✕ button's width.
const CLOSE_W: u16 = 8;

fn hit(t: Target<Subject>) -> Hit<Subject> {
    Hit { slot: 0, t }
}

/// Where the parts of a sheet `h` rows tall at the bottom of `area` go.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Frame {
    /// The sheet itself.
    sheet: Rect,
    /// The rows above it, under the scrim.
    scrim: Rect,
    /// A headed sheet's header rows and its ✕; `None` below [`HEADED`].
    header: Option<(Rect, Rect)>,
    /// The header row left of ✕, for the title.
    title: Rect,
    /// The rows under the header.
    body: Rect,
}

/// Lay out a sheet `h` rows tall at the bottom of `area`, without drawing.
fn frame(area: Rect, h: u16) -> Frame {
    let h = h.min(area.height);
    let r = Rect {
        y: area.y + area.height - h,
        height: h,
        ..area
    };
    let scrim = Rect {
        height: area.height - h,
        ..area
    };
    let headed = h >= HEADED;
    let top = if headed { HEADER_H } else { 1.min(h) };
    let (header, title) = if headed {
        let w = CLOSE_W.min(r.width);
        let close = Rect {
            x: r.x + r.width - w,
            y: r.y + 1,
            width: w,
            height: 3,
        };
        let title = Rect::new(r.x + 2, r.y + 2, r.width.saturating_sub(w + 3), 1);
        (Some((Rect { height: top, ..r }, close)), title)
    } else {
        (
            None,
            Rect::new(r.x + 1, r.y, r.width.saturating_sub(2), 1.min(h)),
        )
    };
    let body = Rect {
        y: r.y + top,
        height: h - top,
        ..r
    };
    Frame {
        sheet: r,
        scrim,
        header,
        title,
        body,
    }
}

/// The rows under the header of a sheet `h` rows tall at the bottom of
/// `area`: what [`chrome`] returns second, without drawing.
pub(in super::super) fn body_of(area: Rect, h: u16) -> Rect {
    frame(area, h).body
}

/// The bottom `h` rows of `area` as a sheet over a scrim: the raised ground,
/// and the handle and ✕ of a tall one. Returns the header row left of ✕, for
/// the title, and the rows under the header.
pub(in super::super) fn chrome(
    buf: &mut Buffer,
    area: Rect,
    h: u16,
    close_key: Option<&str>,
    th: &Theme,
    m: Modality,
    hits: &mut Hits<Subject>,
) -> (Rect, Rect) {
    let f = frame(area, h);
    let r = f.sheet;
    tint(buf, f.scrim, th.dim, th.bg);
    hits.push(f.scrim, hit(Target::Scrim));
    clear(buf, r, th.raised);
    hits.push(r, hit(Target::Pane));
    if let Some((handle, close)) = f.header {
        let edge = Rect { height: 1, ..r };
        hrule(buf, r.x, r.y, r.width, th.line, "▁");
        bg_only(buf, edge, th.bg);
        put_c(buf, r, r.y + 1, "━━━━━━", fg(th.sub));
        hits.push(handle, hit(Target::Handle));
        button(buf, close, "✕", "", close_key, th.body, th.sel, m, th);
        hits.push(close, hit(Target::Close));
    }
    (f.title, f.body)
}

/// The geometry of a sheet drawn over a stage column, reported to the state.
#[derive(Clone, Copy, Debug, Default)]
pub struct Geom {
    /// The stage column it is drawn over: its rows are what a dragged row is
    /// worth.
    pub area: Rect,
    /// The rows the sheet takes at its height; 0 draws nothing.
    pub rows: u16,
    /// Where the top pane is drawn: the body left over the action row.
    pub view: Rect,
    /// The action row's rows at the foot; 0 is none.
    pub foot: u16,
}

/// Measure `sheet` over the stage `column`, without drawing.
pub fn geom(column: Rect, sheet: &Sheet, v: &View) -> Geom {
    let rows = (f32::from(column.height) * sheet.height()).round() as u16;
    let rows = rows.min(column.height);
    if rows == 0 {
        return Geom {
            area: column,
            ..Geom::default()
        };
    }
    let body = frame(column, rows).body;
    let acts = acts_of(v.scene.model, sheet.top().subject);
    // The action row takes the foot of the sheet, under the thumb.
    let foot = match body.height {
        _ if acts.is_empty() => 0,
        10.. if v.scene.finger => 3,
        5.. => 1,
        _ => 0,
    };
    let view = Rect {
        height: body.height - foot,
        ..body
    };
    Geom {
        area: column,
        rows,
        view,
        foot,
    }
}

/// Draw `sheet` as `g` measured it, with its top pane fitted to `placed`,
/// and record the hits; a closing sheet records none.
pub fn draw(
    sheet: &Sheet,
    buf: &mut Buffer,
    g: &Geom,
    placed: Option<&Placed>,
    v: &View,
    hits: &mut Hits<Subject>,
) {
    if g.rows == 0 {
        return;
    }
    let mut unheard = Hits::default();
    let hits = if sheet.closing { &mut unheard } else { hits };
    let (th, m) = (v.th, v.scene.modality);
    let deep = sheet.depth() > 1;
    // Esc pops a level, so it is ✕ only on the last one.
    let close_key = (!deep).then_some("esc");
    let (mut title, body) = chrome(buf, g.area, g.rows, close_key, th, m, hits);
    let headed = g.rows >= HEADED;
    if headed && deep && title.width >= 20 {
        let back = Rect::new(title.x - 1, title.y - 1, 8, 3);
        button(buf, back, "◂", "back", Some("esc"), th.text, th.sel, m, th);
        hits.push(back, hit(Target::Back));
        title.x += 8;
        title.width -= 8;
    }
    let pane = sheet.top();
    // The notifications are a list, not something to keep on the stage.
    let stageable = pane.subject != Subject::Notifs;
    if headed && stageable && title.width >= 22 {
        let stage = Rect::new(title.right() - 10, title.y - 1, 9, 3);
        button(buf, stage, "⇱", "stage", Some("o"), th.body, th.sel, m, th);
        hits.push(stage, hit(Target::Ui(UiCmd::Stage)));
        title.width -= 11;
    }
    let name = content::heading(v.scene.model, pane.subject);
    let name = shorten(&name, title.width.into());
    put(buf, title.x, title.y, title.width, &name, fgb(th.text));
    if let Some(placed) = placed {
        overview::paint_fitted(buf, g.view, pane, placed, v, hits);
    }
    if g.foot > 0 {
        let acts = acts_of(v.scene.model, pane.subject);
        let row = Rect {
            y: g.view.bottom(),
            height: g.foot,
            ..body
        };
        dock::act_buttons(buf, row, row.right(), &acts, th, m, hits);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_parts_tile_the_area() {
        let area = Rect::new(3, 2, 40, 20);
        for h in [0, 1, 5, HEADED - 1, HEADED, 20, 30] {
            let f = frame(area, h);
            let h = h.min(area.height);
            assert_eq!(f.scrim.height + f.sheet.height, area.height, "h {h}");
            assert_eq!(f.sheet.bottom(), area.bottom(), "h {h}");
            assert_eq!(f.body.bottom(), f.sheet.bottom(), "h {h}");
            assert_eq!(f.header.is_some(), h >= HEADED, "h {h}");
            assert!(f.title.height <= 1 && f.body.y >= f.title.y, "h {h}");
        }
    }
}
