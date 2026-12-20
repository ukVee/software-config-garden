//! The bottom sheets: the chrome every sheet shares, and the stack over the
//! stage column that a card, a tile or a row drills into. The stack covers the
//! stage only, so the rail and the watch list stay live beside it.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;

use super::content;
use super::dock;
use super::kit::{
    Anim, Hit, Hits, Pane, Target, Theme, UiCmd, bg_only, button, clear, fg, fgb, hrule, put,
    put_c, shorten, tint,
};
use super::model::{Act, Model, Subject};
use super::overview::{self, View};
use super::registry::Source;
use super::touch::{Dir, Modality};

/// From this height a sheet has a grab handle and header buttons.
pub(super) const HEADED: u16 = 8;

/// The stack's heights, as shares of the stage column.
const RESTING: f32 = 0.62;
const FULL: f32 = 1.0;
/// A handle let go below this dismisses; above [`TALL`] it goes to full.
const DISMISS: f32 = 0.35;
const TALL: f32 = 0.78;

fn hit(t: Target<Subject>) -> Hit<Subject> {
    Hit { slot: 0, t }
}

/// The bottom `h` rows of `area` as a sheet over a scrim: the raised ground,
/// and the handle and ✕ of a tall one. Returns the header row left of ✕, for
/// the title, and the rows under the header.
pub(super) fn chrome(
    buf: &mut Buffer,
    area: Rect,
    h: u16,
    close_key: Option<&str>,
    th: &Theme,
    m: Modality,
    hits: &mut Hits<Subject>,
) -> (Rect, Rect) {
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
    tint(buf, scrim, th.dim, th.bg);
    hits.push(scrim, hit(Target::Scrim));
    clear(buf, r, th.raised);
    hits.push(r, hit(Target::Pane));

    let headed = h >= HEADED;
    let top = if headed { 4 } else { 1.min(h) };
    let title = if headed {
        let edge = Rect { height: 1, ..r };
        hrule(buf, r.x, r.y, r.width, th.line, "▁");
        bg_only(buf, edge, th.bg);
        put_c(buf, r, r.y + 1, "━━━━━━", fg(th.sub));
        hits.push(Rect { height: top, ..r }, hit(Target::Handle));
        let w = 8.min(r.width);
        let close = Rect {
            x: r.x + r.width - w,
            y: r.y + 1,
            width: w,
            height: 3,
        };
        button(buf, close, "✕", "", close_key, th.body, th.sel, m, th);
        hits.push(close, hit(Target::Close));
        Rect::new(r.x + 2, r.y + 2, r.width.saturating_sub(w + 3), 1)
    } else {
        Rect::new(r.x + 1, r.y, r.width.saturating_sub(2), 1.min(h))
    };
    let body = Rect {
        y: r.y + top,
        height: h - top,
        ..r
    };
    (title, body)
}

/// The acts a sheet on `s` offers in its own row; a reading offers none.
fn acts_of(m: &Model, s: Subject) -> Vec<Act> {
    match s {
        Subject::Source(
            Source::Keeperd | Source::Vault | Source::Growlightd | Source::Fleet | Source::Build,
        )
        | Subject::Agent(_)
        | Subject::Held(_) => Act::for_subject(m, s),
        _ => Vec::new(),
    }
}

/// The sheet over the stage column, and the views drilled through inside it.
#[derive(Debug)]
pub struct Sheet {
    /// The view it was raised on first; never empty.
    panes: Vec<Pane<Subject>>,
    height: Anim,
    /// Sliding away: drawn, but no longer listening.
    closing: bool,
    /// Rows of the column it was last drawn in: what a dragged row is worth.
    column: u16,
    /// Whether the last draw gave it an action row.
    acting: bool,
}

impl Sheet {
    pub fn new(s: Subject) -> Self {
        let mut height = Anim::with_speed(0.0, 14.0);
        height.set(RESTING);
        Sheet {
            panes: vec![Pane::new(s)],
            height,
            closing: false,
            column: 0,
            acting: false,
        }
    }

    pub fn top(&self) -> &Pane<Subject> {
        &self.panes[self.panes.len() - 1]
    }

    pub fn top_mut(&mut self) -> &mut Pane<Subject> {
        let last = self.panes.len() - 1;
        &mut self.panes[last]
    }

    pub fn depth(&self) -> usize {
        self.panes.len()
    }

    pub fn is_up(&self) -> bool {
        !self.closing
    }

    /// Whether it showed its subject's acts in a row of its own.
    pub fn shows_acts(&self) -> bool {
        self.acting
    }

    /// Drill to `s`, one level further.
    pub fn push(&mut self, s: Subject) {
        if self.top().subject != s {
            self.panes.push(Pane::new(s));
        }
    }

    /// One level back; the first level closes the sheet.
    pub fn back(&mut self) {
        if self.panes.len() > 1 {
            self.panes.pop();
        } else {
            self.close();
        }
    }

    pub fn close(&mut self) {
        self.closing = true;
        self.height.set(0.0);
    }

    pub fn toggle_tall(&mut self) {
        let tall = self.height.target > RESTING;
        self.height.set(if tall { RESTING } else { FULL });
    }

    /// The height it has, or is heading for; a drag starts from the former.
    pub fn height(&self) -> f32 {
        self.height.value()
    }

    /// The handle is `dy` rows from where it was taken at height `from`.
    pub fn drag_to(&mut self, from: f32, dy: i32) -> bool {
        let before = self.height.value();
        let rows = f32::from(self.column.max(1));
        self.height
            .snap((from - dy as f32 / rows).clamp(0.05, FULL));
        self.height.value() != before
    }

    /// The handle was let go: dismiss, go to full or settle back.
    pub fn release(&mut self, swipe: Option<Dir>) {
        let at = self.height.value();
        if swipe == Some(Dir::Down) || at < DISMISS {
            self.close();
        } else if swipe == Some(Dir::Up) || at > TALL {
            self.height.set(FULL);
        } else {
            self.height.set(RESTING);
        }
    }

    /// A drag that was broken off: go back to `from`.
    pub fn settle_at(&mut self, from: f32) {
        self.height.set(from);
    }

    pub fn step(&mut self, dt: f32) -> bool {
        self.height.step(dt)
    }

    /// Whether it has slid all the way out.
    pub fn gone(&self) -> bool {
        self.closing && self.height.value() <= 0.0
    }

    /// Draw over the stage `column` and record the hits; a closing sheet
    /// records none.
    pub fn draw(&mut self, buf: &mut Buffer, column: Rect, v: &View, hits: &mut Hits<Subject>) {
        self.column = column.height;
        self.acting = false;
        let rows = (f32::from(column.height) * self.height.value()).round() as u16;
        let rows = rows.min(column.height);
        if rows == 0 {
            return;
        }
        let mut unheard = Hits::default();
        let hits = if self.closing { &mut unheard } else { hits };
        let (th, m) = (v.th, v.scene.modality);
        let deep = self.panes.len() > 1;
        // Esc pops a level, so it is ✕ only on the last one.
        let close_key = (!deep).then_some("esc");
        let (mut title, body) = chrome(buf, column, rows, close_key, th, m, hits);
        let headed = rows >= HEADED;
        if headed && deep && title.width >= 20 {
            let back = Rect::new(title.x - 1, title.y - 1, 8, 3);
            button(buf, back, "◂", "back", Some("esc"), th.text, th.sel, m, th);
            hits.push(back, hit(Target::Back));
            title.x += 8;
            title.width -= 8;
        }
        // The notifications are a list, not something to keep on the stage.
        let stageable = self.top().subject != Subject::Notifs;
        if headed && stageable && title.width >= 22 {
            let stage = Rect::new(title.right() - 10, title.y - 1, 9, 3);
            button(buf, stage, "⇱", "stage", Some("o"), th.body, th.sel, m, th);
            hits.push(stage, hit(Target::Ui(UiCmd::Stage)));
            title.width -= 11;
        }
        let pane = self.top_mut();
        let name = content::heading(v.scene.model, pane.subject);
        let name = shorten(&name, title.width.into());
        put(buf, title.x, title.y, title.width, &name, fgb(th.text));
        let subject = pane.subject;
        let acts = acts_of(v.scene.model, subject);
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
        overview::draw(buf, view, pane, v, hits);
        self.acting = foot > 0;
        if foot > 0 {
            let row = Rect {
                y: view.bottom(),
                height: foot,
                ..body
            };
            dock::act_buttons(buf, row, row.right(), &acts, th, m, hits);
        }
    }
}
