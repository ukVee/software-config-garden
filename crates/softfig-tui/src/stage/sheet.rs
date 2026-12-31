//! The bottom sheets: the stack over the stage column that a card, a tile or
//! a row drills into. The stack covers the stage only, so the rail and the
//! watch list stay live beside it.
//!
//! This holds the stack's state. How a sheet looks, the chrome every sheet
//! shares included, is in `sheet/draw.rs`: [`geom`] reports the lengths the
//! state keeps, [`Sheet::fit`] keeps them, then [`draw`] paints.

use super::model::{Act, Model, Subject};
use super::registry::Source;
use super::state::{Anim, Pane};
use super::touch::Dir;

mod draw;
pub use draw::{Geom, draw, geom};
pub(super) use draw::{body_of, chrome};

/// The stack's heights, as shares of the stage column.
const RESTING: f32 = 0.62;
const FULL: f32 = 1.0;
/// A handle let go below this dismisses; above [`TALL`] it goes to full.
const DISMISS: f32 = 0.35;
const TALL: f32 = 0.78;

/// The acts a sheet on `s` offers in its own row; a reading offers none.
fn acts_of(m: &Model, s: Subject) -> Vec<Act> {
    match s {
        Subject::Source(
            Source::Keeperd | Source::Vault | Source::Growlightd | Source::Fleet | Source::Build,
        )
        | Subject::Agent(_)
        | Subject::Held(_)
        | Subject::Holds => Act::for_subject(m, s),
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
    /// Rows of the column it was last fitted to: what a dragged row is worth.
    column: u16,
    /// Whether the last fit gave it an action row.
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

    /// Keep what the last [`geom`] reported: the column's rows, what a
    /// dragged row is worth, and whether it gave the sheet an action row.
    pub fn fit(&mut self, g: Geom) {
        self.column = g.area.height;
        self.acting = g.foot > 0;
    }
}

#[cfg(test)]
mod tests {
    use ratatui::layout::Rect;

    use super::*;

    /// A sheet on `s` that has slid to rest, fitted to a column `rows` tall.
    fn rested(s: Subject, rows: u16, foot: u16) -> Sheet {
        let mut sheet = Sheet::new(s);
        while sheet.step(0.05) {}
        sheet.fit(Geom {
            area: Rect::new(0, 0, 40, rows),
            rows,
            view: Rect::default(),
            foot,
        });
        sheet
    }

    #[test]
    fn a_drag_is_worth_the_fitted_column() {
        let mut sheet = rested(Subject::Overview, 20, 0);
        let from = sheet.height();
        assert!((from - RESTING).abs() < 0.01);
        assert!(sheet.drag_to(from, 4));
        assert!((sheet.height() - (from - 0.2)).abs() < 1e-4);
        // A column twice as tall halves what each row is worth.
        sheet.fit(Geom {
            area: Rect::new(0, 0, 40, 40),
            ..Geom::default()
        });
        assert!(sheet.drag_to(from, 4));
        assert!((sheet.height() - (from - 0.1)).abs() < 1e-4);
        assert!(!sheet.drag_to(from, 4), "the same drag again moves nothing");
    }

    #[test]
    fn release_dismisses_goes_full_or_settles() {
        let mut low = rested(Subject::Overview, 20, 0);
        low.drag_to(low.height(), 10);
        low.release(None);
        assert!(!low.is_up());

        let mut tall = rested(Subject::Overview, 20, 0);
        tall.drag_to(tall.height(), -4);
        tall.release(None);
        while tall.step(0.05) {}
        assert!((tall.height() - FULL).abs() < 0.01 && tall.is_up());

        let mut flick = rested(Subject::Overview, 20, 0);
        flick.release(Some(Dir::Down));
        while flick.step(0.05) {}
        assert!(flick.gone());
    }

    #[test]
    fn back_pops_a_level_then_closes() {
        let mut sheet = rested(Subject::Overview, 20, 0);
        sheet.push(Subject::Notifs);
        sheet.push(Subject::Notifs);
        assert_eq!(sheet.depth(), 2, "pushing the top again adds no level");
        sheet.back();
        assert_eq!((sheet.depth(), sheet.is_up()), (1, true));
        assert_eq!(sheet.top().subject, Subject::Overview);
        sheet.back();
        assert!(!sheet.is_up());
    }

    #[test]
    fn fit_keeps_whether_there_is_an_action_row() {
        let mut sheet = rested(Subject::Overview, 20, 3);
        assert!(sheet.shows_acts());
        sheet.fit(Geom::default());
        assert!(!sheet.shows_acts());
    }
}
