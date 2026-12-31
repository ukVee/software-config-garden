//! How the stage front looks: the frame's regions and the painting of each.
//!
//! The front's state and input live in the parent module; this one reads them,
//! fits the panes to the frame and paints. Restyling happens here.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;

use super::*;
use crate::stage::kit::{button, clear, fg, fgb, hints, hrule, put, shorten, vrule};

/// From this width the watch list is a column beside the stage; below it, a
/// shelf under the stage.
const WIDE: u16 = 110;
/// From this height the rail and the touch dock take three rows.
const ROOMY: u16 = 30;
const SHELF_ROWS: u16 = 3;
/// A narrow frame under this width or height keeps the shelf behind a dock
/// button: it shows only while it has the keys.
pub(super) const SHELF_FITS: (u16, u16) = (60, 20);

/// The frame at this size: where the rail, stage, list, dock and hints go.
/// `None` when it is too small to hold one. A finger gets a taller dock, and
/// the shelf under a narrow stage folds away while a sheet has the keys.
pub(super) fn frame(area: Rect, finger: bool, sheet_up: bool, list_active: bool) -> Option<Frame> {
    if area.width < 20 || area.height < 6 {
        return None;
    }
    let roomy = area.height >= ROOMY;
    let rail_h = if roomy { 3 } else { 1 };
    let narrow = area.width < WIDE;
    let fits = area.width >= SHELF_FITS.0 && area.height >= SHELF_FITS.1;
    let tucked = narrow && !fits;
    // The narrow layout keeps a finger's dock for as long as it has room.
    let tall = roomy || (narrow && area.height >= SHELF_FITS.1);
    let dock_h = if tall && finger { 3 } else { 1 };
    let rail = Rect {
        height: rail_h,
        ..area
    };
    let hints = Rect {
        y: area.y + area.height - 1,
        height: 1,
        ..area
    };
    let dock = Rect {
        y: hints.y.saturating_sub(dock_h),
        height: dock_h,
        ..area
    };
    let top = area.y + rail_h;
    let body = Rect {
        y: top,
        height: dock.y.saturating_sub(top),
        ..area
    };
    let over = Rect {
        height: hints.y - area.y,
        ..area
    };
    if !narrow {
        let sw = (f32::from(body.width) * 0.64).round() as u16;
        let stage = Rect { width: sw, ..body };
        let list = Rect {
            x: body.x + sw + 1,
            width: body.width - sw - 1,
            ..body
        };
        return Some(Frame {
            rail,
            stage,
            sheet: stage,
            list,
            shelf: false,
            dock,
            hints,
            over,
            tucked,
        });
    }
    let active = list_active && !sheet_up;
    let sh = match (tucked, active) {
        (false, _) => SHELF_ROWS.min(body.height / 2),
        (true, true) => SHELF_ROWS.min(body.height),
        (true, false) => 0,
    };
    let stage = Rect {
        height: body.height - sh,
        ..body
    };
    let list = Rect {
        y: stage.bottom(),
        height: sh,
        ..body
    };
    Some(Frame {
        rail,
        stage,
        sheet: body,
        list,
        shelf: true,
        dock,
        hints,
        over,
        tucked,
    })
}

impl StageFront {
    pub fn draw(&mut self, buf: &mut Buffer, area: Rect) {
        self.hits.clear();
        let th = self.th;
        clear(buf, area, th.bg);
        let finger = self.finger();
        let f = frame(area, finger, self.sheet_up().is_some(), self.watch.active);
        self.fit_frame(f.as_ref());
        let Some(f) = f else {
            return;
        };
        let m = self.rec.modality;
        rail::draw(buf, f.rail, &self.model, &th, &mut self.hits);
        if f.shelf {
            self.draw_under(|front| {
                front.draw_stage(buf, f.stage);
                front.draw_watch(buf, f.list, true);
            });
            self.draw_sheet(buf, f.sheet);
        } else {
            self.draw_under(|front| front.draw_stage(buf, f.stage));
            self.draw_sheet(buf, f.sheet);
            vrule(buf, f.list.x - 1, f.list.y, f.list.height, fg(th.line), "│");
            self.draw_watch(buf, f.list, false);
        }
        self.draw_dock(buf, f.dock);
        self.draw_hints(buf, f.hints);
        self.draw_toss(buf, area);
        if let Some(overlay) = &mut self.overlay {
            let over = f.over;
            let view = View {
                scene: Scene {
                    model: &self.model,
                    now: self.now,
                    modality: m,
                    finger,
                    picked: None,
                    active: true,
                },
                th: &th,
                bg: th.raised,
            };
            let g = overlay::geom(over, overlay, &view);
            overlay.fit(g, view.scene.model);
            overlay::draw(overlay, buf, over, &view, &mut self.hits);
        }
        self.toast.draw(buf, area, &th);
    }

    /// Only what works from where the keys are.
    fn draw_hints(&self, buf: &mut Buffer, r: Rect) {
        let th = self.th;
        hints(buf, r, &th, self.rec.modality, &self.hint_items(), th.name);
    }

    /// The card or row under the pointer on its way to the list.
    fn draw_toss(&self, buf: &mut Buffer, area: Rect) {
        let Some(Drag {
            kind: DragKind::Toss(s, x, y),
            ..
        }) = self.drag
        else {
            return;
        };
        let th = self.th;
        let label = format!(" ⇥ watch {} ", shorten(&self.model.title(s), 24));
        let w = (label.chars().count() as u16).min(area.width);
        let left = x
            .saturating_sub(w / 2)
            .clamp(area.x, area.x + area.width - w);
        let top = y.saturating_sub(1).clamp(area.y, area.y + area.height - 3);
        let (f, b) = if self.on_list(x, y) {
            (th.ink, th.accent)
        } else {
            (th.text, th.sel)
        };
        clear(buf, Rect::new(left, top, w, 3), b);
        put(buf, left, top + 1, w, &label, fgb(f).bg(b));
    }

    /// Draw what lies under the sheet: what its scrim covers takes no input.
    fn draw_under(&mut self, draw: impl FnOnce(&mut Self)) {
        if self.sheet_up().is_some() {
            let hits = std::mem::take(&mut self.hits);
            draw(self);
            self.hits = hits;
        } else {
            draw(self);
        }
    }

    /// Draw the sheet, if there is one, over `column`.
    fn draw_sheet(&mut self, buf: &mut Buffer, column: Rect) {
        let finger = self.finger();
        let Some(sheet) = &mut self.sheet else {
            return;
        };
        let view = View {
            scene: Scene {
                model: &self.model,
                now: self.now,
                modality: self.rec.modality,
                finger,
                picked: self.picked,
                active: !self.watch.active,
            },
            th: &self.th,
            bg: self.th.raised,
        };
        let g = sheet::geom(column, sheet, &view);
        sheet.fit(g);
        let placed = overview::measure(g.view, sheet.top(), &view);
        if let Some(p) = &placed {
            sheet.top_mut().fit(p.items(), p.content_h(), g.view.height);
        }
        sheet::draw(sheet, buf, &g, placed.as_ref(), &view, &mut self.hits);
    }

    fn draw_stage(&mut self, buf: &mut Buffer, r: Rect) {
        if r.height == 0 {
            return;
        }
        let th = self.th;
        let modality = self.rec.modality;
        clear(buf, r, th.surface);
        // A drilled view in touch needs a back button a finger can hit.
        let drilled = !self.back.is_empty();
        let finger = self.finger();
        let head = if drilled && finger && r.height >= 6 {
            3
        } else {
            2
        };
        let mut x = r.x + 1;
        if drilled {
            let back = Rect {
                x,
                width: 8.min(r.width.saturating_sub(1)),
                height: (head - 1).min(r.height),
                ..r
            };
            button(
                buf,
                back,
                "◂",
                "back",
                Some("esc"),
                th.text,
                th.sel,
                modality,
                &th,
            );
            self.hits.push(
                back,
                Hit {
                    slot: 0,
                    t: Target::Back,
                },
            );
            x += 9;
        }
        let room = (r.x + r.width).saturating_sub(x + 1);
        let subject = self.pane.subject;
        let title = content::heading(&self.model, subject);
        put(buf, x, r.y, room, &title, fgb(th.text));
        if head > 2 {
            put(
                buf,
                x,
                r.y + 1,
                room,
                &self.model.crumb(subject),
                fg(th.sub),
            );
        }
        if r.height < head {
            return;
        }
        hrule(buf, r.x, r.y + head - 1, r.width, th.accent, "━");
        let body = Rect {
            y: r.y + head,
            height: r.height - head,
            ..r
        };
        let view = View {
            scene: Scene {
                model: &self.model,
                now: self.now,
                modality,
                finger,
                picked: self.picked,
                active: !self.watch.active,
            },
            th: &th,
            bg: th.surface,
        };
        overview::draw(buf, body, &mut self.pane, &view, &mut self.hits);
    }

    fn draw_watch(&mut self, buf: &mut Buffer, r: Rect, shelf: bool) {
        let th = self.th;
        let view = View {
            scene: Scene {
                model: &self.model,
                now: self.now,
                modality: self.rec.modality,
                finger: self.finger(),
                picked: None,
                active: self.watch.active,
            },
            th: &th,
            bg: th.surface,
        };
        let drag = match self.drag {
            Some(Drag {
                kind: DragKind::Tile(s, d),
                ..
            }) => Some((s, d)),
            _ => None,
        };
        let g = watch::geom(r, shelf, !view.scene.finger);
        self.watch.fit(g, view.scene.model, view.scene.now);
        watch::draw(&self.watch, buf, r, &view, drag, &mut self.hits);
    }

    fn draw_dock(&mut self, buf: &mut Buffer, r: Rect) {
        let (acts, list) = self.dock_items();
        dock::draw(
            buf,
            r,
            &acts,
            list,
            &self.th,
            self.rec.modality,
            &mut self.hits,
        );
    }
}
