//! How the watch list looks: the column or shelf, its title and its tiles.
//! The list's state is [`WatchList`]; this only reads it. [`geom`] reports
//! the lengths the state lays its tiles out by.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::Color;

use super::super::kit::{
    Theme, blit_xy, button, chart, clear, fg, fgb, on, put, put_c, vrule, wrap,
};
use super::super::model::{NO_READING, Subject};
use super::super::overview::{View, metric_row};
use super::super::registry::{Level, key_metrics_of, metrics_of};
use super::super::state::{Hit, Hits, Target};
use super::super::touch::Modality;
use super::{PANE_SLOT, WatchList, brief, kind_line, level_of};

/// A chip's width on the shelf.
const CHIP_W: u16 = 33;
/// The shelf's label column, on a shelf at least [`LABELLED`] wide.
const LABEL_W: u16 = 12;
const LABELLED: u16 = 60;
/// Tile heights: (at rest, with the keys or the pointer on it).
const DENSE_H: (u16, u16) = (5, 10);
const TOUCH_H: (u16, u16) = (7, 15);
/// The window a tile's chart covers, in seconds.
const CHART_SECS: i64 = 1800;

/// The geometry of a list drawn into `area`, reported to the state.
#[derive(Clone, Copy, Debug, Default)]
pub struct Geom {
    /// Where the list is drawn: what [`WatchList::covers`] tests.
    pub area: Rect,
    /// Chips in a row under the stage, not tiles in a column.
    pub shelf: bool,
    /// The length the tiles are seen through: rows in the column, cells on
    /// the shelf.
    pub view: u16,
    /// The length PageUp/PageDown halve.
    pub page: u16,
    /// A tile's length (at rest, with the keys or the pointer on it).
    pub tile: (u16, u16),
}

/// The geometry of a list drawn into `area`; `dense` rows are for the mouse
/// and keys.
pub fn geom(area: Rect, shelf: bool, dense: bool) -> Geom {
    let r = tiles_area(area, shelf);
    let view = if shelf { r.width } else { r.height };
    let chip = CHIP_W.min(view);
    let tile = match (shelf, dense) {
        (true, _) => (chip, chip),
        (false, true) => DENSE_H,
        (false, false) => TOUCH_H,
    };
    let page = if shelf { view } else { area.height };
    Geom {
        area,
        shelf,
        view,
        page,
        tile,
    }
}

/// Draw `list` into `r`, as last fitted, and record its hits. `drag` is a
/// tile being slid out, and how far.
pub fn draw(
    list: &WatchList,
    buf: &mut Buffer,
    r: Rect,
    v: &View,
    drag: Option<(Subject, i32)>,
    hits: &mut Hits<Subject>,
) {
    let shelf = list.shelf;
    if r.height == 0 {
        return;
    }
    let th = v.th;
    clear(buf, r, th.bg);
    hits.push(
        r,
        Hit {
            slot: PANE_SLOT,
            t: Target::Pane,
        },
    );
    let title = format!("WATCHING {}", list.len());
    // Over the column; beside the chips on the shelf, if there is room.
    if !shelf {
        put(
            buf,
            r.x + 1,
            r.y,
            r.width.saturating_sub(2),
            &title,
            fgb(th.accent),
        );
    } else if r.width >= LABELLED {
        let y = r.y + r.height / 2;
        put(buf, r.x + 1, y, LABEL_W - 1, &title, fgb(th.accent));
    }
    if list.is_empty() {
        empty(buf, r, v);
        return;
    }
    let area = tiles_area(r, shelf);
    if area.height == 0 {
        return;
    }
    for s in list.order(v.scene.model, v.scene.now) {
        let Some(i) = list.index(s) else {
            continue;
        };
        let t = &list.tiles[i];
        let at = t.pos.value().round() as i32 - list.scroll;
        let len = t.len.value().round().max(0.0) as u16;
        let (w, h) = if shelf {
            (len, area.height.min(3))
        } else {
            (area.width, len)
        };
        if w < 8 || h == 0 {
            continue;
        }
        let (mut dx, mut dy) = if shelf { (at, 0) } else { (0, at) };
        if let Some((_, d)) = drag.filter(|(dragged, _)| *dragged == s) {
            if shelf {
                dy += d.max(0);
            } else {
                dx += d;
            }
        }
        let whole = Rect::new(area.x, area.y, w, h);
        let mut tmp = Buffer::empty(whole);
        let mut zones: Hits<Subject> = Hits::default();
        let tile = TileView {
            subject: s,
            slot: u16::try_from(i).unwrap_or(u16::MAX),
            focused: list.active && list.cursor == Some(s),
            lit: t.flash > 0.0,
            shelf,
        };
        tile.draw(&mut tmp, whole, v, &mut zones);
        blit_xy(buf, &tmp, dx, dy, area);
        hits.extend_shifted(&zones, dx, dy, area);
    }
}

/// Where the tiles go in a list drawn into `r`: right of the label on the
/// shelf, two rows under the header in the column.
fn tiles_area(r: Rect, shelf: bool) -> Rect {
    if shelf {
        let label = if r.width >= LABELLED { LABEL_W } else { 0 };
        return Rect {
            x: r.x + label,
            width: r.width - label,
            ..r
        };
    }
    let head = 2.min(r.height);
    Rect {
        y: r.y + head,
        height: r.height - head,
        ..r
    }
}

fn empty(buf: &mut Buffer, r: Rect, v: &View) {
    let th = v.th;
    if r.height < 2 {
        return;
    }
    let y = r.y + r.height / 2;
    put_c(buf, r, y, "nothing watched yet", fg(th.sub));
    if y + 1 < r.y + r.height {
        let how = match v.scene.modality {
            Modality::Touch => "hold a card and slide it here",
            Modality::Mouse => "drag a card here",
            Modality::Keys => "s watches the selected card",
        };
        put_c(buf, r, y + 1, how, fg(th.dim));
    }
}

/// One tile being painted.
struct TileView {
    subject: Subject,
    slot: u16,
    focused: bool,
    lit: bool,
    shelf: bool,
}

impl TileView {
    fn hit(&self, t: Target<Subject>) -> Hit<Subject> {
        Hit { slot: self.slot, t }
    }

    fn draw(&self, buf: &mut Buffer, r: Rect, v: &View, hits: &mut Hits<Subject>) {
        let (m, th, s) = (v.scene.model, v.th, self.subject);
        let bg = if self.focused { th.sel } else { th.raised };
        clear(buf, r, bg);
        hits.push(r, self.hit(Target::Slot));
        let src = m.source_of(s);
        let own = src.map_or(th.accent, |x| th.source(x));
        let level = level_of(m, s);
        let stripe = if self.lit {
            th.accent
        } else if level >= Level::Warn {
            th.level(level)
        } else {
            own
        };
        vrule(buf, r.x, r.y, r.height, on(stripe, bg), "▌");

        // ★ and ✕: finger-sized, narrower on the shelf.
        let (bw, bh) = if self.shelf {
            (3, r.height)
        } else {
            (5, 2.min(r.height))
        };
        let face = if self.focused { th.raised } else { th.surface };
        let pinned = m.habits.pinned(s);
        let right = r.x + r.width;
        let close = Rect::new(right.saturating_sub(bw), r.y, bw, bh);
        let pin = Rect::new(right.saturating_sub(2 * bw + 1), r.y, bw, bh);
        let (star, sc) = if pinned {
            ("★", th.warn)
        } else {
            ("☆", th.sub)
        };
        // Drawn as for touch: the keys are on the hint bar, not on each tile.
        let touch = Modality::Touch;
        button(buf, close, "✕", "", None, th.crit, face, touch, th);
        button(buf, pin, star, "", None, sc, face, touch, th);
        hits.push(close, self.hit(Target::SlotClose));
        hits.push(pin, self.hit(Target::Pin(s)));

        let icon = src.map_or("◆", |x| x.icon());
        put(buf, r.x + 2, r.y, 2, icon, fgb(own));
        let tw = r.width.saturating_sub(2 * bw + 6);
        let tc = if self.lit { th.accent } else { th.text };
        put(buf, r.x + 4, r.y, tw, &m.title(s), fgb(tc));
        if r.height < 2 {
            return;
        }
        if self.shelf {
            // Left of the buttons, which are as tall as the chip.
            let w = r.width.saturating_sub(2 * bw + 4);
            let style = body_style(th, level);
            put(buf, r.x + 2, r.y + 1, w, &brief(m, s), style);
            if r.height > 2 {
                put(buf, r.x + 2, r.y + 2, w, &kind_line(m, s), fg(th.sub));
            }
            return;
        }
        put(buf, r.x + 4, r.y + 1, tw, &kind_line(m, s), fg(th.sub));
        let body = Rect::new(
            r.x + 2,
            r.y + 2,
            r.width.saturating_sub(3),
            r.height.saturating_sub(2),
        );
        if body.height > 0 {
            self.body(buf, body, v, bg);
        }
    }

    fn body(&self, buf: &mut Buffer, r: Rect, v: &View, bg: Color) {
        let (m, th, s) = (v.scene.model, v.th, self.subject);
        let row = |k: u16| Rect::new(r.x, r.y + k, r.width, 1);
        match s {
            Subject::Metric(i) => {
                metric_row(buf, row(0), v, i);
                let d = m.def(i);
                let level = m.level(i);
                let color = if level >= Level::Warn {
                    th.level(level)
                } else {
                    th.source(d.source)
                };
                let plot = Rect::new(r.x, r.y + 1, r.width, r.height - 1);
                let points = m.hist(i, v.scene.now, CHART_SECS, usize::from(r.width));
                chart(buf, plot, &points, th, color, bg, &d, "-30m");
            }
            Subject::Source(src) => {
                put(buf, r.x, r.y, r.width, &m.summary(src), fg(th.body));
                let metrics = if self.focused {
                    metrics_of(src)
                } else {
                    key_metrics_of(src)
                };
                let room = usize::from(r.height - 1);
                for (k, i) in metrics.into_iter().take(room).enumerate() {
                    metric_row(buf, row(1 + k as u16), v, i);
                }
            }
            Subject::Agent(id) => {
                let Some(a) = m.agent(id) else {
                    put(buf, r.x, r.y, r.width, "left the fleet", fg(th.sub));
                    return;
                };
                let ctx = a.ctx.map_or_else(|| NO_READING.into(), |c| format!("{c}%"));
                let mut lines = vec![a.status.clone(), format!("context {ctx}")];
                lines.push(match &a.model {
                    Some(model) => format!("{} · {model}", a.backend),
                    None => a.backend.clone(),
                });
                lines.extend(a.activity.as_ref().map(|x| x.text.clone()));
                let level = level_of(m, s);
                for (k, line) in lines.iter().take(usize::from(r.height)).enumerate() {
                    let st = if k == 0 {
                        body_style(th, level)
                    } else {
                        fg(th.body)
                    };
                    put(buf, r.x, r.y + k as u16, r.width, line, st);
                }
            }
            Subject::Held(_)
            | Subject::Holds
            | Subject::Event(_)
            | Subject::Peer(_)
            | Subject::Notifs
            | Subject::Overview => {
                let text = brief(m, s);
                let lines = wrap(&text, usize::from(r.width));
                for (k, line) in lines.iter().take(usize::from(r.height)).enumerate() {
                    let y = r.y + k as u16;
                    put(buf, r.x, y, r.width, line, body_style(th, level_of(m, s)));
                }
            }
        }
    }
}

fn body_style(th: &Theme, level: Level) -> ratatui::style::Style {
    fg(if level >= Level::Warn {
        th.level(level)
    } else {
        th.body
    })
}
