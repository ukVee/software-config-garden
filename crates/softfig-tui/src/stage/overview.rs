//! How the stage column's body looks: the blocks [`content`] lists for a
//! view (the NEEDS YOU strip and the cards of the Overview, or what a card or
//! row drills into) given heights, places, colours and glyphs. What a view
//! holds is decided in [`content`] and [`detail`]; a restyle changes this file.
//!
//! A frame is laid out as blocks in content coordinates, painted into an
//! off-screen buffer and blitted through the pane's scroll, so a half-visible
//! card is clipped and not dropped. The openable blocks are the pane's items.
//!
//! [`content`]: super::content
//! [`detail`]: super::detail

use std::collections::VecDeque;

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::Color;

use super::content::{Content, Kind, Scene, age};
use super::detail;
use super::kit::{
    Theme, bg_only, big, big_width, blit_xy, button, chart, chip, clear, fg, fgb, hrule, on, put,
    put_r, shorten, spark, vrule, wrap,
};
use super::model::{HIST, NO_READING, NameId, Sample, Subject, Why, window_of};
use super::registry::{Level, MetricDef, REGISTRY, Source, key_metrics_of, metric_index};
use super::state::{Hit, Hits, Pane, RANGES, Target};
use super::touch::Modality;

/// The narrowest card; a wider stage fits more cards side by side.
const CARD_W: u16 = 36;
const MAX_COLS: u16 = 3;
/// The window a card's sparkline covers, in seconds.
const SPARK_SECS: i64 = 1800;
/// Rows of a chart under its metric's line.
pub(super) const CHART_H: u16 = 6;

/// What a frame of the stage body is drawn from: the scene, and how it looks.
pub struct View<'a> {
    pub scene: Scene<'a>,
    pub th: &'a Theme,
    /// The ground the view lies on: the stage's, or a sheet's.
    pub bg: Color,
}

/// The width of one chart range button and the gap after it.
const RANGE_W: u16 = 9;

/// A block placed in content coordinates: `x` is a screen column, `y` counts
/// from the top of the scrolled content.
struct Block {
    r: Rect,
    kind: Kind,
}

/// How many rows `kind` takes in a column `w` wide. Every block's height is
/// chosen here, so a restyle changes a height without touching content.
fn height(kind: &Kind, w: u16, v: &View) -> u16 {
    // A finger needs three rows to hit a row that opens.
    let row = if v.scene.finger { 3 } else { 1 };
    match kind {
        Kind::Text { text, max, .. } => wrap(text, usize::from(w)).len().min(*max) as u16,
        Kind::Need(..) | Kind::Row { .. } | Kind::Ranges(_) => row,
        Kind::Card(s) => (2 + key_metrics_of(*s).len() as u16).max(row),
        Kind::MetricChart(i, range) => {
            // A window with nothing in it needs one line to say so.
            let span = RANGES[usize::from(*range)].1 as i64 * 60;
            let m = v.scene.model;
            let empty = m
                .hist(*i, v.scene.now, span, HIST)
                .iter()
                .all(Option::is_none);
            1 + if empty { 1 } else { CHART_H }
        }
        Kind::Chart(..) => CHART_H + 3,
        Kind::CtxChart(..) => CHART_H,
        Kind::Big(_) => 3,
        Kind::Heading(..) | Kind::Gap | Kind::Metric(_) | Kind::Fact(..) => 1,
    }
}

/// Place `kinds` top to bottom in a column at `x`, `w` wide; also the height
/// of the whole. Consecutive cards share rows, as many as fit across.
fn layout(kinds: Vec<Kind>, x: u16, w: u16, v: &View) -> (Vec<Block>, u16) {
    let mut blocks = Vec::with_capacity(kinds.len());
    let mut y: u16 = 0;
    let mut cards: Vec<Source> = Vec::new();
    let mut kinds = kinds.into_iter().peekable();
    while let Some(kind) = kinds.next() {
        if let Kind::Card(s) = kind {
            cards.push(s);
            if matches!(kinds.peek(), Some(Kind::Card(_))) {
                continue;
            }
            let cols = (w / CARD_W).clamp(1, MAX_COLS);
            let cw = w.saturating_sub(cols - 1) / cols;
            for chunk in cards.chunks(usize::from(cols)) {
                let h = chunk
                    .iter()
                    .map(|s| height(&Kind::Card(*s), w, v))
                    .max()
                    .unwrap_or(2);
                for (k, &s) in chunk.iter().enumerate() {
                    let r = Rect::new(x + k as u16 * (cw + 1), y, cw, h);
                    blocks.push(Block {
                        r,
                        kind: Kind::Card(s),
                    });
                }
                y = y.saturating_add(h + 1);
            }
            cards.clear();
            continue;
        }
        // A heading has a blank line above it, but not at the top.
        if matches!(kind, Kind::Heading(..)) && y > 0 {
            y += 1;
        }
        let h = height(&kind, w, v);
        blocks.push(Block {
            r: Rect::new(x, y, w, h),
            kind,
        });
        y = y.saturating_add(h);
    }
    (blocks, y)
}

/// Where a pane's blocks go in a rect: what [`measure`] reports, for
/// [`Pane::fit`] and then [`paint_fitted`].
pub struct Placed {
    blocks: Vec<Block>,
    content_h: u16,
}

impl Placed {
    /// The pane's items in order, each with its top row and height.
    pub fn items(&self) -> impl Iterator<Item = (Subject, i32, u16)> + '_ {
        self.blocks
            .iter()
            .filter_map(|b| Some((b.kind.subject()?, i32::from(b.r.y), b.r.height)))
    }

    /// The rows all the blocks take.
    pub fn content_h(&self) -> i32 {
        i32::from(self.content_h)
    }
}

/// Lay out what `pane`'s subject shows in `r`, without drawing; `None` when
/// `r` is too small to draw in.
pub fn measure(r: Rect, pane: &Pane<Subject>, v: &View) -> Option<Placed> {
    if r.width < 4 || r.height == 0 {
        return None;
    }
    let mut content = Content::default();
    detail::build(&mut content, &v.scene, pane.subject, pane.range);
    let (blocks, content_h) = layout(content.kinds, r.x + 1, r.width - 3, v);
    Some(Placed { blocks, content_h })
}

/// Draw `pane`'s subject into `r` and record its hits: [`measure`], fit the
/// pane to it, then [`paint_fitted`].
pub fn draw(
    buf: &mut Buffer,
    r: Rect,
    pane: &mut Pane<Subject>,
    v: &View,
    hits: &mut Hits<Subject>,
) {
    let Some(placed) = measure(r, pane, v) else {
        return;
    };
    pane.fit(placed.items(), placed.content_h(), r.height);
    paint_fitted(buf, r, pane, &placed, v, hits);
}

/// Paint `placed` into `r`, as `pane` was last fitted to it, and record its
/// hits.
pub fn paint_fitted(
    buf: &mut Buffer,
    r: Rect,
    pane: &Pane<Subject>,
    placed: &Placed,
    v: &View,
    hits: &mut Hits<Subject>,
) {
    let th = v.th;
    let (blocks, content_h) = (&placed.blocks, placed.content_h);
    let area = Rect::new(r.x, 0, r.width, content_h.max(r.height));
    let mut canvas = Buffer::empty(area);
    clear(&mut canvas, area, v.bg);
    let mut zones: Hits<Subject> = Hits::default();
    let mut item = 0;
    for b in blocks {
        let mut bg = v.bg;
        if let Some(s) = b.kind.subject() {
            let selected = v.scene.active
                && item == pane.cursor
                && (v.scene.modality != Modality::Touch || v.scene.picked == Some(s));
            bg = match b.kind {
                _ if selected => th.sel,
                Kind::Card(_) => th.raised,
                Kind::Need(..) if b.r.height > 1 => th.raised,
                _ => v.bg,
            };
            bg_only(&mut canvas, b.r, bg);
            if selected {
                let bar = on(th.accent, bg);
                vrule(&mut canvas, b.r.x - 1, b.r.y, b.r.height, bar, "▌");
            }
            zones.push(
                b.r,
                Hit {
                    slot: u16::try_from(item).unwrap_or(u16::MAX),
                    t: Target::Open(s),
                },
            );
            item += 1;
        }
        paint(&mut canvas, b, v, bg);
        if let Kind::Ranges(_) = b.kind {
            for (k, r) in range_buttons(b.r) {
                zones.push(
                    r,
                    Hit {
                        slot: 0,
                        t: Target::Range(k),
                    },
                );
            }
        }
    }

    hits.push(
        r,
        Hit {
            slot: 0,
            t: Target::Pane,
        },
    );
    let dy = i32::from(r.y) - pane.scroll;
    blit_xy(buf, &canvas, 0, dy, r);
    hits.extend_shifted(&zones, 0, dy, r);
    scrollbar(buf, r, pane, th);
}

fn scrollbar(buf: &mut Buffer, r: Rect, pane: &Pane<Subject>, th: &Theme) {
    let view = i32::from(r.height);
    if pane.content_h <= view || r.height < 3 {
        return;
    }
    let x = r.x + r.width - 1;
    let thumb = (view * view / pane.content_h).clamp(1, view);
    let top = pane.scroll * (view - thumb) / (pane.content_h - view);
    vrule(buf, x, r.y, r.height, fg(th.line), "│");
    vrule(buf, x, r.y + top as u16, thumb as u16, fg(th.accent), "┃");
}

fn paint(buf: &mut Buffer, b: &Block, v: &View, bg: Color) {
    let (r, th) = (b.r, v.th);
    let color = |l: Level| {
        if l >= Level::Warn {
            th.level(l)
        } else {
            th.body
        }
    };
    match &b.kind {
        Kind::Heading(title, right) => {
            let n = put(buf, r.x, r.y, r.width, title, fgb(th.accent));
            let rw = right.chars().count() as u16;
            if r.width > n + rw + 3 {
                hrule(buf, r.x + n + 1, r.y, r.width - n - rw - 3, th.line, "─");
                put_r(buf, r.x + r.width, r.y, rw, right, fg(th.sub));
            }
        }
        Kind::Text { text, level, max } => {
            let lines = wrap(text, usize::from(r.width)).into_iter().take(*max);
            for (y, line) in (r.y..).zip(lines) {
                put(buf, r.x, y, r.width, &line, fg(color(*level)));
            }
        }
        Kind::Gap => {}
        Kind::Fact(label, value, level) => {
            put(buf, r.x, r.y, 11, label, fg(th.sub));
            let w = r.width.saturating_sub(12);
            put(buf, r.x + 12, r.y, w, value, fg(color(*level)));
        }
        Kind::Metric(i) => metric_row(buf, r, v, *i),
        Kind::Need(s, why) => need_row(buf, r, v, *s, *why, bg),
        Kind::Card(s) => card(buf, r, v, *s),
        Kind::Row {
            dot, title, note, ..
        } => drill_row(buf, r, v, *dot, title, note, bg),
        Kind::MetricChart(i, range) => {
            metric_row(buf, Rect { height: 1, ..r }, v, *i);
            let under = Rect {
                x: r.x + 2,
                y: r.y + 1,
                width: r.width.saturating_sub(2),
                height: r.height - 1,
            };
            metric_chart(buf, under, v, *i, *range, bg);
        }
        Kind::Chart(i, range) => metric_chart(buf, r, v, *i, *range, bg),
        Kind::CtxChart(id, range) => ctx_chart(buf, r, v, *id, *range, bg),
        Kind::Ranges(lit) => {
            for (k, b) in range_buttons(r) {
                let (f, back) = if k == *lit {
                    (th.ink, th.accent)
                } else {
                    (th.body, th.sel)
                };
                let key = (k + 1).to_string();
                let label = RANGES[usize::from(k)].0;
                button(buf, b, "", label, Some(&key), f, back, v.scene.modality, th);
            }
        }
        Kind::Big(i) => big_value(buf, r, v, *i),
    }
}

/// Where each range button of a row at `r` is.
fn range_buttons(r: Rect) -> impl Iterator<Item = (u8, Rect)> {
    (0..RANGES.len() as u8).filter_map(move |k| {
        let x = r.x + u16::from(k) * RANGE_W;
        (x + RANGE_W - 1 <= r.right()).then(|| (k, Rect::new(x, r.y, RANGE_W - 1, r.height)))
    })
}

/// `● title                note`
fn drill_row(buf: &mut Buffer, r: Rect, v: &View, dot: Level, title: &str, note: &str, bg: Color) {
    let th = v.th;
    let y = r.y + r.height.saturating_sub(1) / 2;
    put(buf, r.x, y, 2, dot.dot(), fg(th.level(dot)).bg(bg));
    let room = r.width.saturating_sub(2);
    // The note keeps its place: a long title gives up to half the row for it.
    let taken = (note.chars().count() as u16 + 2).min(room / 2);
    let title = shorten(title, usize::from(room - taken));
    let n = put(buf, r.x + 2, y, room, &title, fgb(th.text));
    let nw = (note.chars().count() as u16).min(room.saturating_sub(n + 2));
    if nw > 0 {
        put_r(buf, r.x + r.width, y, nw, note, fg(th.sub));
    }
}

fn metric_chart(buf: &mut Buffer, r: Rect, v: &View, i: usize, range: u8, bg: Color) {
    let (m, th) = (v.scene.model, v.th);
    let level = m.level(i);
    let color = if level >= Level::Warn {
        th.level(level)
    } else {
        th.source(REGISTRY[i].source)
    };
    series_chart(buf, r, v, &m.def(i), m.series(i), range, color, bg);
}

fn ctx_chart(buf: &mut Buffer, r: Rect, v: &View, id: NameId, range: u8, bg: Color) {
    let (m, th) = (v.scene.model, v.th);
    let (Some(a), Some(ctx)) = (m.agent(id), metric_index("fleet.ctx_max")) else {
        return;
    };
    let color = th.source(Source::Fleet);
    series_chart(buf, r, v, &m.def(ctx), &a.ctx_hist, range, color, bg);
}

/// Chart the `range`'s window of a step series, or say that it has nothing.
#[allow(clippy::too_many_arguments)]
fn series_chart(
    buf: &mut Buffer,
    r: Rect,
    v: &View,
    d: &MetricDef,
    series: &VecDeque<Sample>,
    range: u8,
    color: Color,
    bg: Color,
) {
    let (label, minutes) = RANGES[usize::from(range)];
    let span = minutes as i64 * 60;
    // Two braille dots to a column, inside the axis labels.
    let points = usize::from(r.width.saturating_sub(7) * 2).clamp(12, 360);
    let data = window_of(series, v.scene.now, span, points);
    if data.iter().all(Option::is_none) {
        let text = format!("no readings in the last {label}");
        put(buf, r.x, r.y, r.width, &text, fg(v.th.sub));
        return;
    }
    chart(buf, r, &data, v.th, color, bg, d, &format!("-{label}"));
}

/// The value in big digits, its label and ten-minute trend beside it.
fn big_value(buf: &mut Buffer, r: Rect, v: &View, i: usize) {
    let (m, th) = (v.scene.model, v.th);
    let level = m.level(i);
    let color = if level >= Level::Warn {
        th.level(level)
    } else {
        th.text
    };
    let label = REGISTRY[i].label;
    let mut x = r.x;
    if m.val(i).is_some() {
        let text = m.text(i);
        let w = big_width(&text);
        if w <= r.width {
            big(buf, x, r.y, &text, fgb(color));
            x += w + 3;
        }
    } else {
        x += put(buf, x, r.y + 1, r.width, "no reading", fg(th.sub)) + 3;
    }
    let room = r.right().saturating_sub(x);
    put(buf, x, r.y, room, label, fg(th.body));
    if m.val(i).is_some() {
        let trend = format!(
            "{} {:+.0}% over 10m",
            m.trend(i, v.scene.now).glyph(),
            m.delta_pct(i, v.scene.now)
        );
        let tc = th.trend(m.trend_level(i, v.scene.now));
        put(buf, x, r.y + 1, room, &trend, fg(tc));
    }
}

fn need_row(buf: &mut Buffer, r: Rect, v: &View, s: Subject, why: Why, bg: Color) {
    let (m, th) = (v.scene.model, v.th);
    let detail = match s {
        Subject::Metric(i) => m.full(i),
        Subject::Source(src) => m.summary(src),
        Subject::Agent(id) => m.agent(id).map_or_else(String::new, |a| a.status.clone()),
        Subject::Held(id) => m
            .fleet()
            .and_then(|f| f.held.iter().find(|h| h.part == m.name(id)))
            .map_or_else(String::new, |h| h.reason.clone()),
        Subject::Holds => m.holds_brief(),
        Subject::Overview | Subject::Peer(_) | Subject::Event(_) | Subject::Notifs => String::new(),
    };
    let level = why.level();
    let y = r.y + r.height.saturating_sub(1) / 2;
    let tag = why.label();
    let tw = tag.len() as u16 + 2;
    put(buf, r.x, y, 2, level.dot(), fgb(th.level(level)).bg(bg));
    let room = r.width.saturating_sub(tw + 3);
    let n = put(buf, r.x + 2, y, room, &m.title(s), fgb(th.text));
    if room > n + 2 {
        put(buf, r.x + 4 + n, y, room - n - 2, &detail, fg(th.sub));
    }
    if r.width > tw {
        chip(buf, r.x + r.width - tw, y, tw, tag, th.ink, th.level(level));
    }
}

fn card(buf: &mut Buffer, r: Rect, v: &View, s: Source) {
    let (m, th) = (v.scene.model, v.th);
    let level = m.health(s);
    // A source nothing has spoken for is not healthy, it is unknown.
    let unknown = m.pill(s) == NO_READING;
    let dot = if unknown { th.dim } else { th.level(level) };
    put(buf, r.x, r.y, 2, level.dot(), fg(dot));
    let name = format!("{} {}", s.icon(), s.name().to_uppercase());
    let n = put(
        buf,
        r.x + 2,
        r.y,
        r.width.saturating_sub(2),
        &name,
        fgb(th.source(s)),
    );
    let mut right = r.x + r.width;
    if level >= Level::Warn {
        let tw = level.tag().len() as u16 + 2;
        right = right.saturating_sub(tw);
        chip(buf, right, r.y, tw, level.tag(), th.ink, th.level(level));
    }
    if s == Source::Keeperd
        && let Some(age) = age(m.as_of(s), v.scene.now)
    {
        let room = right.saturating_sub(r.x + n + 4);
        if usize::from(room) >= age.len() {
            put_r(buf, right.saturating_sub(1), r.y, room, &age, fg(th.sub));
        }
    }
    if r.height > 1 {
        let w = r.width.saturating_sub(2);
        put(buf, r.x + 2, r.y + 1, w, &m.summary(s), fg(th.body));
    }
    for (k, i) in key_metrics_of(s).into_iter().enumerate() {
        let y = r.y + 2 + k as u16;
        if y >= r.y + r.height {
            break;
        }
        let row = Rect::new(r.x + 2, y, r.width.saturating_sub(2), 1);
        metric_row(buf, row, v, i);
    }
}

/// `● label        value ↗ ▁▂▅▇`
pub(super) fn metric_row(buf: &mut Buffer, r: Rect, v: &View, i: usize) {
    let (m, th) = (v.scene.model, v.th);
    let d = &REGISTRY[i];
    let known = m.val(i).is_some();
    let level = m.level(i);
    let loud = level >= Level::Warn;
    let dot = if known { th.level(level) } else { th.dim };
    put(buf, r.x, r.y, 2, level.dot(), fg(dot));
    let sw = if r.width >= 30 {
        (r.width / 4).min(16)
    } else {
        0
    };
    let value_r = r.x + r.width.saturating_sub(sw + 3);
    let value = m.full(i);
    let vw = (value.chars().count() as u16).min(r.width.saturating_sub(4));
    let lw = value_r.saturating_sub(r.x + 3 + vw);
    put(buf, r.x + 2, r.y, lw, d.label, fg(th.body));
    let vc = if loud { th.level(level) } else { th.text };
    put_r(buf, value_r, r.y, vw, &value, fgb(vc));
    if known {
        let trend = m.trend(i, v.scene.now);
        let tc = th.trend(m.trend_level(i, v.scene.now));
        put(buf, value_r + 1, r.y, 1, trend.glyph(), fg(tc));
    }
    if sw > 0 {
        let line = sparkline(&m.hist(i, v.scene.now, SPARK_SECS, usize::from(sw)));
        let c = if loud {
            th.level(level)
        } else {
            th.source(d.source)
        };
        put(buf, value_r + 3, r.y, sw, &line, fg(c));
    }
}

/// A sparkline with a blank wherever there was no reading.
fn sparkline(points: &[Option<f32>]) -> String {
    let known: Vec<f32> = points.iter().copied().flatten().collect();
    let drawn = spark(&known, known.len());
    let mut bars = drawn.chars();
    points
        .iter()
        .map(|p| p.and_then(|_| bars.next()).unwrap_or(' '))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sparkline_leaves_gaps_blank() {
        assert_eq!(sparkline(&[None, Some(0.0), None, Some(1.0)]), " ▁ █");
        assert_eq!(sparkline(&[None, None]), "  ");
    }

    #[test]
    fn the_age_is_coarse() {
        assert_eq!(age(None, 100), None);
        assert_eq!(age(Some(100), 130).as_deref(), Some("as of <1m"));
        assert_eq!(age(Some(100), 100 + 125).as_deref(), Some("as of 2m"));
        assert_eq!(age(Some(100), 100 + 7300).as_deref(), Some("as of 2h"));
    }
}
