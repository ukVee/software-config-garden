//! Drawing kit for the stage front: theme, buffer primitives (big digits,
//! eighth-block bars, sparklines, braille charts), touch buttons, hint bar,
//! toast, the hit vocabulary, scrollable panes, layout flow and easing.
//!
//! Lifted from the touch prototype's `kit.rs` (primitive half only). The
//! painters that read live data (rows, metric rows, source cards, rail, bell)
//! live in the view modules and read `Model`.
//!
//! Everything draws into a `Buffer` (not a `Frame`) so the front can render a
//! sheet off-screen and slide it in under a finger.

use ratatui::{
    buffer::Buffer,
    layout::Rect,
    style::{Color, Modifier, Style},
    symbols::Marker,
    text::{Line, Span},
    widgets::{Axis, Chart, Dataset, GraphType, Widget},
};

use super::model::Act;
use super::registry::{Level, MetricDef, Source, Unit, fmt_value};
use super::touch::{HitMap, Modality};

// ─── theme ───────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug)]
pub struct Theme {
    pub name: &'static str,
    pub bg: Color,
    pub surface: Color,
    pub raised: Color,
    pub sel: Color,
    pub line: Color,
    pub text: Color,
    pub body: Color,
    pub sub: Color,
    pub dim: Color,
    pub accent: Color,
    pub ink: Color,
    pub ok: Color,
    pub info: Color,
    pub warn: Color,
    pub crit: Color,
    pub src: [Color; 8],
}

const fn rgb(r: u8, g: u8, b: u8) -> Color {
    Color::Rgb(r, g, b)
}

impl Theme {
    /// The folio/stash family the existing prototypes use.
    pub const fn folio() -> Self {
        Theme {
            name: "folio",
            bg: rgb(18, 14, 24),
            surface: rgb(22, 16, 30),
            raised: rgb(30, 20, 41),
            sel: rgb(52, 28, 68),
            line: rgb(70, 55, 90),
            text: rgb(242, 240, 248),
            body: rgb(198, 190, 212),
            sub: rgb(140, 125, 160),
            dim: rgb(88, 76, 106),
            accent: rgb(255, 100, 160),
            ink: rgb(20, 10, 20),
            ok: rgb(120, 220, 160),
            info: rgb(110, 180, 235),
            warn: rgb(255, 170, 90),
            crit: rgb(240, 90, 105),
            src: [
                rgb(180, 150, 230),
                rgb(230, 190, 90),
                rgb(120, 220, 160),
                rgb(255, 140, 190),
                rgb(110, 180, 235),
                rgb(205, 205, 110),
                rgb(240, 150, 110),
                rgb(130, 210, 220),
            ],
        }
    }
    /// Black + crimson.
    pub const fn crimson() -> Self {
        Theme {
            name: "crimson",
            bg: rgb(9, 7, 8),
            surface: rgb(17, 12, 13),
            raised: rgb(25, 15, 17),
            sel: rgb(58, 16, 26),
            line: rgb(72, 32, 40),
            text: rgb(246, 236, 238),
            body: rgb(208, 192, 195),
            sub: rgb(152, 122, 128),
            dim: rgb(96, 72, 78),
            accent: rgb(214, 28, 60),
            ink: rgb(250, 240, 242),
            ok: rgb(140, 205, 150),
            info: rgb(150, 172, 210),
            warn: rgb(240, 182, 80),
            crit: rgb(255, 96, 70),
            src: [
                rgb(214, 120, 140),
                rgb(232, 170, 100),
                rgb(150, 205, 160),
                rgb(230, 90, 120),
                rgb(150, 162, 214),
                rgb(196, 176, 122),
                rgb(214, 132, 110),
                rgb(160, 192, 204),
            ],
        }
    }
    /// Tokyo Night.
    pub const fn tokyo() -> Self {
        Theme {
            name: "tokyo",
            bg: rgb(22, 22, 30),
            surface: rgb(26, 27, 38),
            raised: rgb(36, 40, 59),
            sel: rgb(46, 52, 78),
            line: rgb(59, 66, 97),
            text: rgb(192, 202, 245),
            body: rgb(169, 177, 214),
            sub: rgb(112, 120, 160),
            dim: rgb(70, 78, 112),
            accent: rgb(122, 162, 247),
            ink: rgb(22, 22, 30),
            ok: rgb(158, 206, 106),
            info: rgb(125, 207, 255),
            warn: rgb(224, 175, 104),
            crit: rgb(247, 118, 142),
            src: [
                rgb(187, 154, 247),
                rgb(224, 175, 104),
                rgb(158, 206, 106),
                rgb(255, 158, 100),
                rgb(125, 207, 255),
                rgb(115, 218, 202),
                rgb(42, 195, 222),
                rgb(180, 249, 248),
            ],
        }
    }
    pub fn by_name(name: &str) -> Option<Self> {
        [Theme::folio(), Theme::crimson(), Theme::tokyo()]
            .into_iter()
            .find(|t| t.name == name)
    }
    pub fn next(&self) -> Self {
        match self.name {
            "folio" => Theme::crimson(),
            "crimson" => Theme::tokyo(),
            _ => Theme::folio(),
        }
    }
    pub fn level(&self, l: Level) -> Color {
        match l {
            Level::Ok => self.ok,
            Level::Info => self.info,
            Level::Warn => self.warn,
            Level::Crit => self.crit,
        }
    }
    pub fn source(&self, s: Source) -> Color {
        self.src[s.index()]
    }
    /// The colour of a trend arrow, from `Model::trend_level`.
    pub fn trend(&self, l: Level) -> Color {
        match l {
            Level::Warn => self.warn,
            Level::Ok => self.ok,
            _ => self.sub,
        }
    }
}

pub fn fg(c: Color) -> Style {
    Style::default().fg(c)
}
pub fn fgb(c: Color) -> Style {
    Style::default().fg(c).add_modifier(Modifier::BOLD)
}
pub fn on(f: Color, b: Color) -> Style {
    Style::default().fg(f).bg(b)
}

// ─── hit vocabulary ──────────────────────────────────────────────────

/// What a recorded zone stands for. `S` is the subject a row/card/cell opens;
/// the stage front instantiates it with its own subject type.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Target<S> {
    /// A row/card/cell that stands for a subject.
    Open(S),
    Range(u8),
    /// A dock or sheet action.
    Act(Act),
    Pin(S),
    /// A source's rail pill or card.
    Source(Source),
    /// Front-defined region (column, tile, page, sheet) — see `Hit::slot`.
    Slot,
    SlotClose,
    Pane,
    Handle,
    Scrim,
    Close,
    Back,
    Menu,
    Cmd(u16),
    Confirm,
    Cancel,
    Dismiss,
    Ui(UiCmd),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiCmd {
    Quit,
    Watch,
    Notifs,
    /// Give the sheet's subject the stage.
    Stage,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Hit<S> {
    pub slot: u16,
    pub t: Target<S>,
}

pub type Hits<S> = HitMap<Hit<S>>;

// ─── buffer primitives ───────────────────────────────────────────────

pub fn inside(buf: &Buffer, x: u16, y: u16) -> bool {
    let a = buf.area;
    x >= a.x && x < a.x + a.width && y >= a.y && y < a.y + a.height
}

pub fn clear(buf: &mut Buffer, r: Rect, bg: Color) {
    let r = r.intersection(buf.area);
    for y in r.top()..r.bottom() {
        for x in r.left()..r.right() {
            if let Some(c) = buf.cell_mut((x, y)) {
                c.reset();
                c.set_bg(bg);
            }
        }
    }
}

/// Recolour a region without touching its glyphs (scrims, dimming).
pub fn tint(buf: &mut Buffer, r: Rect, f: Color, b: Color) {
    let r = r.intersection(buf.area);
    for y in r.top()..r.bottom() {
        for x in r.left()..r.right() {
            if let Some(c) = buf.cell_mut((x, y)) {
                c.set_fg(f);
                c.set_bg(b);
            }
        }
    }
}

pub fn bg_only(buf: &mut Buffer, r: Rect, b: Color) {
    let r = r.intersection(buf.area);
    for y in r.top()..r.bottom() {
        for x in r.left()..r.right() {
            if let Some(c) = buf.cell_mut((x, y)) {
                c.set_bg(b);
            }
        }
    }
}

/// Write `s` clipped to `w` cells; returns cells written.  Keeps the
/// existing background when `st` has none.
pub fn put(buf: &mut Buffer, x: u16, y: u16, w: u16, s: &str, st: Style) -> u16 {
    if w == 0 || !inside(buf, x, y) {
        return 0;
    }
    let (ex, _) = buf.set_stringn(x, y, s, w as usize, st);
    ex.saturating_sub(x)
}

/// Right-aligned so the text ends just before `right`.
pub fn put_r(buf: &mut Buffer, right: u16, y: u16, w: u16, s: &str, st: Style) -> u16 {
    let n = (s.chars().count() as u16).min(w);
    put(buf, right.saturating_sub(n), y, n, s, st)
}

pub fn put_c(buf: &mut Buffer, r: Rect, y: u16, s: &str, st: Style) -> u16 {
    let n = (s.chars().count() as u16).min(r.width);
    put(buf, r.x + (r.width - n) / 2, y, n, s, st)
}

pub fn spans(buf: &mut Buffer, x: u16, y: u16, w: u16, v: Vec<Span>) -> u16 {
    if w == 0 || !inside(buf, x, y) {
        return 0;
    }
    let (ex, _) = buf.set_line(x, y, &Line::from(v), w);
    ex.saturating_sub(x)
}

pub fn hrule(buf: &mut Buffer, x: u16, y: u16, w: u16, c: Color, glyph: &str) {
    put(buf, x, y, w, &glyph.repeat(w as usize), fg(c));
}

pub fn vrule(buf: &mut Buffer, x: u16, y: u16, h: u16, st: Style, glyph: &str) {
    for k in 0..h {
        put(buf, x, y + k, 1, glyph, st);
    }
}

pub fn chip(buf: &mut Buffer, x: u16, y: u16, w: u16, label: &str, f: Color, b: Color) -> u16 {
    put(
        buf,
        x,
        y,
        w,
        &format!(" {label} "),
        Style::default().fg(f).bg(b).add_modifier(Modifier::BOLD),
    )
}

pub fn shorten(s: &str, w: usize) -> String {
    if w == 0 {
        return String::new();
    }
    if s.chars().count() <= w {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(w.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

pub fn wrap(text: &str, w: usize) -> Vec<String> {
    let w = w.max(8);
    let mut out = Vec::new();
    for para in text.split('\n') {
        let mut cur = String::new();
        for word in para.split_whitespace() {
            if !cur.is_empty() && cur.chars().count() + 1 + word.chars().count() > w {
                out.push(std::mem::take(&mut cur));
            }
            if !cur.is_empty() {
                cur.push(' ');
            }
            cur.push_str(word);
        }
        out.push(cur);
    }
    out
}

pub fn inset(r: Rect, dx: u16, dy: u16) -> Rect {
    Rect {
        x: r.x + dx.min(r.width),
        y: r.y + dy.min(r.height),
        width: r.width.saturating_sub(dx * 2),
        height: r.height.saturating_sub(dy * 2),
    }
}

/// Copy `src` into `dst`, shifted `dx` cells, clipped to `clip`.
pub fn blit(dst: &mut Buffer, src: &Buffer, dx: i32, clip: Rect) {
    blit_xy(dst, src, dx, 0, clip);
}

pub fn blit_xy(dst: &mut Buffer, src: &Buffer, dx: i32, dy: i32, clip: Rect) {
    let a = src.area;
    for y in a.top()..a.bottom() {
        let ty = y as i32 + dy;
        if ty < clip.y as i32 || ty >= (clip.y + clip.height) as i32 {
            continue;
        }
        for x in a.left()..a.right() {
            let tx = x as i32 + dx;
            if tx < clip.x as i32 || tx >= (clip.x + clip.width) as i32 {
                continue;
            }
            if let (Some(s), Some(d)) = (src.cell((x, y)), dst.cell_mut((tx as u16, ty as u16))) {
                *d = s.clone();
            }
        }
    }
}

// ─── sparklines, bars, big digits, charts ────────────────────────────

pub fn minmax(d: &[f32]) -> (f32, f32) {
    d.iter()
        .fold((f32::MAX, f32::MIN), |(lo, hi), v| (lo.min(*v), hi.max(*v)))
}

pub fn spark(data: &[f32], w: usize) -> String {
    const B: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    if w == 0 || data.is_empty() {
        return String::new();
    }
    let n = data.len();
    let (lo, hi) = minmax(data);
    let span = hi - lo;
    (0..w)
        .map(|i| {
            let a = i * n / w;
            let b = ((i + 1) * n / w).max(a + 1).min(n);
            let v = data[a..b].iter().sum::<f32>() / (b - a) as f32;
            if span < 1e-4 {
                B[1]
            } else {
                B[(((v - lo) / span) * 7.0).round().clamp(0.0, 7.0) as usize]
            }
        })
        .collect()
}

pub fn tail(d: &[f32], n: usize) -> &[f32] {
    &d[d.len().saturating_sub(n)..]
}

/// Horizontal gauge with eighth-block resolution.
pub fn bar(buf: &mut Buffer, x: u16, y: u16, w: u16, frac: f32, fill: Color, track: Color) {
    const E: [&str; 9] = [" ", "▏", "▎", "▍", "▌", "▋", "▊", "▉", "█"];
    let total = (frac.clamp(0.0, 1.0) * w as f32 * 8.0).round() as i32;
    for i in 0..w {
        let k = (total - i as i32 * 8).clamp(0, 8) as usize;
        put(buf, x + i, y, 1, E[k], on(fill, track));
    }
}

const FONT: &[(char, u8, [u8; 5])] = &[
    ('0', 3, [7, 5, 5, 5, 7]),
    ('1', 3, [2, 6, 2, 2, 7]),
    ('2', 3, [7, 1, 7, 4, 7]),
    ('3', 3, [7, 1, 7, 1, 7]),
    ('4', 3, [5, 5, 7, 1, 1]),
    ('5', 3, [7, 4, 7, 1, 7]),
    ('6', 3, [7, 4, 7, 5, 7]),
    ('7', 3, [7, 1, 1, 1, 1]),
    ('8', 3, [7, 5, 7, 5, 7]),
    ('9', 3, [7, 5, 7, 1, 7]),
    ('.', 1, [0, 0, 0, 0, 1]),
    (':', 1, [0, 1, 0, 1, 0]),
    ('%', 3, [5, 1, 2, 4, 5]),
    ('°', 3, [7, 5, 7, 0, 0]),
    ('$', 3, [3, 6, 2, 3, 6]),
    ('-', 3, [0, 0, 7, 0, 0]),
    ('+', 3, [0, 2, 7, 2, 0]),
    ('/', 3, [1, 1, 2, 4, 4]),
    (' ', 1, [0, 0, 0, 0, 0]),
];

fn glyph(c: char) -> (u8, [u8; 5]) {
    FONT.iter()
        .find(|g| g.0 == c)
        .map(|g| (g.1, g.2))
        .unwrap_or((3, [0, 0, 0, 0, 0]))
}

pub fn big_width(s: &str) -> u16 {
    let n: u16 = s.chars().map(|c| glyph(c).0 as u16 + 1).sum();
    n.saturating_sub(1)
}

/// Three-row half-block digits — readable from arm's length.
pub fn big(buf: &mut Buffer, x: u16, y: u16, s: &str, st: Style) -> u16 {
    let mut cx = x;
    for ch in s.chars() {
        let (gw, rows) = glyph(ch);
        for col in 0..gw {
            for r in 0..3usize {
                let bit = |row: usize| row < 5 && (rows[row] >> (gw - 1 - col)) & 1 == 1;
                let sym = match (bit(2 * r), bit(2 * r + 1)) {
                    (true, true) => "█",
                    (true, false) => "▀",
                    (false, true) => "▄",
                    _ => continue,
                };
                put(buf, cx + col as u16, y + r as u16, 1, sym, st);
            }
        }
        cx += gw as u16 + 1;
    }
    cx.saturating_sub(x + 1)
}

/// Chart of one metric over a time window, with its warn and crit lines.
/// `data` is evenly spaced, oldest first (`Model::hist`); the line breaks
/// where there is no reading. `d` is `Model::def`, so the lines sit at the
/// thresholds in force. `left` labels the old end of the window.
#[allow(clippy::too_many_arguments)]
pub fn chart(
    buf: &mut Buffer,
    r: Rect,
    data: &[Option<f32>],
    th: &Theme,
    color: Color,
    bg: Color,
    d: &MetricDef,
    left: &str,
) {
    let seen: Vec<f32> = data.iter().filter_map(|v| *v).collect();
    if r.width < 12 || r.height < 4 || seen.is_empty() {
        return;
    }
    let n = data.len();
    let (mut lo, mut hi) = minmax(&seen);
    let span0 = (hi - lo).max(hi.abs() * 0.05).max(0.5);
    for t in [d.warn, d.crit].into_iter().flatten() {
        if t >= lo - span0 * 1.2 && t <= hi + span0 * 1.2 {
            lo = lo.min(t);
            hi = hi.max(t);
        }
    }
    let span = (hi - lo).max(0.5);
    lo -= span * 0.12;
    hi += span * 0.12;
    match d.unit {
        Unit::Pct => {
            // A flat line still gets three labels that differ.
            if hi - lo < 4.0 {
                let mid = (lo + hi) / 2.0;
                (lo, hi) = (mid - 2.0, mid + 2.0);
            }
            lo = lo.max(0.0);
            hi = hi.min(100.0);
        }
        // Whole things: no "-0", and three labels that differ.
        Unit::Count => {
            lo = lo.max(0.0);
            hi = hi.max(lo + 2.0);
        }
        Unit::Usd => {}
    }
    if lo >= hi {
        hi = lo + 1.0;
    }
    // One dataset per unbroken run of readings.
    let mut runs: Vec<Vec<(f64, f64)>> = vec![Vec::new()];
    for (i, v) in data.iter().enumerate() {
        match (v, runs.last_mut()) {
            (Some(v), Some(run)) => run.push((i as f64, *v as f64)),
            (None, Some(run)) if !run.is_empty() => runs.push(Vec::new()),
            _ => {}
        }
    }
    let line = |v: Option<f32>| {
        v.filter(|t| *t >= lo && *t <= hi)
            .map(|t| vec![(0.0, t as f64), ((n - 1) as f64, t as f64)])
    };
    let marks = [(line(d.crit), th.crit), (line(d.warn), th.warn)];
    let set = |pts, c| {
        Dataset::default()
            .marker(Marker::Braille)
            .graph_type(GraphType::Line)
            .style(fg(c))
            .data(pts)
    };
    let mut ds = Vec::new();
    for (pts, c) in &marks {
        if let Some(pts) = pts {
            ds.push(set(pts.as_slice(), *c));
        }
    }
    for run in runs.iter().filter(|r| !r.is_empty()) {
        ds.push(set(run.as_slice(), color));
    }
    let lab = |v: f32| Span::styled(fmt_value(d.unit, v), fg(th.sub));
    Chart::new(ds)
        .style(Style::default().bg(bg))
        .x_axis(
            Axis::default()
                .bounds([0.0, (n - 1).max(1) as f64])
                .style(fg(th.line))
                .labels(vec![
                    Span::styled(left.to_string(), fg(th.sub)),
                    Span::styled("now", fg(th.sub)),
                ]),
        )
        .y_axis(
            Axis::default()
                .bounds([lo as f64, hi as f64])
                .style(fg(th.line))
                .labels(vec![lab(lo), lab((lo + hi) / 2.0), lab(hi)]),
        )
        .render(r, buf);
}

/// Chart for a bare series (agent context history, etc).
#[allow(clippy::too_many_arguments)]
pub fn chart_raw(
    buf: &mut Buffer,
    r: Rect,
    data: &[f32],
    th: &Theme,
    color: Color,
    bg: Color,
    lo: f32,
    hi: f32,
    marks: &[(f32, Color)],
) {
    if r.width < 12 || r.height < 4 || data.is_empty() {
        return;
    }
    let n = data.len();
    let pts: Vec<(f64, f64)> = data
        .iter()
        .enumerate()
        .map(|(i, v)| (i as f64, *v as f64))
        .collect();
    let mlines: Vec<Vec<(f64, f64)>> = marks
        .iter()
        .map(|(v, _)| vec![(0.0, *v as f64), ((n - 1) as f64, *v as f64)])
        .collect();
    let mut ds: Vec<Dataset> = marks
        .iter()
        .zip(&mlines)
        .map(|((_, c), l)| {
            Dataset::default()
                .marker(Marker::Braille)
                .graph_type(GraphType::Line)
                .style(fg(*c))
                .data(l)
        })
        .collect();
    ds.push(
        Dataset::default()
            .marker(Marker::Braille)
            .graph_type(GraphType::Line)
            .style(fg(color))
            .data(&pts),
    );
    Chart::new(ds)
        .style(Style::default().bg(bg))
        .x_axis(
            Axis::default()
                .bounds([0.0, (n - 1).max(1) as f64])
                .style(fg(th.line))
                .labels(vec![
                    Span::styled(format!("-{}m", n), fg(th.sub)),
                    Span::styled("now", fg(th.sub)),
                ]),
        )
        .y_axis(
            Axis::default()
                .bounds([lo as f64, hi as f64])
                .style(fg(th.line))
                .labels(vec![
                    Span::styled(format!("{lo:.0}"), fg(th.sub)),
                    Span::styled(format!("{hi:.0}"), fg(th.sub)),
                ]),
        )
        .render(r, buf);
}

// ─── touch buttons, hints, toast ─────────────────────────────────────

/// A touch button: ≥3 rows tall is ~7 mm on the Surface — finger-sized.
#[allow(clippy::too_many_arguments)]
pub fn button(
    buf: &mut Buffer,
    r: Rect,
    glyph: &str,
    label: &str,
    key: Option<&str>,
    f: Color,
    b: Color,
    m: Modality,
    th: &Theme,
) {
    if r.width < 3 || r.height == 0 {
        return;
    }
    clear(buf, r, b);
    let txt = if glyph.is_empty() {
        label.to_string()
    } else if label.is_empty() {
        glyph.to_string()
    } else {
        format!("{glyph} {label}")
    };
    let mid = r.y + r.height / 2;
    put_c(
        buf,
        r,
        mid,
        &shorten(&txt, r.width.saturating_sub(2) as usize),
        Style::default().fg(f).bg(b).add_modifier(Modifier::BOLD),
    );
    if let (Modality::Keys, Some(k)) = (m, key) {
        put(
            buf,
            r.x,
            r.y,
            3,
            k,
            Style::default()
                .fg(th.ink)
                .bg(th.accent)
                .add_modifier(Modifier::BOLD),
        );
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Hint {
    pub key: &'static str,
    pub touch: &'static str,
    pub mouse: &'static str,
    pub label: &'static str,
}

pub const fn hint(
    key: &'static str,
    touch: &'static str,
    mouse: &'static str,
    label: &'static str,
) -> Hint {
    Hint {
        key,
        touch,
        mouse,
        label,
    }
}

pub fn hints(buf: &mut Buffer, r: Rect, th: &Theme, m: Modality, items: &[Hint], right: &str) {
    clear(buf, r, th.bg);
    let (badge, bc) = match m {
        Modality::Touch => (" TOUCH ", th.ok),
        Modality::Mouse => (" MOUSE ", th.info),
        Modality::Keys => (" KEYS ", th.warn),
    };
    let mut x = r.x + 1;
    x += put(
        buf,
        x,
        r.y,
        r.width,
        badge,
        Style::default()
            .fg(th.ink)
            .bg(bc)
            .add_modifier(Modifier::BOLD),
    ) + 2;
    let rw = right.chars().count() as u16;
    let limit = r.x + r.width.saturating_sub(rw + 2);
    for (i, h) in items.iter().enumerate() {
        let g = match m {
            Modality::Touch => h.touch,
            Modality::Mouse => h.mouse,
            Modality::Keys => h.key,
        };
        if g.is_empty() {
            continue;
        }
        let need = (g.chars().count() + h.label.chars().count() + 5) as u16;
        if x + need > limit {
            break;
        }
        if i > 0 {
            x += put(buf, x, r.y, 3, " · ", fg(th.dim));
        }
        x += put(buf, x, r.y, need, g, fgb(th.accent));
        x += put(buf, x, r.y, need, &format!(" {}", h.label), fg(th.sub));
    }
    put_r(
        buf,
        r.x + r.width - 1,
        r.y,
        r.width,
        right,
        fg(th.sub).add_modifier(Modifier::ITALIC),
    );
}

#[derive(Clone, Debug, Default)]
pub struct Toast {
    pub msg: String,
    pub ttl: f32,
}

impl Toast {
    pub fn show(&mut self, s: impl Into<String>) {
        self.msg = s.into();
        self.ttl = 2.6;
    }
    pub fn step(&mut self, dt: f32) -> bool {
        if self.ttl > 0.0 {
            self.ttl -= dt;
            true
        } else {
            false
        }
    }
    pub fn draw(&self, buf: &mut Buffer, area: Rect, th: &Theme) {
        if self.ttl <= 0.0 || self.msg.is_empty() {
            return;
        }
        let w = (self.msg.chars().count() as u16 + 4).min(area.width);
        let r = Rect {
            x: area.x + (area.width - w) / 2,
            y: area.y + area.height.saturating_sub(5),
            width: w,
            height: 3,
        };
        clear(buf, r, th.text);
        put_c(
            buf,
            r,
            r.y + 1,
            &self.msg,
            Style::default()
                .fg(th.bg)
                .bg(th.text)
                .add_modifier(Modifier::BOLD),
        );
    }
}

// ─── panes: scrollable subject views ─────────────────────────────────

#[derive(Clone, Debug)]
pub struct Pane<S> {
    pub subject: S,
    pub scroll: i32,
    pub cursor: usize,
    pub range: u8,
    pub items: Vec<S>,
    pub item_y: Vec<(i32, u16)>,
    pub content_h: i32,
    pub view_h: u16,
    pub follow: bool,
}

pub const RANGES: [(&str, usize); 3] = [("30m", 30), ("2h", 120), ("6h", 360)];

impl<S: Copy + PartialEq> Pane<S> {
    pub fn new(subject: S) -> Self {
        Pane {
            subject,
            scroll: 0,
            cursor: 0,
            range: 1,
            items: Vec::new(),
            item_y: Vec::new(),
            content_h: 0,
            view_h: 0,
            follow: false,
        }
    }
    /// Tap semantics: select the row; returns true if it was already selected.
    pub fn select(&mut self, s: S) -> bool {
        match self.items.iter().position(|x| *x == s) {
            Some(i) => {
                let was = self.cursor == i;
                self.cursor = i;
                was
            }
            None => false,
        }
    }
    pub fn move_cursor(&mut self, d: i32) {
        if self.items.is_empty() {
            return;
        }
        self.cursor = (self.cursor as i32 + d).clamp(0, self.items.len() as i32 - 1) as usize;
        self.follow = true;
    }
    /// Take where the drawing side put the items: each one's subject, top row
    /// and height, the rows they all take and the rows they are seen through.
    /// The cursor stays on the same subject when rows above it come and go,
    /// and a pending follow brings it into sight.
    pub fn fit(
        &mut self,
        items: impl IntoIterator<Item = (S, i32, u16)>,
        content_h: i32,
        view_h: u16,
    ) {
        let selected = self.current();
        self.items.clear();
        self.item_y.clear();
        for (s, y, h) in items {
            self.items.push(s);
            self.item_y.push((y, h));
        }
        let kept = self
            .items
            .iter()
            .enumerate()
            .filter(|(_, s)| Some(**s) == selected)
            .min_by_key(|(i, _)| i.abs_diff(self.cursor))
            .map(|(i, _)| i);
        self.cursor = kept.unwrap_or_else(|| self.cursor.min(self.items.len().saturating_sub(1)));
        self.content_h = content_h;
        self.view_h = view_h;
        if self.follow {
            self.follow = false;
            if let Some(&(y, h)) = self.item_y.get(self.cursor) {
                // Keep the heading above the first row in sight.
                if y - 2 < self.scroll {
                    self.scroll = y - 2;
                } else if y + i32::from(h) > self.scroll + i32::from(view_h) {
                    // A block taller than the view shows from its top.
                    self.scroll = (y + i32::from(h) - i32::from(view_h)).min(y);
                }
            }
        }
        self.scroll_by(0);
    }

    pub fn current(&self) -> Option<S> {
        self.items.get(self.cursor).copied()
    }
    pub fn scroll_by(&mut self, d: i32) {
        let max = (self.content_h - self.view_h as i32).max(0);
        self.scroll = (self.scroll + d).clamp(0, max);
    }
    pub fn cycle_range(&mut self) {
        self.range = (self.range + 1) % RANGES.len() as u8;
    }
}

pub struct Flow {
    pub area: Rect,
    pub y: i32,
    pub scroll: i32,
}

impl Flow {
    pub fn new(area: Rect, scroll: i32) -> Self {
        Flow { area, y: 0, scroll }
    }
    /// Reserve `h` rows; returns the on-screen rect when fully visible.
    pub fn alloc(&mut self, h: u16) -> Option<Rect> {
        let vy = self.y - self.scroll;
        self.y += h as i32;
        if vy < 0 || vy + h as i32 > self.area.height as i32 {
            return None;
        }
        Some(Rect {
            x: self.area.x,
            y: self.area.y + vy as u16,
            width: self.area.width,
            height: h,
        })
    }
    pub fn gap(&mut self, h: u16) {
        self.y += h as i32;
    }
}

// ─── easing ──────────────────────────────────────────────────────────

/// Exponential ease toward a target; `step` reports whether it moved.
#[derive(Clone, Copy, Debug)]
pub struct Anim {
    pub current: f32,
    pub target: f32,
    pub speed: f32,
}

impl Anim {
    pub fn new(v: f32) -> Self {
        Self {
            current: v,
            target: v,
            speed: 14.0,
        }
    }
    pub fn with_speed(v: f32, speed: f32) -> Self {
        Self {
            current: v,
            target: v,
            speed,
        }
    }
    pub fn set(&mut self, t: f32) {
        self.target = t;
    }
    pub fn snap(&mut self, v: f32) {
        self.current = v;
        self.target = v;
    }
    pub fn step(&mut self, dt: f32) -> bool {
        let delta = self.target - self.current;
        if delta.abs() < 0.002 {
            if self.current != self.target {
                self.current = self.target;
                return true;
            }
            return false;
        }
        let alpha = 1.0 - (-self.speed * dt).exp();
        self.current += delta * alpha;
        true
    }
    pub fn value(&self) -> f32 {
        self.current
    }
    pub fn is_animating(&self) -> bool {
        (self.target - self.current).abs() > 0.002
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shorten_edges() {
        assert_eq!(shorten("abc", 0), "");
        assert_eq!(shorten("abc", 3), "abc");
        assert_eq!(shorten("abcd", 3), "ab…");
        assert_eq!(shorten("abcd", 1), "…");
        // Counts chars, not bytes.
        assert_eq!(shorten("ééé", 3), "ééé");
        assert_eq!(shorten("éééé", 2), "é…");
    }

    #[test]
    fn wrap_edges() {
        assert_eq!(wrap("", 20), vec![String::new()]);
        assert_eq!(wrap("one two three", 40), vec!["one two three"]);
        assert_eq!(
            wrap("alpha beta gamma delta", 11),
            vec!["alpha beta", "gamma delta"]
        );
        // Paragraph breaks are kept, including empty ones.
        assert_eq!(wrap("a\n\nb", 20), vec!["a", "", "b"]);
        // Width floors at 8; a word longer than the width gets its own line.
        assert_eq!(wrap("ab cd ef gh", 1), vec!["ab cd ef", "gh"]);
        assert_eq!(
            wrap("x supercalifragilistic y", 10),
            vec!["x", "supercalifragilistic", "y"]
        );
        // Runs of whitespace collapse.
        assert_eq!(wrap("a   b", 20), vec!["a b"]);
    }

    #[test]
    fn flow_allocates_only_fully_visible_rows() {
        let area = Rect::new(2, 10, 30, 6);
        let mut f = Flow::new(area, 0);
        assert_eq!(f.alloc(2), Some(Rect::new(2, 10, 30, 2)));
        f.gap(1);
        assert_eq!(f.alloc(3), Some(Rect::new(2, 13, 30, 3)));
        assert_eq!(f.alloc(1), None, "row 6 is below the 6-row area");
        assert_eq!(f.y, 7, "content height still counts clipped rows");

        // Scrolled: rows above the viewport and a part-visible block are None.
        let mut f = Flow::new(area, 3);
        assert_eq!(f.alloc(2), None);
        assert_eq!(f.alloc(2), None, "straddles the top edge");
        assert_eq!(f.alloc(4), Some(Rect::new(2, 11, 30, 4)));
        assert_eq!(f.alloc(2), None, "straddles the bottom edge");
        assert_eq!(
            f.alloc(0),
            None,
            "a zero-height row past the bottom is off-screen"
        );
    }

    #[test]
    fn inset_saturates() {
        assert_eq!(inset(Rect::new(1, 1, 10, 6), 2, 1), Rect::new(3, 2, 6, 4));
        assert_eq!(inset(Rect::new(1, 1, 3, 1), 2, 1), Rect::new(3, 2, 0, 0));
    }

    #[test]
    fn spark_handles_flat_and_resampled_series() {
        assert_eq!(spark(&[], 4), "");
        assert_eq!(spark(&[1.0, 2.0], 0), "");
        assert_eq!(spark(&[5.0; 3], 3), "▂▂▂");
        assert_eq!(spark(&[0.0, 7.0], 2), "▁█");
        assert_eq!(spark(&[0.0, 0.0, 7.0, 7.0], 2), "▁█");
        assert_eq!(spark(&[0.0, 7.0], 4).chars().count(), 4);
        assert_eq!(tail(&[1.0, 2.0, 3.0], 2), &[2.0, 3.0]);
        assert_eq!(tail(&[1.0], 5), &[1.0]);
    }

    #[test]
    fn metric_chart_breaks_at_gaps_and_skips_an_empty_window() {
        let d = crate::stage::registry::REGISTRY[0];
        let th = Theme::folio();
        let area = Rect::new(0, 0, 40, 8);
        let draw = |data: &[Option<f32>]| {
            let mut buf = Buffer::empty(area);
            chart(&mut buf, area, data, &th, th.ok, th.bg, &d, "-30m");
            buf.content.iter().map(|c| c.symbol()).collect::<String>()
        };
        assert_eq!(draw(&[None, None]).trim(), "");
        let whole = draw(&[Some(0.0); 20]);
        assert!(whole.contains("-30m") && whole.contains("now"), "{whole}");
        let braille = |s: &str| {
            s.chars()
                .filter(|c| ('\u{2801}'..='\u{28ff}').contains(c))
                .count()
        };
        let mut gappy = [Some(0.0); 20];
        gappy[5..15].fill(None);
        assert!(braille(&draw(&gappy)) < braille(&whole));
    }

    #[test]
    fn pane_select_cursor_and_scroll() {
        let mut p: Pane<u8> = Pane::new(0);
        assert_eq!(p.current(), None);
        p.move_cursor(1); // empty: no-op, no panic
        p.items = vec![10, 20, 30];
        assert!(!p.select(20), "first tap selects");
        assert!(p.select(20), "second tap on the selected row reports it");
        assert!(!p.select(99), "unknown subject");
        assert_eq!(p.current(), Some(20));
        p.move_cursor(5);
        assert_eq!(p.current(), Some(30));
        p.move_cursor(-9);
        assert_eq!(p.current(), Some(10));
        assert!(p.follow);
        p.content_h = 20;
        p.view_h = 8;
        p.scroll_by(100);
        assert_eq!(p.scroll, 12);
        p.scroll_by(-100);
        assert_eq!(p.scroll, 0);
        p.content_h = 4;
        p.scroll_by(3);
        assert_eq!(p.scroll, 0, "content shorter than the view never scrolls");
        let r0 = p.range;
        for _ in 0..RANGES.len() {
            p.cycle_range();
        }
        assert_eq!(p.range, r0);
    }

    #[test]
    fn anim_converges_and_settles() {
        let mut a = Anim::new(0.0);
        assert!(!a.step(0.016));
        a.set(1.0);
        assert!(a.is_animating());
        let mut n = 0;
        while a.step(0.016) {
            n += 1;
            assert!(n < 1000);
        }
        assert_eq!(a.value(), 1.0);
        assert!(!a.is_animating());
        a.snap(3.0);
        assert!(!a.step(0.016));
        assert_eq!(a.value(), 3.0);
    }

    #[test]
    fn toast_expires() {
        let mut t = Toast::default();
        assert!(!t.step(0.1));
        t.show("saved");
        assert!(t.step(1.0));
        assert!(t.step(1.0));
        assert!(t.step(1.0));
        assert!(!t.step(1.0));
    }

    #[test]
    fn put_clips_and_reports_width() {
        let mut buf = Buffer::empty(Rect::new(0, 0, 10, 2));
        assert_eq!(put(&mut buf, 8, 0, 5, "hello", Style::default()), 2);
        assert_eq!(
            put(&mut buf, 0, 5, 5, "x", Style::default()),
            0,
            "off the buffer"
        );
        assert_eq!(put(&mut buf, 0, 0, 0, "x", Style::default()), 0);
        assert_eq!(put_r(&mut buf, 10, 1, 10, "end", Style::default()), 3);
        assert_eq!(buf[(7, 1)].symbol(), "e");
        assert_eq!(buf[(9, 1)].symbol(), "d");
    }

    #[test]
    fn hits_carry_generic_subjects() {
        let mut h: Hits<u8> = Hits::default();
        h.push(
            Rect::new(0, 0, 4, 1),
            Hit {
                slot: 0,
                t: Target::Open(7),
            },
        );
        h.push(
            Rect::new(0, 0, 2, 1),
            Hit {
                slot: 1,
                t: Target::Ui(UiCmd::Watch),
            },
        );
        assert_eq!(
            h.at(1, 0),
            Some(Hit {
                slot: 1,
                t: Target::Ui(UiCmd::Watch)
            })
        );
        assert_eq!(h.at(3, 0).map(|x| x.t), Some(Target::Open(7)));
    }
}

#[cfg(test)]
mod pane_fit_tests {
    //! [`Pane::fit`], driven with made-up rows and no drawing.

    use super::Pane;

    #[test]
    fn the_cursor_keeps_its_subject_when_rows_come_above_it() {
        let mut p = Pane::new(0u8);
        p.fit([(1, 2, 1), (2, 3, 1), (3, 4, 1)], 5, 10);
        p.cursor = 1;
        p.fit([(9, 2, 1), (1, 3, 1), (2, 4, 1), (3, 5, 1)], 6, 10);
        assert_eq!(p.current(), Some(2));
        p.fit([(1, 2, 1)], 3, 10);
        assert_eq!(p.cursor, 0, "a lost subject leaves the cursor in range");
    }

    #[test]
    fn a_follow_brings_the_cursor_into_sight_and_scroll_stays_in_range() {
        let mut p = Pane::new(0u8);
        let rows: Vec<_> = (0..20u8).map(|i| (i, 2 + i32::from(i) * 3, 3)).collect();
        p.fit(rows.clone(), 62, 10);
        p.cursor = 15;
        p.follow = true;
        p.fit(rows.clone(), 62, 10);
        assert!(!p.follow);
        assert_eq!(p.scroll, 47 + 3 - 10, "row 15 ends the view");
        p.scroll = 99;
        p.fit(rows, 62, 10);
        assert_eq!(p.scroll, 52, "clamped to the content");
    }
}
