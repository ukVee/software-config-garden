//! What the stage column and a sheet hold, with no drawing: the blocks of a
//! view in order, and the state a frame is built from. [`overview`] draws
//! these blocks; [`detail`] builds them for every subject but the Overview.
//!
//! Nothing here knows a colour, a glyph's place or a block's height: a
//! restyle changes [`overview`] and leaves this alone.
//!
//! [`overview`]: super::overview
//! [`detail`]: super::detail

use super::model::{Model, NameId, Subject, Why};
use super::rail;
use super::registry::{Level, Source};
use super::touch::Modality;

/// The state a frame of the stage body is built from.
#[derive(Clone, Copy)]
pub struct Scene<'a> {
    pub model: &'a Model,
    pub now: i64,
    pub modality: Modality,
    /// Whether targets are a finger's size.
    pub finger: bool,
    /// What the pointer selected. Touch shows no selection of its own.
    pub picked: Option<Subject>,
    /// Whether the keys are on the stage; its selection shows only then.
    pub active: bool,
}

/// What a view of `s` is headed.
pub fn heading(m: &Model, s: Subject) -> String {
    match (s, m.source_of(s)) {
        (Subject::Overview, _) => "◆ OVERVIEW".to_string(),
        (Subject::Notifs, _) => format!("{} {}", rail::BELL, m.title(s)),
        (_, Some(source)) => format!("{} {}", source.icon(), m.title(s)),
        (_, None) => m.title(s),
    }
}

/// The keeperd card's "as of" text, coarse so that an idle stage redraws at
/// most once a minute. `None` until keeperd has answered.
pub fn age(at: Option<i64>, now: i64) -> Option<String> {
    let secs = now.saturating_sub(at?).max(0);
    Some(match secs {
        0..60 => "as of <1m".into(),
        60..3600 => format!("as of {}m", secs / 60),
        _ => format!("as of {}h", secs / 3600),
    })
}

/// One block of a view.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Kind {
    /// A section's title, with a count or a note on the right.
    Heading(&'static str, String),
    /// Text, wrapped to the column, shown up to `max` lines.
    Text {
        text: String,
        level: Level,
        max: usize,
    },
    /// Space between blocks.
    Gap,
    Need(Subject, Why),
    /// A system's card. Consecutive cards share rows.
    Card(Source),
    Metric(usize),
    Fact(&'static str, String, Level),
    /// A row that drills: a member, a peer, an event. A notification about
    /// nothing in particular has nowhere to go.
    Row {
        to: Option<Subject>,
        dot: Level,
        title: String,
        note: String,
    },
    /// A metric's line over its chart, at this range.
    MetricChart(usize, u8),
    /// A metric's chart alone.
    Chart(usize, u8),
    /// A member's context history.
    CtxChart(NameId, u8),
    /// The chart range buttons, with this one lit.
    Ranges(u8),
    /// A metric's value in big digits.
    Big(usize),
}

impl Kind {
    /// What opening this block opens; `None` for one that does not open.
    pub(super) fn subject(&self) -> Option<Subject> {
        match self {
            Kind::Need(s, _) => Some(*s),
            Kind::Card(s) => Some(Subject::Source(*s)),
            Kind::Metric(i) | Kind::MetricChart(i, _) => Some(Subject::Metric(*i)),
            Kind::Row { to, .. } => *to,
            Kind::Heading(..)
            | Kind::Text { .. }
            | Kind::Gap
            | Kind::Fact(..)
            | Kind::Chart(..)
            | Kind::CtxChart(..)
            | Kind::Ranges(_)
            | Kind::Big(_) => None,
        }
    }
}

/// A view's blocks, top to bottom.
#[derive(Default)]
pub(super) struct Content {
    pub(super) kinds: Vec<Kind>,
}

impl Content {
    pub(super) fn add(&mut self, kind: Kind) {
        self.kinds.push(kind);
    }

    pub(super) fn heading(&mut self, title: &'static str, right: String) {
        self.add(Kind::Heading(title, right));
    }

    pub(super) fn text(&mut self, text: &str, level: Level) {
        self.excerpt(text, level, usize::MAX);
    }

    /// The first `max` lines of `text`.
    pub(super) fn excerpt(&mut self, text: &str, level: Level, max: usize) {
        self.add(Kind::Text {
            text: text.to_string(),
            level,
            max,
        });
    }

    pub(super) fn gap(&mut self) {
        self.add(Kind::Gap);
    }
}

/// The Overview: the NEEDS YOU strip, then one card per fed [`Source`].
pub(super) fn overview(c: &mut Content, s: &Scene) {
    let needs = s.model.needs_you(s.now);
    c.heading("NEEDS YOU", needs.len().to_string());
    if needs.is_empty() {
        c.text("all clear", Level::Ok);
    }
    for (subject, why) in needs {
        c.add(Kind::Need(subject, why));
    }
    c.heading("SYSTEMS", String::new());
    for source in Source::ALL.into_iter().filter(|s| s.fed()) {
        c.add(Kind::Card(source));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scene(m: &Model) -> Scene<'_> {
        Scene {
            model: m,
            now: 100,
            modality: Modality::Mouse,
            finger: false,
            picked: None,
            active: false,
        }
    }

    #[test]
    fn a_quiet_overview_says_all_clear_then_lists_every_fed_system() {
        let m = Model::new();
        let mut c = Content::default();
        overview(&mut c, &scene(&m));
        let fed: Vec<Kind> = Source::ALL
            .into_iter()
            .filter(|s| s.fed())
            .map(Kind::Card)
            .collect();
        assert!(!fed.is_empty());
        let mut want = vec![
            Kind::Heading("NEEDS YOU", "0".into()),
            Kind::Text {
                text: "all clear".into(),
                level: Level::Ok,
                max: usize::MAX,
            },
            Kind::Heading("SYSTEMS", String::new()),
        ];
        want.extend(fed);
        assert_eq!(c.kinds, want);
    }

    #[test]
    fn needs_come_before_the_cards_and_each_opens_its_subject() {
        let mut m = Model::new();
        let locked = serde_json::json!({
            "state": "locked",
            "tip": "0123456789abcdef",
            "garden_root": "/g",
            "protocol_version": 1,
        });
        m.apply_status(100, &locked);
        let mut c = Content::default();
        overview(&mut c, &scene(&m));
        let needs: Vec<&Kind> = c
            .kinds
            .iter()
            .filter(|k| matches!(k, Kind::Need(..)))
            .collect();
        assert!(!needs.is_empty(), "{:?}", c.kinds);
        assert_eq!(
            c.kinds[0],
            Kind::Heading("NEEDS YOU", needs.len().to_string())
        );
        let first_card = c.kinds.iter().position(|k| matches!(k, Kind::Card(_)));
        let last_need = c.kinds.iter().rposition(|k| matches!(k, Kind::Need(..)));
        assert!(last_need < first_card);
        for k in needs {
            assert!(k.subject().is_some());
        }
    }
}
