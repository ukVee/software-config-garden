//! The metric registry: every number the stage front can show, and the feed
//! that fills it.
//!
//! Adding a metric is one [`REGISTRY`] entry, which puts it on every surface
//! (rail, cards, watch tiles, sheets) by `source` + `key`, plus the line in its
//! feed's `Model` applier that reads the value. A test fails for a registered
//! metric its feed does not fill. A metric whose feed does not exist is not
//! registered: there is no simulated data.

// ─── sources ─────────────────────────────────────────────────────────

/// The system a metric, card or event belongs to. `Net`, `Build` and `Device`
/// have no metric feed yet (see [`Source::fed`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Source {
    Keeperd,
    Growlightd,
    Fleet,
    Usage,
    Net,
    Vault,
    Build,
    Device,
}

impl Source {
    pub const ALL: [Source; 8] = [
        Source::Keeperd,
        Source::Growlightd,
        Source::Fleet,
        Source::Usage,
        Source::Net,
        Source::Vault,
        Source::Build,
        Source::Device,
    ];
    pub fn name(self) -> &'static str {
        match self {
            Source::Keeperd => "keeperd",
            Source::Growlightd => "growlightd",
            Source::Fleet => "fleet",
            Source::Usage => "usage",
            Source::Net => "net",
            Source::Vault => "vault",
            Source::Build => "build",
            Source::Device => "device",
        }
    }
    pub fn from_name(name: &str) -> Option<Source> {
        Source::ALL.into_iter().find(|s| s.name() == name)
    }
    pub fn icon(self) -> &'static str {
        match self {
            Source::Keeperd => "◆",
            Source::Growlightd => "✦",
            Source::Fleet => "◉",
            Source::Usage => "◔",
            Source::Net => "⇄",
            Source::Vault => "▣",
            Source::Build => "≡",
            Source::Device => "▤",
        }
    }
    pub fn blurb(self) -> &'static str {
        match self {
            Source::Keeperd => "garden daemon: FUSE mount, commit store, IPC",
            Source::Growlightd => "fleet control plane: queue, leases, baton",
            Source::Fleet => "agents: context, spend, activity",
            Source::Usage => "backend budgets: claude rate-limit windows",
            Source::Net => "ring peers",
            Source::Vault => "Layer B sealing + recovery posture",
            Source::Build => "workspace gate",
            Source::Device => "this machine",
        }
    }
    /// Position in [`Source::ALL`] (the theme's colour table is indexed by it).
    pub fn index(self) -> usize {
        self as usize
    }
    /// Whether any registered metric reads this source. The rail shows a pill
    /// only for these.
    pub fn fed(self) -> bool {
        REGISTRY.iter().any(|m| m.source == self)
    }
}

// ─── levels / units ──────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    Ok,
    Info,
    Warn,
    Crit,
}

impl Level {
    pub fn tag(self) -> &'static str {
        match self {
            Level::Ok => "OK",
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::Crit => "CRIT",
        }
    }
    pub fn dot(self) -> &'static str {
        match self {
            Level::Ok | Level::Info => "●",
            Level::Warn => "▲",
            Level::Crit => "✕",
        }
    }
    pub fn weight(self) -> f32 {
        match self {
            Level::Ok => 0.0,
            Level::Info => 10.0,
            Level::Warn => 50.0,
            Level::Crit => 100.0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    Pct,
    Usd,
    Count,
}

impl Unit {
    /// Small trailing label drawn after a (possibly big-font) value.
    pub fn tail(self) -> &'static str {
        match self {
            Unit::Pct | Unit::Usd | Unit::Count => "",
        }
    }
}

/// Value text without the unit tail ("71%", "$0.04", "3").
pub fn fmt_value(u: Unit, v: f32) -> String {
    match u {
        Unit::Pct => format!("{v:.0}%"),
        Unit::Usd if v < 0.0 => format!("-${:.2}", -v),
        Unit::Usd => format!("${v:.2}"),
        Unit::Count => format!("{v:.0}"),
    }
}

/// Value text with its tail.
pub fn fmt_full(u: Unit, v: f32) -> String {
    let t = u.tail();
    let s = fmt_value(u, v);
    if t.is_empty() { s } else { format!("{s} {t}") }
}

/// Which direction of a metric is the good one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Better {
    Higher,
    Lower,
    Neither,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trend {
    Up,
    Down,
    Flat,
}

impl Trend {
    pub fn glyph(self) -> &'static str {
        match self {
            Trend::Up => "↗",
            Trend::Down => "↘",
            Trend::Flat => "→",
        }
    }
}

/// Where a metric's samples come from. `Model` fills a metric only from here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Feed {
    /// The keeperd `status` reply (`Model::apply_status`).
    Status,
    /// growlightd's `FleetStatus` snapshot (`Model::apply_fleet`).
    FleetStatus,
    /// growlightd's per-agent `BudgetChanged` context gauge.
    AgentBudget,
    /// The account-wide rate-limit windows: the higher of `usage.json`
    /// (`Model::apply_usage`) and growlightd's fleet-wide `BudgetChanged`.
    Usage,
}

#[derive(Clone, Copy, Debug)]
pub struct MetricDef {
    /// Stable key; also how a metric subject persists.
    pub id: &'static str,
    pub source: Source,
    pub label: &'static str,
    pub unit: Unit,
    pub better: Better,
    pub warn: Option<f32>,
    pub crit: Option<f32>,
    /// Key metrics surface on glance views (rail, cards, overview).
    pub key: bool,
    pub feed: Feed,
    pub help: &'static str,
}

/// The metric registry. Order inside a source is display order. Thresholds
/// here are defaults: `Model::def` replaces the ones the fleet policy sets.
pub const REGISTRY: &[MetricDef] = &[
    MetricDef {
        id: "keeperd.divergence",
        source: Source::Keeperd,
        label: "key split",
        unit: Unit::Count,
        better: Better::Lower,
        warn: None,
        crit: Some(1.0),
        key: true,
        feed: Feed::Status,
        help: "Shared-key ceremonies that met a chain already keyed differently. Should be zero.",
    },
    MetricDef {
        id: "growlightd.running",
        source: Source::Growlightd,
        label: "running",
        unit: Unit::Count,
        better: Better::Neither,
        warn: None,
        crit: None,
        key: true,
        feed: Feed::FleetStatus,
        help: "Agents with a live session right now.",
    },
    MetricDef {
        id: "growlightd.held",
        source: Source::Growlightd,
        label: "held parts",
        unit: Unit::Count,
        better: Better::Lower,
        warn: Some(1.0),
        crit: Some(3.0),
        key: true,
        feed: Feed::FleetStatus,
        help: "Queued parts the fleet leaves for you, besides the human-only holds you chose. Anything here is waiting on you.",
    },
    MetricDef {
        id: "fleet.ctx_max",
        source: Source::Fleet,
        label: "max ctx",
        unit: Unit::Pct,
        better: Better::Lower,
        warn: Some(50.0),
        crit: Some(60.0),
        key: true,
        feed: Feed::AgentBudget,
        help: "Highest context use last reported by any agent. Warns at the roll point, critical at handoff.",
    },
    MetricDef {
        id: "fleet.spend",
        source: Source::Fleet,
        label: "spend",
        unit: Unit::Usd,
        better: Better::Neither,
        warn: None,
        crit: None,
        key: true,
        feed: Feed::FleetStatus,
        help: "Accumulated cost of the metered members. Subscription members have no dollar figure.",
    },
    MetricDef {
        id: "usage.claude_5h",
        source: Source::Usage,
        label: "claude 5h",
        unit: Unit::Pct,
        better: Better::Lower,
        warn: Some(75.0),
        crit: Some(90.0),
        key: true,
        feed: Feed::Usage,
        help: "Rolling 5-hour rate-limit window.",
    },
    MetricDef {
        id: "usage.claude_7d",
        source: Source::Usage,
        label: "claude 7d",
        unit: Unit::Pct,
        better: Better::Lower,
        warn: Some(75.0),
        crit: Some(90.0),
        key: true,
        feed: Feed::Usage,
        help: "Seven-day rate-limit window.",
    },
];

pub fn metric_index(id: &str) -> Option<usize> {
    REGISTRY.iter().position(|m| m.id == id)
}

pub fn metrics_of(s: Source) -> Vec<usize> {
    (0..REGISTRY.len())
        .filter(|&i| REGISTRY[i].source == s)
        .collect()
}

pub fn key_metrics_of(s: Source) -> Vec<usize> {
    (0..REGISTRY.len())
        .filter(|&i| REGISTRY[i].source == s && REGISTRY[i].key)
        .collect()
}

pub fn level_for(d: &MetricDef, v: f32) -> Level {
    let bad = |th: f32| match d.better {
        Better::Lower => v >= th,
        Better::Higher => v <= th,
        Better::Neither => false,
    };
    if d.crit.is_some_and(bad) {
        Level::Crit
    } else if d.warn.is_some_and(bad) {
        Level::Warn
    } else {
        Level::Ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique_and_named_after_their_source() {
        for (i, m) in REGISTRY.iter().enumerate() {
            assert!(
                m.id.starts_with(&format!("{}.", m.source.name())),
                "{}",
                m.id
            );
            assert_eq!(metric_index(m.id), Some(i), "duplicate id {}", m.id);
        }
    }

    #[test]
    fn only_fed_sources_have_metrics() {
        assert!(Source::Usage.fed());
        for s in [Source::Net, Source::Build, Source::Device, Source::Vault] {
            assert!(!s.fed(), "{}", s.name());
        }
    }

    #[test]
    fn levels_follow_the_good_direction() {
        let d = REGISTRY[metric_index("usage.claude_5h").unwrap()];
        assert_eq!(level_for(&d, 74.0), Level::Ok);
        assert_eq!(level_for(&d, 75.0), Level::Warn);
        assert_eq!(level_for(&d, 90.0), Level::Crit);
        let up = MetricDef {
            better: Better::Higher,
            warn: Some(2.0),
            crit: Some(0.0),
            ..d
        };
        assert_eq!(level_for(&up, 3.0), Level::Ok);
        assert_eq!(level_for(&up, 2.0), Level::Warn);
        assert_eq!(level_for(&up, -1.0), Level::Crit);
    }

    #[test]
    fn values_format_by_unit() {
        assert_eq!(fmt_value(Unit::Pct, 71.4), "71%");
        assert_eq!(fmt_value(Unit::Usd, -0.04), "-$0.04");
        assert_eq!(fmt_full(Unit::Count, 3.0), "3");
    }
}
