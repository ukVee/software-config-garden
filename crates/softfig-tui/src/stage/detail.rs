//! What a view of each subject holds: a system's facts, charts and events, a
//! metric's big value, the fleet's members and budget, the listings keeperd
//! gives on request. A sheet shows these, and so does the stage once a subject
//! is given it.

use super::content::{Content, Kind, Scene, age};
use super::model::{Model, NameId, Subject};
use super::registry::{Level, REGISTRY, Source, metric_index, metrics_of};
use super::state::RANGES;

/// Events listed under a system or a member.
const EVENTS_SHOWN: usize = 8;

/// The rows of `subject`'s view; `range` picks the charts' window.
pub(super) fn build(st: &mut Content, v: &Scene, subject: Subject, range: u8) {
    let m = v.model;
    match subject {
        Subject::Overview => super::content::overview(st, v),
        Subject::Source(Source::Vault) => vault(st, v),
        Subject::Source(Source::Net) => peers(st, v),
        Subject::Source(Source::Fleet) => fleet(st, v, range),
        Subject::Source(s) => system(st, v, s, range),
        Subject::Metric(i) => metric(st, v, i, range),
        Subject::Agent(id) => agent(st, v, id, range),
        Subject::Held(id) => {
            let reason = m
                .fleet()
                .and_then(|f| f.held.iter().find(|h| h.part == m.name(id)));
            match reason {
                Some(h) => st.text(&h.reason, Level::Warn),
                None => st.text("no longer held", Level::Info),
            }
        }
        Subject::Holds => holds(st, v),
        Subject::Peer(id) => peer(st, v, id),
        Subject::Event(id) => event(st, v, id),
        Subject::Notifs => notifs(st, v),
    }
}

/// How long before `now` something happened.
fn ago(at: i64, now: i64) -> String {
    let secs = now.saturating_sub(at).max(0);
    match secs {
        0..60 => "<1m ago".into(),
        60..3600 => format!("{}m ago", secs / 60),
        3600..86_400 => format!("{}h ago", secs / 3600),
        _ => format!("{}d ago", secs / 86_400),
    }
}

/// The human-only holds, each drilling to its own view.
fn holds(st: &mut Content, v: &Scene) {
    let held = v.model.human_only_holds();
    if held.is_empty() {
        st.text("no human-only holds", Level::Info);
    }
    for (id, h) in held {
        let title = format!("{} · {}", h.queue, h.part);
        link(st, Subject::Held(id), Level::Warn, title, h.reason.clone());
    }
}

/// A row that drills to `to`.
fn link(st: &mut Content, to: Subject, dot: Level, title: String, note: String) {
    st.add(Kind::Row {
        to: Some(to),
        dot,
        title,
        note,
    });
}

fn summary(st: &mut Content, v: &Scene, s: Source) {
    let m = v.model;
    st.text(&m.summary(s), m.health(s));
    if s == Source::Keeperd
        && let Some(age) = age(m.as_of(s), v.now)
    {
        st.text(&age, Level::Ok);
    }
    for (label, value, level) in m.facts(s) {
        st.add(Kind::Fact(label, value, level));
    }
}

/// Every metric of `s` with its chart, under the range buttons.
fn charts(st: &mut Content, s: Source, range: u8) {
    let metrics = metrics_of(s);
    if metrics.is_empty() {
        return;
    }
    st.heading("METRICS", RANGES[usize::from(range)].0.to_string());
    st.add(Kind::Ranges(range));
    for i in metrics {
        st.add(Kind::MetricChart(i, range));
    }
}

fn events(st: &mut Content, v: &Scene, list: Vec<(u64, Level, String, i64)>) {
    if list.is_empty() {
        return;
    }
    st.heading("EVENTS", list.len().to_string());
    for (id, level, title, at) in list {
        link(st, Subject::Event(id), level, title, ago(at, v.now));
    }
}

fn events_of(m: &Model, s: Source) -> Vec<(u64, Level, String, i64)> {
    m.events_of(Some(s), EVENTS_SHOWN)
        .into_iter()
        .map(|e| (e.id, e.level, e.title.clone(), e.at))
        .collect()
}

fn system(st: &mut Content, v: &Scene, s: Source, range: u8) {
    summary(st, v, s);
    charts(st, s, range);
    if s == Source::Keeperd {
        let m = v.model;
        st.heading("GARDEN", String::new());
        for other in [Source::Vault, Source::Net] {
            let to = Subject::Source(other);
            link(st, to, Level::Ok, m.title(to), "open".into());
        }
    }
    events(st, v, events_of(v.model, s));
}

fn fleet(st: &mut Content, v: &Scene, range: u8) {
    let m = v.model;
    summary(st, v, Source::Fleet);

    st.heading("AGENTS", m.agents().len().to_string());
    for a in m.agents() {
        let state = a.state();
        let dot = match state {
            super::model::AgentState::Failed => Level::Crit,
            super::model::AgentState::Waiting => Level::Warn,
            _ => Level::Ok,
        };
        let ctx = a.ctx.map_or_else(String::new, |c| format!(" · ctx {c}%"));
        let note = format!("{}{ctx}", state.label());
        link(
            st,
            Subject::Agent(a.name),
            dot,
            m.title(Subject::Agent(a.name)),
            note,
        );
    }

    st.heading("LEASES", m.leases().len().to_string());
    if m.leases().is_empty() {
        st.text("none seen since the stream connected", Level::Ok);
    }
    for (lease, holder) in m.leases() {
        let held_by = m
            .agents()
            .iter()
            .find(|a| m.name(a.name) == holder.trim_start_matches('@'));
        match held_by {
            Some(a) => link(
                st,
                Subject::Agent(a.name),
                Level::Ok,
                lease.clone(),
                holder.clone(),
            ),
            None => st.text(&format!("{lease} → {holder}"), Level::Ok),
        }
    }

    st.heading("BUDGET", String::new());
    if let Some(p) = m.fleet().map(|f| f.policy) {
        let context = format!("roll {}% · handoff {}%", p.ctx_roll_pct, p.ctx_handoff_pct);
        st.add(Kind::Fact("context", context, Level::Ok));
        let halts = format!(
            "5h {}% · 7d {}%",
            p.session_5h_halt_pct, p.session_7d_halt_pct
        );
        st.add(Kind::Fact("halt at", halts, Level::Ok));
    }
    for id in ["usage.claude_5h", "usage.claude_7d"] {
        if let Some(i) = metric_index(id) {
            st.add(Kind::Metric(i));
        }
    }

    charts(st, Source::Fleet, range);
    events(st, v, events_of(m, Source::Fleet));
}

fn metric(st: &mut Content, v: &Scene, i: usize, range: u8) {
    let d = v.model.def(i);
    st.add(Kind::Big(i));
    st.gap();
    st.add(Kind::Ranges(range));
    st.add(Kind::Chart(i, range));
    let marks: Vec<String> = [("warn", d.warn), ("critical", d.crit)]
        .into_iter()
        .filter_map(|(name, t)| {
            Some(format!(
                "{name} at {}",
                super::registry::fmt_full(d.unit, t?)
            ))
        })
        .collect();
    let marks = if marks.is_empty() {
        "no thresholds".into()
    } else {
        marks.join(" · ")
    };
    st.text(&marks, Level::Ok);
    st.gap();
    st.text(REGISTRY[i].help, Level::Ok);
}

fn agent(st: &mut Content, v: &Scene, id: NameId, range: u8) {
    let m = v.model;
    let Some(a) = m.agent(id) else {
        st.text("this member left the fleet", Level::Info);
        return;
    };
    st.add(Kind::Fact("state", a.status.clone(), Level::Ok));
    st.add(Kind::Fact("backend", a.backend.clone(), Level::Ok));
    if let Some(model) = &a.model {
        st.add(Kind::Fact("model", model.clone(), Level::Ok));
    }
    if let Some(profile) = &a.profile {
        st.add(Kind::Fact("profile", profile.clone(), Level::Ok));
    }
    let ctx = a
        .ctx
        .map_or_else(|| super::model::NO_READING.into(), |c| format!("{c}%"));
    st.add(Kind::Fact("context", ctx, Level::Ok));
    if let Some(spend) = a.spend {
        let usd = (spend.micro_usd as f64 / 1_000_000.0) as f32;
        let usd = super::registry::fmt_full(super::registry::Unit::Usd, usd);
        st.add(Kind::Fact("spend", usd, Level::Ok));
    }
    let name = m.name(id);
    for (lease, _) in m
        .leases()
        .iter()
        .filter(|(_, h)| h.trim_start_matches('@') == name)
    {
        st.add(Kind::Fact("lease", lease.clone(), Level::Ok));
    }

    st.heading("CONTEXT", RANGES[usize::from(range)].0.to_string());
    st.add(Kind::Ranges(range));
    st.add(Kind::CtxChart(id, range));

    if let Some(act) = &a.activity {
        st.heading("LAST ACTIVITY", ago(act.at, v.now));
        st.text(&act.text, Level::Ok);
    }
    let about = m
        .events_of(Some(Source::Fleet), usize::MAX)
        .into_iter()
        .filter(|e| e.subject == Some(Subject::Agent(id)))
        .take(EVENTS_SHOWN)
        .map(|e| (e.id, e.level, e.title.clone(), e.at))
        .collect();
    events(st, v, about);
}

fn vault(st: &mut Content, v: &Scene) {
    let listing = v.model.sealed_listing();
    let Some(r) = listing.got() else {
        if let Some((text, level)) = listing.status() {
            st.text(&text, level);
        }
        return;
    };
    st.text(&v.model.summary(Source::Vault), Level::Ok);
    st.heading("SEALED GLOBS", r.globs.len().to_string());
    for g in &r.globs {
        st.text(g, Level::Ok);
    }
    st.heading("SEALED FILES", r.matching_files.len().to_string());
    for f in &r.matching_files {
        st.text(f, Level::Ok);
    }
}

fn peers(st: &mut Content, v: &Scene) {
    let m = v.model;
    let listing = m.peer_listing();
    let Some(r) = listing.got() else {
        if let Some((text, level)) = listing.status() {
            st.text(&text, level);
        }
        return;
    };
    st.text(&m.summary(Source::Net), Level::Ok);
    st.heading("PEERS", r.peers.len().to_string());
    for p in &r.peers {
        let Some(id) = m.known(&p.name) else { continue };
        let note = p
            .endpoints
            .first()
            .cloned()
            .unwrap_or_else(|| "no endpoint".into());
        link(st, Subject::Peer(id), Level::Ok, p.name.clone(), note);
    }
    if !r.pending.is_empty() {
        st.heading("PENDING PAIRINGS", r.pending.len().to_string());
        for p in &r.pending {
            st.text(&format!("{} · code {}", p.name, p.sas), Level::Warn);
        }
        st.text("confirm these in --front classic", Level::Info);
    }
}

fn peer(st: &mut Content, v: &Scene, id: NameId) {
    let m = v.model;
    let name = m.name(id);
    let mut found = false;
    // Two devices may share a name; show each.
    for p in m.peers().iter().filter(|p| p.name == name) {
        if found {
            st.gap();
        }
        found = true;
        st.add(Kind::Fact("paired", ago(p.paired_at, v.now), Level::Ok));
        for e in &p.endpoints {
            st.add(Kind::Fact("endpoint", e.clone(), Level::Ok));
        }
        st.heading("FINGERPRINT", String::new());
        st.text(&p.fingerprint, Level::Ok);
    }
    if !found {
        st.text("not in the ring as last listed", Level::Info);
    }
}

/// The most notifications the sheet lays out.
const NOTIFS_SHOWN: usize = 100;
/// Lines of a message that has nowhere to drill to.
const EXCERPT: usize = 3;

fn notifs(st: &mut Content, v: &Scene) {
    let m = v.model;
    let list = m.notifs();
    if list.is_empty() {
        st.text("nothing yet", Level::Ok);
        return;
    }
    for e in list.iter().take(NOTIFS_SHOWN) {
        let age = ago(e.at, v.now);
        let note = if m.is_new(e) {
            format!("new · {age}")
        } else {
            age
        };
        st.add(Kind::Row {
            to: e.subject,
            dot: e.level,
            title: e.title.clone(),
            note,
        });
        if e.subject.is_none() {
            st.excerpt(&e.body, Level::Ok, EXCERPT);
        }
    }
    if let Some(older @ 1..) = list.len().checked_sub(NOTIFS_SHOWN) {
        st.text(&format!("{older} older not shown"), Level::Ok);
    }
}

fn event(st: &mut Content, v: &Scene, id: u64) {
    let m = v.model;
    let Some(e) = m.event(id) else {
        st.text("this event has been dropped", Level::Info);
        return;
    };
    st.add(Kind::Fact("source", e.source.name().into(), Level::Ok));
    st.add(Kind::Fact("level", e.level.tag().into(), e.level));
    st.add(Kind::Fact("when", ago(e.at, v.now), Level::Ok));
    st.gap();
    st.text(&e.body, e.level);
    if let Some(to) = e.subject {
        st.heading("ABOUT", String::new());
        link(st, to, Level::Ok, m.title(to), "open".into());
    }
}

#[cfg(test)]
mod tests {
    use ratatui::buffer::Buffer;
    use ratatui::layout::Rect;
    use serde_json::json;
    use softfig_growlightd_client::ClientEvent;
    use softfig_protocol_growlightd::{AgentDeltaKind, Event as FleetEvent};

    use super::super::kit::Theme;
    use super::super::overview;
    use super::super::state::{Hits, Pane};
    use super::*;
    use crate::stage::touch::Modality;

    const NOW: i64 = 100_000;
    const WIDTH: u16 = 60;

    /// The view of `s` at `range`, as text, trailing blanks dropped.
    fn view_of(m: &Model, s: Subject, range: u8) -> String {
        let th = Theme::crimson();
        let v = overview::View {
            scene: Scene {
                model: m,
                now: NOW,
                modality: Modality::Mouse,
                finger: false,
                picked: None,
                active: false,
            },
            th: &th,
            bg: th.raised,
        };
        let area = Rect::new(0, 0, WIDTH, 60);
        let mut buf = Buffer::empty(area);
        let mut pane = Pane::new(s);
        pane.range = range;
        overview::draw(&mut buf, area, &mut pane, &v, &mut Hits::default());
        let rows: Vec<String> = (0..area.height)
            .map(|y| {
                let row: String = (0..WIDTH).map(|x| buf[(x, y)].symbol()).collect();
                row.trim_end().to_string()
            })
            .collect();
        rows.join("\n").trim_end().to_string()
    }

    /// What `s`'s view contains, as blocks: no drawing.
    fn blocks_of(m: &Model, s: Subject) -> Vec<Kind> {
        let scene = Scene {
            model: m,
            now: NOW,
            modality: Modality::Mouse,
            finger: false,
            picked: None,
            active: false,
        };
        let mut c = Content::default();
        build(&mut c, &scene, s, 1);
        c.kinds
    }

    #[test]
    fn the_holds_view_lists_each_human_only_hold_and_drills_to_it() {
        let mut m = Model::new();
        let reply = serde_json::from_value(json!({
            "state": "ready", "garden_root": "/g", "protocol_version": 1,
            "fleet_enabled": true, "paused": false,
            "policy": {
                "max_concurrent_agents": 2, "ctx_roll_pct": 50, "ctx_handoff_pct": 60,
                "session_5h_halt_pct": 85, "session_7d_halt_pct": 70
            },
            "agents": [],
            "held": [
                {"queue": "psy", "part": "psy-launch", "reason": "human-only (fleet = false)"},
                {"queue": "fid", "part": "072", "reason": "outside the schedule window"},
                {"queue": "fid", "part": "073", "reason": "human-only (fleet = false)"},
            ],
        }))
        .unwrap();
        m.apply_fleet(
            1,
            &ClientEvent::Event(FleetEvent::FleetStatus {
                status: Box::new(reply),
            }),
        );
        let (psy, fid) = (m.intern("psy-launch"), m.intern("073"));
        let to: Vec<_> = blocks_of(&m, Subject::Holds)
            .iter()
            .map(|k| match k {
                Kind::Row { to, title, .. } => (*to, title.clone()),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(
            to,
            vec![
                (Some(Subject::Held(psy)), "psy · psy-launch".to_string()),
                (Some(Subject::Held(fid)), "fid · 073".to_string()),
            ]
        );
        assert_eq!(
            blocks_of(&Model::new(), Subject::Holds),
            vec![Kind::Text {
                text: "no human-only holds".into(),
                level: Level::Info,
                max: usize::MAX,
            }]
        );
    }

    #[track_caller]
    fn assert_view(m: &Model, s: Subject, want: &str) {
        let got = view_of(m, s, 1);
        assert_eq!(got, want, "\n<<<SNAP\n{got}\nSNAP>>>");
    }

    fn feed(m: &mut Model, at: i64, e: FleetEvent) {
        m.apply_fleet(at, &ClientEvent::Event(e));
    }

    fn pool(m: &mut Model, at: i64, five: u8) {
        feed(
            m,
            at,
            FleetEvent::BudgetChanged {
                agent: None,
                ctx_pct: None,
                session_5h_pct: Some(five),
                session_7d_pct: Some(20),
            },
        );
    }

    /// A running fleet of one holding a lease, with a message from it.
    fn fleet_model() -> Model {
        let mut m = Model::new();
        let status = serde_json::from_value(json!({
            "state": "ready",
            "garden_root": "/g",
            "protocol_version": 1,
            "fleet_enabled": true,
            "paused": false,
            "policy": {
                "max_concurrent_agents": 2, "ctx_roll_pct": 50, "ctx_handoff_pct": 60,
                "session_5h_halt_pct": 98, "session_7d_halt_pct": 95,
                "rate_limit_wait_cap_secs": 900,
            },
            "usage": [],
            "agents": [{
                "id": "a1", "scope": "softfig-a1", "generation": 1,
                "status": "running", "running": true, "backend": "claude",
                "model": "opus",
            }],
        }))
        .unwrap();
        feed(&mut m, NOW - 7200, FleetEvent::FleetStatus { status });
        feed(
            &mut m,
            NOW - 3600,
            FleetEvent::BudgetChanged {
                agent: Some("a1".into()),
                ctx_pct: Some(34),
                session_5h_pct: None,
                session_7d_pct: None,
            },
        );
        feed(
            &mut m,
            NOW - 120,
            FleetEvent::AgentDelta {
                agent: "a1".into(),
                kind: AgentDeltaKind::Assistant,
                text: "running the gate".into(),
            },
        );
        feed(
            &mut m,
            NOW - 90,
            FleetEvent::LeaseChanged {
                lease: "cargo".into(),
                holder: Some("@a1".into()),
                state: "granted".into(),
            },
        );
        feed(
            &mut m,
            NOW - 60,
            FleetEvent::BusMessage {
                from: "@a1".into(),
                to: "@human".into(),
                kind: "note".into(),
                body: "gate is green".into(),
                number: Some(1),
            },
        );
        pool(&mut m, NOW - 3 * 3600, 10);
        pool(&mut m, NOW - 3600, 80);
        m
    }

    fn agent_subject(m: &Model) -> Subject {
        Subject::Agent(m.known("a1").unwrap())
    }

    #[test]
    fn a_source_sheet() {
        assert_view(&fleet_model(), Subject::Source(Source::Usage), SOURCE);
    }

    #[test]
    fn a_metric_sheet() {
        let i = metric_index("usage.claude_5h").unwrap();
        assert_view(&fleet_model(), Subject::Metric(i), METRIC);
    }

    #[test]
    fn a_fleet_sheet() {
        assert_view(&fleet_model(), Subject::Source(Source::Fleet), FLEET);
    }

    #[test]
    fn an_agent_sheet() {
        let m = fleet_model();
        assert_view(&m, agent_subject(&m), AGENT);
    }

    #[test]
    fn an_event_sheet() {
        let m = fleet_model();
        let id = m.notifs()[0].id;
        assert_view(&m, Subject::Event(id), EVENT);
    }

    #[test]
    fn a_vault_sheet() {
        let mut m = Model::new();
        assert_view(&m, Subject::Source(Source::Vault), " not asked yet");
        m.ask_sealed();
        assert_view(&m, Subject::Source(Source::Vault), " asking keeperd…");
        m.sealed_failed("vault is locked".into());
        assert_view(
            &m,
            Subject::Source(Source::Vault),
            " no list: vault is locked",
        );
        assert!(m.apply_sealed(&json!({
            "globs": ["personal/**"],
            "matching_files": ["personal/a.md", "personal/b.md"],
        })));
        assert_view(&m, Subject::Source(Source::Vault), VAULT);
    }

    #[test]
    fn a_peers_sheet_and_a_peer_sheet() {
        let mut m = Model::new();
        assert!(m.apply_peers(&json!({
            "peers": [{
                "fingerprint": "ab12cd34", "name": "phone", "transport_pubkey": "ff",
                "endpoints": ["10.0.0.2:4747"], "paired_at": NOW - 2 * 86_400,
            }],
            "pending": [{
                "pairing_id": "p1", "sas": "123 456", "fingerprint": "ee", "name": "tablet",
            }],
        })));
        assert_view(&m, Subject::Source(Source::Net), PEERS);
        let phone = Subject::Peer(m.known("phone").unwrap());
        assert_view(&m, phone, PEER);
    }

    #[test]
    fn a_range_windows_the_chart_by_time() {
        let m = fleet_model();
        let five = Subject::Metric(metric_index("usage.claude_5h").unwrap());
        // The reading of 10% ended an hour ago: outside 30m, inside 2h.
        let (short, long) = (view_of(&m, five, 0), view_of(&m, five, 1));
        assert!(short.contains("-30m") && !short.contains("100%"), "{short}");
        assert!(long.contains("-2h") && long.contains("100%"), "{long}");
        assert!(view_of(&m, five, 2).contains("-6h"));
    }

    const SOURCE: &str = r#" 5h 80% · 7d 20%
 5h window   80%
 7d window   20%

 METRICS ─────────────────────────────────────────────  2h
   30m       2h       6h
 ▲ claude 5h                          80% → ▂▂▂▂▂▂▂▂▂▂▂▂▂▂
   100%│⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀
       │                        ⢠⠃
   50% │                        ⡸
   0%  │⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠃
       └──────────────────────────────────────────────────
     -2h                                               now
 ● claude 7d                          20% → ▂▂▂▂▂▂▂▂▂▂▂▂▂▂
   22%│
      │⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀
   20%│
   18%│
      └───────────────────────────────────────────────────
    -2h                                                now"#;
    const METRIC: &str = r#" █▀█ █▀█ ▀ █   claude 5h
 █▀█ █ █ ▄▀    → +0% over 10m
 ▀▀▀ ▀▀▀ ▀ ▀

   30m       2h       6h
 100%│⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉
     │⠤⠤⠤⠤⠤⠤⠤⠤⠤⠤⠤⠤⠤⠤⠤⠤⠤⠤⠤⠤⠤⠤⠤⠤⠤⠤⡖⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒⠒
     │                         ⢠⠃
 50% │                         ⢸
     │                         ⢸
     │                         ⡇
 0%  │⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠉⠁
     └────────────────────────────────────────────────────
   -2h                                                 now
 warn at 75% · critical at 98%

 Rolling 5-hour rate-limit window."#;
    const FLEET: &str = r#" a1● · ctx 34%
 members     1 (1 running)
 backends    claude ×1

 AGENTS ───────────────────────────────────────────────  1
 ● agent a1                              running · ctx 34%

 LEASES ───────────────────────────────────────────────  1
 ● cargo                                               @a1

 BUDGET ────────────────────────────────────────────────
 context     roll 50% · handoff 60%
 halt at     5h 98% · 7d 95%
 ▲ claude 5h                          80% → ▂▂▂▂▂▂▂▂▂▂▂▂▂▂
 ● claude 7d                          20% → ▂▂▂▂▂▂▂▂▂▂▂▂▂▂

 METRICS ─────────────────────────────────────────────  2h
   30m       2h       6h
 ● max ctx                            34% → ▂▂▂▂▂▂▂▂▂▂▂▂▂▂
   36%│
      │                         ⢀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀
   34%│
   32%│
      └───────────────────────────────────────────────────
    -2h                                                now
 ● spend                                —
   no readings in the last 2h

 EVENTS ───────────────────────────────────────────────  1
 ● @a1 → @human: note                               1m ago"#;
    const AGENT: &str = r#" state       running
 backend     claude
 model       opus
 context     34%
 lease       cargo

 CONTEXT ─────────────────────────────────────────────  2h
   30m       2h       6h
 36%│
    │                          ⢀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀
 34%│
 32%│
    └─────────────────────────────────────────────────────
  -2h                                                  now

 LAST ACTIVITY ───────────────────────────────────  2m ago
 running the gate

 EVENTS ───────────────────────────────────────────────  1
 ● @a1 → @human: note                               1m ago"#;
    const EVENT: &str = r#" source      fleet
 level       INFO
 when        1m ago

 gate is green

 ABOUT ─────────────────────────────────────────────────
 ● agent a1                                           open"#;
    const VAULT: &str = r#" 1 sealed glob · 2 files

 SEALED GLOBS ─────────────────────────────────────────  1
 personal/**

 SEALED FILES ─────────────────────────────────────────  2
 personal/a.md
 personal/b.md"#;
    const PEERS: &str = r#" 1 paired · 1 pending

 PEERS ────────────────────────────────────────────────  1
 ● phone                                     10.0.0.2:4747

 PENDING PAIRINGS ─────────────────────────────────────  1
 tablet · code 123 456
 confirm these in --front classic"#;
    const PEER: &str = r#" paired      2d ago
 endpoint    10.0.0.2:4747

 FINGERPRINT ───────────────────────────────────────────
 ab12cd34"#;
}
