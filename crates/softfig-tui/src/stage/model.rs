//! The stage front's data model: what the feeds have said, and when.
//!
//! Pure: no timers and no IO. Every applier takes the unix time of the
//! observation, so a test drives it with fixture replies and frames. A value no
//! feed can vouch for reads as `None` ("no reading"), never as a number.
//!
//! Series are step series: a sample is stored when a value changes, and holds
//! until the next one.

use std::collections::{BTreeMap, HashMap, VecDeque};

use serde::Deserialize;
use serde_json::Value;
use softfig_client::usage::UsageSnapshot;
use softfig_growlightd_client::ClientEvent;
use softfig_protocol_growlightd::{
    AgentDeltaKind, AgentSpendSummary, Event as FleetEvent, FleetStatusReply, HeldPartSummary,
};
use softfig_protocol_keeperd::{PairListReply, PairPeer, StatusReply, VaultListSealedReply};

use super::registry::{
    Better, Level, MetricDef, REGISTRY, Source, Trend, fmt_full, fmt_value, level_for,
    metric_index, metrics_of,
};

/// Subjects whose open count is kept.
const HABITS_CAP: usize = 64;
/// Samples kept per series.
pub const HIST: usize = 360;
/// Events kept for the bell and the sheets.
const EVENTS_CAP: usize = 400;
/// How far back a trend arrow compares.
const TREND_SECS: i64 = 600;
/// What a view draws for a value with no reading.
pub const NO_READING: &str = "—";

const DIVERGENCE: &str = "keeperd.divergence";
const RUNNING: &str = "growlightd.running";
const HELD: &str = "growlightd.held";
const CTX_MAX: &str = "fleet.ctx_max";
const SPEND: &str = "fleet.spend";
const USAGE_5H: &str = "usage.claude_5h";
const USAGE_7D: &str = "usage.claude_7d";

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Sample {
    pub at: i64,
    pub v: Option<f32>,
}

/// An interned name (agent, peer, held part): keeps [`Subject`] `Copy`.
/// Never persisted; [`Model::key`] gives the stable string form.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NameId(u16);

/// Anything a row, tile or card can stand for and a sheet can open.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Subject {
    Overview,
    Source(Source),
    /// Index into [`REGISTRY`].
    Metric(usize),
    Agent(NameId),
    Peer(NameId),
    /// A queued part the fleet leaves for the human.
    Held(NameId),
    /// The human-only holds as one list: the owner's standing choice, so
    /// NEEDS YOU gives them one row, not one each.
    Holds,
    Event(u64),
    /// The bell's list.
    Notifs,
}

/// The growlightd stream, as far as the model has seen it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    Unknown,
    Up,
    Down,
}

/// Attention from which a subject belongs on the NEEDS YOU strip.
pub const ALERT: f32 = 30.0;

/// Why a subject is on the NEEDS YOU strip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// A threshold is crossed, or a system is down or locked.
    Alert(Level),
    Failed,
    Waiting,
    /// A queued part only the human can take.
    Held,
}

impl Why {
    pub fn label(self) -> &'static str {
        match self {
            Why::Alert(Level::Crit) => "crit",
            Why::Alert(_) => "warn",
            Why::Failed => "failed",
            Why::Waiting => "waiting",
            Why::Held => "on you",
        }
    }

    pub fn level(self) -> Level {
        match self {
            Why::Alert(l) => l,
            Why::Failed => Level::Crit,
            Why::Waiting | Why::Held => Level::Warn,
        }
    }
}

/// A reply and when it arrived.
#[derive(Clone, Debug)]
pub struct Seen<T> {
    pub at: i64,
    pub value: T,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentState {
    Running,
    Idle,
    /// Held on a rate limit, or reconnecting.
    Waiting,
    /// Crashed or parked.
    Failed,
}

impl AgentState {
    pub fn label(self) -> &'static str {
        match self {
            AgentState::Running => "running",
            AgentState::Idle => "idle",
            AgentState::Waiting => "waiting",
            AgentState::Failed => "failed",
        }
    }
    pub fn dot(self) -> &'static str {
        match self {
            AgentState::Running => "●",
            AgentState::Idle => "○",
            AgentState::Waiting => "◐",
            AgentState::Failed => "✕",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Activity {
    pub at: i64,
    pub kind: AgentDeltaKind,
    pub text: String,
}

#[derive(Clone, Debug)]
pub struct Agent {
    pub name: NameId,
    /// growlightd's status label, verbatim.
    pub status: String,
    pub running: bool,
    pub backend: String,
    pub model: Option<String>,
    pub spend: Option<AgentSpendSummary>,
    pub profile: Option<String>,
    /// Context-window use as last reported, percent. It belongs to the
    /// agent's latest session and is dropped when the next one starts.
    pub ctx: Option<u8>,
    pub ctx_hist: VecDeque<Sample>,
    pub activity: Option<Activity>,
}

impl Agent {
    fn new(name: NameId) -> Self {
        Agent {
            name,
            status: String::new(),
            running: false,
            backend: String::new(),
            model: None,
            spend: None,
            profile: None,
            ctx: None,
            ctx_hist: VecDeque::new(),
            activity: None,
        }
    }

    pub fn state(&self) -> AgentState {
        let s = self.status.as_str();
        if s.starts_with("crashed") || s.starts_with("parked") {
            AgentState::Failed
        } else if s.starts_with("held") || s.starts_with("reconnecting") {
            AgentState::Waiting
        } else if self.running {
            AgentState::Running
        } else {
            AgentState::Idle
        }
    }
}

#[derive(Clone, Debug)]
pub struct Event {
    pub id: u64,
    pub at: i64,
    pub source: Source,
    pub level: Level,
    pub title: String,
    pub body: String,
    pub subject: Option<Subject>,
    /// The keeperd bus number, when the event is a relayed bus message.
    pub number: Option<u32>,
}

impl Event {
    /// Not routine: what the bell counts and the notifications sheet lists.
    pub fn notable(&self) -> bool {
        self.level > Level::Ok
    }

    /// Whether it came after a read mark of `(event id, bus number)`.
    fn after(&self, (id, bus): (u64, u32)) -> bool {
        self.id > id && self.number.is_none_or(|n| n > bus)
    }
}

/// What the person opens and pins, so the front can rank it.
#[derive(Clone, Debug, Default)]
pub struct Habits {
    pub opens: HashMap<Subject, u32>,
    pub pins: Vec<Subject>,
    pub recent: Vec<Subject>,
}

impl Habits {
    pub fn opened(&mut self, s: Subject) {
        // An event doesn't outlive the run, so there is no habit to form.
        if matches!(s, Subject::Overview | Subject::Notifs | Subject::Event(_)) {
            return;
        }
        let n = self.opens.entry(s).or_insert(0);
        *n = n.saturating_add(1);
        // The one just opened stays, so that a new habit can take hold.
        while self.opens.len() > HABITS_CAP {
            let least = self.opens.iter().filter(|(k, _)| **k != s);
            let Some((&least, _)) = least.min_by_key(|(_, n)| **n) else {
                break;
            };
            self.opens.remove(&least);
        }
        self.recent.retain(|r| *r != s);
        self.recent.insert(0, s);
        self.recent.truncate(8);
    }
    /// Returns whether `s` is pinned now.
    pub fn toggle_pin(&mut self, s: Subject) -> bool {
        if let Some(i) = self.pins.iter().position(|p| *p == s) {
            self.pins.remove(i);
            false
        } else {
            self.pins.push(s);
            true
        }
    }
    pub fn pinned(&self, s: Subject) -> bool {
        self.pins.contains(&s)
    }
}

/// Something the person can ask a daemon to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Act {
    Arm,
    Disarm,
    Pause,
    Resume,
    StopAfter,
    Cycle,
    Lock,
    Unlock,
    Gate,
    Refresh,
}

impl Act {
    pub fn label(self) -> &'static str {
        match self {
            Act::Arm => "arm fleet",
            Act::Disarm => "disarm fleet",
            Act::Pause => "pause fleet",
            Act::Resume => "resume fleet",
            Act::StopAfter => "stop after slice",
            Act::Cycle => "cycle daemon",
            Act::Lock => "lock garden",
            Act::Unlock => "unlock garden",
            Act::Gate => "run gate",
            Act::Refresh => "refresh",
        }
    }
    pub fn glyph(self) -> &'static str {
        match self {
            Act::Arm | Act::Resume => "▶",
            Act::Disarm => "■",
            Act::Pause => "‖",
            Act::StopAfter => "⇥",
            Act::Cycle | Act::Refresh => "↻",
            Act::Lock => "▣",
            Act::Unlock => "▢",
            Act::Gate => "≡",
        }
    }
    pub fn destructive(self) -> bool {
        matches!(self, Act::Disarm | Act::Cycle | Act::Lock)
    }
    /// Whether it changes anything; one that does is confirmed first.
    pub fn mutating(self) -> bool {
        self != Act::Refresh
    }
    /// The daemon that carries it out.
    pub fn daemon(self) -> &'static str {
        match self {
            Act::Arm | Act::Disarm | Act::Pause | Act::Resume | Act::StopAfter | Act::Gate => {
                "growlightd"
            }
            Act::Cycle | Act::Lock | Act::Unlock | Act::Refresh => "keeperd",
        }
    }
    /// Its letter. Acts that are never offered together share one.
    pub fn key(self) -> char {
        match self {
            Act::Arm => 'a',
            Act::Disarm => 'd',
            Act::Pause | Act::Resume => 'z',
            Act::StopAfter => 'e',
            Act::Cycle => 'c',
            Act::Lock | Act::Unlock => 'u',
            Act::Gate => 'g',
            Act::Refresh => 'r',
        }
    }

    /// The fleet acts that make sense right now; none before growlightd has
    /// said what state the fleet is in.
    fn fleet(m: &Model) -> Vec<Act> {
        let Some(f) = m.fleet() else {
            return Vec::new();
        };
        let mut v = vec![if !f.fleet_enabled {
            Act::Arm
        } else if f.paused {
            Act::Resume
        } else {
            Act::Pause
        }];
        v.push(Act::StopAfter);
        if f.fleet_enabled {
            v.push(Act::Disarm);
        }
        v
    }

    fn lock(m: &Model) -> Option<Act> {
        m.locked()
            .map(|locked| if locked { Act::Unlock } else { Act::Lock })
    }

    /// The acts a subject's sheet offers.
    pub fn for_subject(m: &Model, s: Subject) -> Vec<Act> {
        match s {
            Subject::Source(Source::Growlightd | Source::Fleet)
            | Subject::Agent(_)
            | Subject::Held(_)
            | Subject::Holds => Act::fleet(m),
            Subject::Source(Source::Keeperd | Source::Vault) => {
                let mut v = vec![Act::Cycle];
                v.extend(Act::lock(m));
                v.push(Act::Refresh);
                Act::unlock_leads(v)
            }
            Subject::Source(Source::Build) => vec![Act::Gate],
            _ => Act::all(m),
        }
    }

    /// Every act that makes sense right now (dock, palette).
    pub fn all(m: &Model) -> Vec<Act> {
        let mut v = Act::fleet(m);
        v.extend([Act::Refresh, Act::Gate, Act::Cycle]);
        v.extend(Act::lock(m));
        Act::unlock_leads(v)
    }

    /// A locked garden offers Unlock first: a narrow row drops its last acts.
    fn unlock_leads(mut v: Vec<Act>) -> Vec<Act> {
        v.sort_by_key(|a| *a != Act::Unlock);
        v
    }
}

/// Whether a hold is the owner's choice (`fleet = false`, or `> Fleet: no` in
/// a v1 queue) rather than something the fleet is stuck on. The protocol gives
/// only growlightd's one-line reason, and both of its human-only reasons start
/// so (`HoldReason::reason` in `scheduler.rs`, `SkipReason::HumanOnly` in
/// `scheduler_v2.rs`, both in `softfig-growlightd`).
fn human_only(h: &HeldPartSummary) -> bool {
    h.reason.starts_with("human-only")
}

/// Append to a step series; an unchanged value is not a new sample.
fn push(h: &mut VecDeque<Sample>, at: i64, v: Option<f32>) -> bool {
    if h.back().map_or(v.is_none(), |last| last.v == v) {
        return false;
    }
    h.push_back(Sample { at, v });
    if h.len() > HIST {
        h.pop_front();
    }
    true
}

fn value_at(h: &VecDeque<Sample>, t: i64) -> Option<f32> {
    h.iter().rev().find(|s| s.at <= t).and_then(|s| s.v)
}

/// A step series read at `points` evenly spaced times over `now - span ..= now`.
/// `None` is a time with no reading.
pub fn window_of(h: &VecDeque<Sample>, now: i64, span: i64, points: usize) -> Vec<Option<f32>> {
    let last = points.saturating_sub(1).max(1) as i64;
    (0..points as i64)
        .map(|k| value_at(h, now - span + span * k / last))
        .collect()
}

fn bus_level(kind: &str) -> Level {
    if kind == "alert" {
        Level::Crit
    } else {
        Level::Info
    }
}

/// A keeperd listing that is asked for when its sheet opens, never polled.
#[derive(Clone, Debug, Default)]
pub enum Listing<T> {
    #[default]
    Unasked,
    Asked,
    Got(T),
    Failed(String),
}

impl<T> Listing<T> {
    pub fn got(&self) -> Option<&T> {
        match self {
            Listing::Got(v) => Some(v),
            _ => None,
        }
    }

    /// What to say while there is nothing to list.
    pub fn status(&self) -> Option<(String, Level)> {
        match self {
            Listing::Unasked => Some(("not asked yet".into(), Level::Info)),
            Listing::Asked => Some(("asking keeperd…".into(), Level::Info)),
            Listing::Failed(why) => Some((format!("no list: {why}"), Level::Warn)),
            Listing::Got(_) => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Model {
    series: Vec<VecDeque<Sample>>,
    names: Vec<String>,
    keeper: Option<Seen<StatusReply>>,
    fleet: Option<Seen<Box<FleetStatusReply>>>,
    link: Link,
    agents: Vec<Agent>,
    leases: BTreeMap<String, String>,
    peers: Listing<PairListReply>,
    sealed: Listing<VaultListSealedReply>,
    events: VecDeque<Event>,
    /// When the 5h and 7d `usage.json` readings stop being true, if known.
    usage_resets: [Option<i64>; 2],
    /// The last vouched 5h and 7d values from `usage.json`.
    usage_json: [Option<u8>; 2],
    /// The last 5h and 7d values from growlightd's fleet-wide frame. The
    /// `USAGE_5H`/`USAGE_7D` metrics show the higher of the two sources.
    usage_frame: [Option<u8>; 2],
    bus_high: Option<u32>,
    next_id: u64,
    seen_id: u64,
    /// The read mark as it was when the notifications were last opened.
    listed: (u64, u32),
    seen_bus: u32,
    pub habits: Habits,
}

impl Default for Model {
    fn default() -> Self {
        Model::new()
    }
}

impl Model {
    pub fn new() -> Self {
        Model {
            series: vec![VecDeque::new(); REGISTRY.len()],
            names: Vec::new(),
            keeper: None,
            fleet: None,
            link: Link::Unknown,
            agents: Vec::new(),
            leases: BTreeMap::new(),
            peers: Listing::Unasked,
            sealed: Listing::Unasked,
            events: VecDeque::new(),
            usage_resets: [None; 2],
            usage_json: [None; 2],
            usage_frame: [None; 2],
            bus_high: None,
            next_id: 1,
            seen_id: 0,
            listed: (0, 0),
            seen_bus: 0,
            habits: Habits::default(),
        }
    }

    // ─── names ──────────────────────────────────────────────────────

    pub fn intern(&mut self, name: &str) -> NameId {
        let i = match self.names.iter().position(|n| n == name) {
            Some(i) => i,
            None => {
                self.names.push(name.to_string());
                self.names.len() - 1
            }
        };
        NameId(u16::try_from(i).unwrap_or(u16::MAX))
    }

    /// The id of a name already interned.
    pub fn known(&self, name: &str) -> Option<NameId> {
        let i = self.names.iter().position(|n| n == name)?;
        u16::try_from(i).ok().map(NameId)
    }

    pub fn name(&self, id: NameId) -> &str {
        self.names.get(id.0 as usize).map_or("?", String::as_str)
    }

    // ─── feeds ──────────────────────────────────────────────────────

    /// The keeperd `status` reply. Returns false if `reply` is not one.
    pub fn apply_status(&mut self, at: i64, reply: &Value) -> bool {
        let Ok(s) = StatusReply::deserialize(reply) else {
            return false;
        };
        // A locked daemon can't speak for the chain, so there is no reading.
        let split =
            (s.state == "unlocked").then(|| f32::from(u8::from(s.shared_key_divergence.is_some())));
        self.sample(DIVERGENCE, at, split);
        self.keeper = Some(Seen { at, value: s });
        true
    }

    /// The keeperd `pair_list` reply. Returns false if `reply` is not one.
    pub fn apply_peers(&mut self, reply: &Value) -> bool {
        let Ok(r) = PairListReply::deserialize(reply) else {
            return false;
        };
        for p in &r.peers {
            self.intern(&p.name);
        }
        for p in &r.pending {
            self.intern(&p.name);
        }
        self.peers = Listing::Got(r);
        true
    }

    /// The keeperd `vault_list_sealed` reply. Returns false if `reply` is not
    /// one.
    pub fn apply_sealed(&mut self, reply: &Value) -> bool {
        let Ok(r) = VaultListSealedReply::deserialize(reply) else {
            return false;
        };
        self.sealed = Listing::Got(r);
        true
    }

    /// `pair_list` was sent; what was listed before is no longer shown.
    pub fn ask_peers(&mut self) {
        self.peers = Listing::Asked;
    }

    /// `vault_list_sealed` was sent.
    pub fn ask_sealed(&mut self) {
        self.sealed = Listing::Asked;
    }

    pub fn peers_failed(&mut self, why: String) {
        self.peers = Listing::Failed(why);
    }

    pub fn sealed_failed(&mut self, why: String) {
        self.sealed = Listing::Failed(why);
    }

    pub fn peer_listing(&self) -> &Listing<PairListReply> {
        &self.peers
    }

    pub fn sealed_listing(&self) -> &Listing<VaultListSealedReply> {
        &self.sealed
    }

    /// One observation of the growlightd stream. Returns whether anything a
    /// view reads changed.
    pub fn apply_fleet(&mut self, at: i64, ev: &ClientEvent) -> bool {
        match ev {
            ClientEvent::Connected => std::mem::replace(&mut self.link, Link::Up) != Link::Up,
            ClientEvent::Disconnected | ClientEvent::Reconnecting { .. } | ClientEvent::GaveUp => {
                self.link_down(at)
            }
            ClientEvent::Undecodable(_) => false,
            ClientEvent::Event(e) => {
                let came_up = std::mem::replace(&mut self.link, Link::Up) != Link::Up;
                self.apply_event(at, e) || came_up
            }
        }
    }

    fn link_down(&mut self, at: i64) -> bool {
        if std::mem::replace(&mut self.link, Link::Down) == Link::Down {
            return false;
        }
        for id in [RUNNING, HELD, CTX_MAX, SPEND] {
            self.sample(id, at, None);
        }
        // Lease changes are deltas only: whatever happens while down is lost.
        self.leases.clear();
        for a in &mut self.agents {
            a.status = "unknown".into();
            a.running = false;
            a.ctx = None;
            push(&mut a.ctx_hist, at, None);
        }
        true
    }

    fn apply_event(&mut self, at: i64, e: &FleetEvent) -> bool {
        match e {
            FleetEvent::FleetStatus { status } => {
                self.apply_snapshot(at, status);
                true
            }
            FleetEvent::AgentDelta { agent, kind, text } => {
                let i = self.agent_index(agent);
                self.agents[i].activity = Some(Activity {
                    at,
                    kind: *kind,
                    text: text.clone(),
                });
                true
            }
            FleetEvent::BudgetChanged {
                agent: Some(agent),
                ctx_pct: Some(pct),
                ..
            } => {
                let i = self.agent_index(agent);
                self.agents[i].ctx = Some(*pct);
                push(&mut self.agents[i].ctx_hist, at, Some(f32::from(*pct)));
                self.sample_ctx_max(at);
                true
            }
            // The fleet-wide reading of the shared rate-limit pool. It always
            // describes both windows: a missing one has no vouched reading, so
            // it clears the frame's value (not `usage.json`'s).
            FleetEvent::BudgetChanged {
                agent: None,
                session_5h_pct,
                session_7d_pct,
                ..
            } => {
                let mut changed = false;
                for (slot, pct) in [(0, session_5h_pct), (1, session_7d_pct)] {
                    self.usage_frame[slot] = *pct;
                    changed |= self.sample_usage(slot, at);
                }
                changed
            }
            FleetEvent::BudgetChanged { .. } => false,
            FleetEvent::LeaseChanged { lease, holder, .. } => match holder {
                Some(h) => self.leases.insert(lease.clone(), h.clone()).as_ref() != Some(h),
                None => self.leases.remove(lease).is_some(),
            },
            FleetEvent::BusMessage {
                from,
                to,
                kind,
                body,
                number,
            } => {
                // A numbered frame already seen is a replay.
                if let Some(n) = number {
                    if self.bus_high.is_some_and(|high| *n <= high) {
                        return false;
                    }
                    self.bus_high = Some(*n);
                }
                let sender = from.trim_start_matches('@');
                let subject = self
                    .agents
                    .iter()
                    .find(|a| self.name(a.name) == sender)
                    .map(|a| Subject::Agent(a.name));
                let source = if subject.is_some() {
                    Source::Fleet
                } else {
                    Source::Growlightd
                };
                self.push_event(Event {
                    id: 0,
                    at,
                    source,
                    level: bus_level(kind),
                    title: format!("{from} → {to}: {kind}"),
                    body: body.clone(),
                    subject,
                    number: *number,
                });
                true
            }
            // The stage front shows no baton.
            FleetEvent::Baton { .. } => false,
        }
    }

    fn agent_index(&mut self, name: &str) -> usize {
        let id = self.intern(name);
        match self.agents.iter().position(|a| a.name == id) {
            Some(i) => i,
            None => {
                self.agents.push(Agent::new(id));
                self.agents.len() - 1
            }
        }
    }

    fn apply_snapshot(&mut self, at: i64, status: &FleetStatusReply) {
        let mut listed = Vec::with_capacity(status.agents.len());
        for s in &status.agents {
            let i = self.agent_index(&s.id);
            let a = &mut self.agents[i];
            // A new session has no gauge until it reports one. (The claude
            // gauge arrives as a turn ends, so a stopped agent keeps it.)
            if s.running && !a.running && !a.status.is_empty() {
                a.ctx = None;
                push(&mut a.ctx_hist, at, None);
            }
            a.status = s.status.clone();
            a.running = s.running;
            a.backend = s.backend.clone();
            a.model = s.model.clone();
            a.spend = s.spend;
            a.profile = s.profile.clone();
            listed.push(a.name);
        }
        self.agents.retain(|a| listed.contains(&a.name));
        for h in &status.held {
            self.intern(&h.part);
        }
        let running = status.agents.iter().filter(|a| a.running).count();
        self.sample(RUNNING, at, Some(running as f32));
        // A human-only hold is the owner's standing choice, not news: left out
        // of the metric, a garden that keeps a few never reads critical.
        let held = status.held.iter().filter(|h| !human_only(h)).count();
        self.sample(HELD, at, Some(held as f32));
        let spend = status
            .agents
            .iter()
            .filter_map(|a| a.spend.map(|s| s.micro_usd))
            .reduce(|a, b| a.saturating_add(b));
        self.sample(SPEND, at, spend.map(|m| (m as f64 / 1_000_000.0) as f32));
        self.sample_ctx_max(at);
        self.fleet = Some(Seen {
            at,
            value: Box::new(status.clone()),
        });
    }

    fn sample_ctx_max(&mut self, at: i64) {
        let max = self.agents.iter().filter_map(|a| a.ctx).max();
        self.sample(CTX_MAX, at, max.map(f32::from));
    }

    /// A `usage.json` reading, judged as of `now`.
    pub fn apply_usage(&mut self, now: i64, usage: &UsageSnapshot) -> bool {
        let windows = [
            (0, &usage.rate_limits.five_hour),
            (1, &usage.rate_limits.seven_day),
        ];
        let mut changed = false;
        for (slot, w) in windows {
            self.usage_resets[slot] = w.resets_at;
            self.usage_json[slot] = w.vouchable_pct_at(now);
            changed |= self.sample_usage(slot, now);
        }
        changed
    }

    /// Drop the `usage.json` readings of windows that have reset by `now`. A
    /// value from growlightd's frame stays until the next frame replaces it.
    pub fn expire(&mut self, now: i64) -> bool {
        let mut changed = false;
        for slot in 0..2 {
            if let Some(reset) = self.usage_resets[slot]
                && reset <= now
            {
                self.usage_json[slot] = None;
                changed |= self.sample_usage(slot, reset);
            }
        }
        changed
    }

    /// Sample window `slot`'s metric as the higher of its two sources.
    fn sample_usage(&mut self, slot: usize, at: i64) -> bool {
        let id = [USAGE_5H, USAGE_7D][slot];
        let v = self.usage_json[slot].max(self.usage_frame[slot]);
        self.sample(id, at, v.map(f32::from))
    }

    fn sample(&mut self, id: &str, at: i64, v: Option<f32>) -> bool {
        metric_index(id).is_some_and(|i| push(&mut self.series[i], at, v))
    }

    // ─── what the feeds said ────────────────────────────────────────

    pub fn keeper(&self) -> Option<&StatusReply> {
        self.keeper.as_ref().map(|s| &s.value)
    }
    pub fn fleet(&self) -> Option<&FleetStatusReply> {
        self.fleet.as_ref().map(|s| &*s.value)
    }
    pub fn link(&self) -> Link {
        self.link
    }
    pub fn agents(&self) -> &[Agent] {
        &self.agents
    }
    pub fn agent(&self, id: NameId) -> Option<&Agent> {
        self.agents.iter().find(|a| a.name == id)
    }
    /// Lease key → holder, as seen since the stream connected.
    pub fn leases(&self) -> &BTreeMap<String, String> {
        &self.leases
    }
    /// The ring as last listed; empty until it has been.
    pub fn peers(&self) -> &[PairPeer] {
        self.peers.got().map_or(&[], |r| &r.peers)
    }
    /// `None` until keeperd has answered.
    pub fn locked(&self) -> Option<bool> {
        self.keeper().map(|k| k.state != "unlocked")
    }
    /// When the reply behind a source's card arrived, for its "as of" age.
    pub fn as_of(&self, s: Source) -> Option<i64> {
        match s {
            Source::Keeperd => self.keeper.as_ref().map(|k| k.at),
            Source::Growlightd | Source::Fleet => self.fleet.as_ref().map(|f| f.at),
            _ => None,
        }
    }

    // ─── metrics ────────────────────────────────────────────────────

    /// A metric's definition with the thresholds the fleet policy sets.
    pub fn def(&self, i: usize) -> MetricDef {
        let mut d = REGISTRY[i];
        let Some(p) = self.fleet().map(|f| f.policy) else {
            return d;
        };
        match d.id {
            CTX_MAX => {
                d.warn = Some(f32::from(p.ctx_roll_pct));
                d.crit = Some(f32::from(p.ctx_handoff_pct));
            }
            USAGE_5H | USAGE_7D => {
                let halt = f32::from(if d.id == USAGE_5H {
                    p.session_5h_halt_pct
                } else {
                    p.session_7d_halt_pct
                });
                d.crit = Some(halt);
                d.warn = d.warn.map(|w| w.min(halt));
            }
            _ => {}
        }
        d
    }

    pub fn val(&self, i: usize) -> Option<f32> {
        self.series[i].back().and_then(|s| s.v)
    }

    pub fn series(&self, i: usize) -> &VecDeque<Sample> {
        &self.series[i]
    }

    /// Sparkline and chart data: the last `span` seconds at `points` times.
    pub fn hist(&self, i: usize, now: i64, span: i64, points: usize) -> Vec<Option<f32>> {
        window_of(&self.series[i], now, span, points)
    }

    pub fn level(&self, i: usize) -> Level {
        self.val(i)
            .map_or(Level::Ok, |v| level_for(&self.def(i), v))
    }

    pub fn text(&self, i: usize) -> String {
        self.val(i)
            .map_or_else(|| NO_READING.into(), |v| fmt_value(REGISTRY[i].unit, v))
    }

    pub fn full(&self, i: usize) -> String {
        self.val(i)
            .map_or_else(|| NO_READING.into(), |v| fmt_full(REGISTRY[i].unit, v))
    }

    fn text_of(&self, id: &str) -> String {
        metric_index(id).map_or_else(|| NO_READING.into(), |i| self.text(i))
    }

    /// Percent change against the value ten minutes before `now`.
    pub fn delta_pct(&self, i: usize, now: i64) -> f32 {
        let (Some(v), Some(then)) = (self.val(i), value_at(&self.series[i], now - TREND_SECS))
        else {
            return 0.0;
        };
        if then.abs() < 0.01 {
            if v.abs() < 0.01 {
                0.0
            } else {
                100.0 * v.signum()
            }
        } else {
            100.0 * (v - then) / then.abs()
        }
    }

    pub fn trend(&self, i: usize, now: i64) -> Trend {
        let d = self.delta_pct(i, now);
        if d > 3.0 {
            Trend::Up
        } else if d < -3.0 {
            Trend::Down
        } else {
            Trend::Flat
        }
    }

    /// Whether the trend is good (`Ok`), bad (`Warn`) or neutral (`Info`).
    pub fn trend_level(&self, i: usize, now: i64) -> Level {
        match (REGISTRY[i].better, self.trend(i, now)) {
            (Better::Lower, Trend::Up) | (Better::Higher, Trend::Down) => Level::Warn,
            (Better::Lower, Trend::Down) | (Better::Higher, Trend::Up) => Level::Ok,
            _ => Level::Info,
        }
    }

    // ─── sources ────────────────────────────────────────────────────

    pub fn health(&self, s: Source) -> Level {
        let mut l = metrics_of(s)
            .into_iter()
            .map(|i| self.level(i))
            .max()
            .unwrap_or(Level::Ok);
        let down = self.link == Link::Down;
        match s {
            Source::Keeperd if self.locked() == Some(true) => l = Level::Crit,
            Source::Growlightd => {
                if down || self.fleet().is_some_and(|f| f.paused) {
                    l = l.max(Level::Warn);
                } else if self.fleet().is_some_and(|f| !f.fleet_enabled) {
                    l = l.max(Level::Info);
                }
            }
            Source::Fleet => {
                let stuck = self
                    .agents
                    .iter()
                    .any(|a| matches!(a.state(), AgentState::Failed | AgentState::Waiting));
                if down || stuck {
                    l = l.max(Level::Warn);
                }
            }
            _ => {}
        }
        l
    }

    fn fleet_word(f: &FleetStatusReply) -> &'static str {
        if !f.fleet_enabled {
            "disarmed"
        } else if f.paused {
            "paused"
        } else {
            "armed"
        }
    }

    /// One-line status for cards.
    pub fn summary(&self, s: Source) -> String {
        match s {
            Source::Keeperd => match self.keeper() {
                None => "no status yet".into(),
                Some(k) if k.state != "unlocked" => "LOCKED · garden read-only".into(),
                Some(k) => match &k.tip {
                    Some(tip) => format!("unlocked · tip {}", short_hash(tip)),
                    None => "unlocked · no commits".into(),
                },
            },
            Source::Growlightd => match self.fleet() {
                _ if self.link == Link::Down => "growlightd unreachable".into(),
                None => "no status yet".into(),
                Some(f) => {
                    let mut out = format!(
                        "{} · {}/{} running",
                        Self::fleet_word(f),
                        self.text_of(RUNNING),
                        f.policy.max_concurrent_agents
                    );
                    if !f.held.is_empty() {
                        out.push_str(&format!(" · {} held", f.held.len()));
                    }
                    out
                }
            },
            Source::Fleet => {
                if self.agents.is_empty() {
                    return "no agents".into();
                }
                let dots: Vec<String> = self
                    .agents
                    .iter()
                    .map(|a| format!("{}{}", self.name(a.name), a.state().dot()))
                    .collect();
                format!("{} · ctx {}", dots.join(" "), self.text_of(CTX_MAX))
            }
            Source::Usage => format!(
                "5h {} · 7d {}",
                self.text_of(USAGE_5H),
                self.text_of(USAGE_7D)
            ),
            Source::Net => match self.peers.got() {
                Some(r) if r.pending.is_empty() => format!("{} paired", r.peers.len()),
                Some(r) => format!("{} paired · {} pending", r.peers.len(), r.pending.len()),
                None => self.peers.status().map_or_else(String::new, |s| s.0),
            },
            Source::Vault => match self.sealed.got() {
                Some(r) => {
                    let s = |n: usize| if n == 1 { "" } else { "s" };
                    let (g, f) = (r.globs.len(), r.matching_files.len());
                    format!("{g} sealed glob{} · {f} file{}", s(g), s(f))
                }
                None => self.sealed.status().map_or_else(String::new, |s| s.0),
            },
            Source::Build | Source::Device => String::new(),
        }
    }

    /// A short value for a rail pill.
    pub fn pill(&self, s: Source) -> String {
        match s {
            Source::Keeperd => match self.locked() {
                Some(true) => "LOCKED".into(),
                Some(false) => "unlocked".into(),
                None => NO_READING.into(),
            },
            Source::Growlightd => match self.fleet() {
                _ if self.link == Link::Down => "down".into(),
                None => NO_READING.into(),
                Some(f) if f.fleet_enabled && !f.paused => format!(
                    "{}/{} run",
                    self.text_of(RUNNING),
                    f.policy.max_concurrent_agents
                ),
                Some(f) => Self::fleet_word(f).into(),
            },
            Source::Fleet => format!("ctx {}", self.text_of(CTX_MAX)),
            Source::Usage => format!("5h {}", self.text_of(USAGE_5H)),
            Source::Net | Source::Vault | Source::Build | Source::Device => NO_READING.into(),
        }
    }

    /// Labelled rows for a source's sheet.
    pub fn facts(&self, s: Source) -> Vec<(&'static str, String, Level)> {
        let ok = Level::Ok;
        let mut v = Vec::new();
        match s {
            Source::Keeperd => {
                let Some(k) = self.keeper() else {
                    return v;
                };
                let locked = k.state != "unlocked";
                v.push((
                    "state",
                    k.state.clone(),
                    if locked { Level::Crit } else { ok },
                ));
                if let Some(tip) = &k.tip {
                    v.push(("tip", short_hash(tip).into(), ok));
                }
                v.push(("garden", k.garden_root.clone(), ok));
                v.push(("protocol", format!("v{}", k.protocol_version), ok));
                let relock = match (k.relock_enabled, k.relock_pending) {
                    (_, true) => "armed",
                    (true, false) => "allowed",
                    (false, false) => "off",
                };
                v.push(("relock", relock.into(), ok));
                if let Some(msg) = &k.shared_key_divergence {
                    v.push(("key split", msg.clone(), Level::Crit));
                }
            }
            Source::Growlightd => {
                let Some(f) = self.fleet() else {
                    return v;
                };
                let paused = if f.paused { Level::Warn } else { ok };
                v.push(("state", Self::fleet_word(f).into(), paused));
                let p = f.policy;
                v.push((
                    "policy",
                    format!(
                        "max {} · roll {}% · handoff {}%",
                        p.max_concurrent_agents, p.ctx_roll_pct, p.ctx_handoff_pct
                    ),
                    ok,
                ));
                for h in &f.held {
                    v.push(("held", format!("{}: {}", h.part, h.reason), Level::Warn));
                }
                for (lease, holder) in &self.leases {
                    v.push(("lease", format!("{lease} → {holder}"), ok));
                }
            }
            Source::Fleet => {
                let running = self.agents.iter().filter(|a| a.running).count();
                v.push((
                    "members",
                    format!("{} ({running} running)", self.agents.len()),
                    ok,
                ));
                let mut backends: BTreeMap<&str, usize> = BTreeMap::new();
                for a in self.agents.iter().filter(|a| !a.backend.is_empty()) {
                    *backends.entry(&a.backend).or_insert(0) += 1;
                }
                if !backends.is_empty() {
                    let list: Vec<String> =
                        backends.iter().map(|(b, n)| format!("{b} ×{n}")).collect();
                    v.push(("backends", list.join(" · "), ok));
                }
            }
            Source::Usage => {
                for (label, id) in [("5h window", USAGE_5H), ("7d window", USAGE_7D)] {
                    let Some(i) = metric_index(id) else { continue };
                    let value = match self.val(i) {
                        Some(_) => self.text(i),
                        None => "no reading".into(),
                    };
                    v.push((label, value, self.level(i)));
                }
            }
            // Listed on request; their sheets show the rows.
            Source::Net | Source::Vault | Source::Build | Source::Device => {}
        }
        v
    }

    /// How loudly a subject should call for attention (watch-list sort).
    pub fn attention(&self, s: Subject, now: i64) -> f32 {
        match s {
            Subject::Metric(i) => self.level(i).weight() + self.delta_pct(i, now).abs().min(50.0),
            Subject::Source(src) => self.health(src).weight(),
            Subject::Agent(id) => self.agent(id).map_or(0.0, |a| match a.state() {
                AgentState::Failed => 50.0,
                AgentState::Waiting => 30.0,
                AgentState::Running => 10.0 + f32::from(a.ctx.unwrap_or(0)) / 10.0,
                AgentState::Idle => 0.0,
            }),
            Subject::Held(_) => 40.0,
            Subject::Holds => 0.0,
            Subject::Event(id) => self.event(id).map_or(0.0, |e| e.level.weight() * 0.5),
            Subject::Notifs => 0.0,
            Subject::Overview | Subject::Peer(_) => 0.0,
        }
    }

    /// The subjects that call for the human, loudest first: everything whose
    /// [`Model::attention`] reaches [`ALERT`] for a reason that can be named.
    /// A value that only moved is not one, and a system is listed only when
    /// nothing under it already explains its state. The human-only holds
    /// come last, as one [`Subject::Holds`] row.
    pub fn needs_you(&self, now: i64) -> Vec<(Subject, Why)> {
        let mut out: Vec<(Subject, Why)> = Vec::new();
        for h in self.fleet().iter().flat_map(|f| &f.held) {
            if let Some(id) = self.held_id(h)
                && !human_only(h)
            {
                out.push((Subject::Held(id), Why::Held));
            }
        }
        let held_listed = !out.is_empty();
        for a in &self.agents {
            let why = match a.state() {
                AgentState::Failed => Why::Failed,
                AgentState::Waiting => Why::Waiting,
                AgentState::Running | AgentState::Idle => continue,
            };
            out.push((Subject::Agent(a.name), why));
        }
        for (i, d) in REGISTRY.iter().enumerate() {
            let level = self.level(i);
            if level >= Level::Warn && !(held_listed && d.id == HELD) {
                out.push((Subject::Metric(i), Why::Alert(level)));
            }
        }
        for src in Source::ALL.into_iter().filter(|s| s.fed()) {
            let level = self.health(src);
            let explained = out.iter().any(|(s, _)| self.source_of(*s) == Some(src));
            if level >= Level::Warn && !explained {
                out.push((Subject::Source(src), Why::Alert(level)));
            }
        }
        let mut ranked: Vec<(f32, Subject, Why)> = out
            .into_iter()
            .map(|(s, w)| (self.attention(s, now), s, w))
            .filter(|(a, _, _)| *a >= ALERT)
            .collect();
        ranked.sort_by(|a, b| b.0.total_cmp(&a.0));
        let mut needs: Vec<(Subject, Why)> = ranked.into_iter().map(|(_, s, w)| (s, w)).collect();
        if !self.human_only_holds().is_empty() {
            needs.push((Subject::Holds, Why::Held));
        }
        needs
    }

    /// The human-only holds, in the order growlightd lists them.
    pub fn human_only_holds(&self) -> Vec<(NameId, &HeldPartSummary)> {
        self.fleet()
            .iter()
            .flat_map(|f| &f.held)
            .filter(|h| human_only(h))
            .filter_map(|h| Some((self.held_id(h)?, h)))
            .collect()
    }

    /// What the [`Subject::Holds`] row says beside its title.
    pub fn holds_brief(&self) -> String {
        match self.human_only_holds().len() {
            1 => "1 part".into(),
            n => format!("{n} parts"),
        }
    }

    /// The name a held part was interned under by the last fleet status.
    fn held_id(&self, h: &HeldPartSummary) -> Option<NameId> {
        let i = self.names.iter().position(|n| *n == h.part)?;
        Some(NameId(u16::try_from(i).ok()?))
    }

    // ─── subjects ───────────────────────────────────────────────────

    pub fn title(&self, s: Subject) -> String {
        match s {
            Subject::Overview => "overview".into(),
            Subject::Source(Source::Net) => "peers".into(),
            Subject::Source(src) => src.name().into(),
            Subject::Metric(i) => REGISTRY[i].label.into(),
            Subject::Agent(id) => format!("agent {}", self.name(id)),
            Subject::Peer(id) | Subject::Held(id) => self.name(id).into(),
            Subject::Holds => "human-only holds".into(),
            Subject::Event(id) => self
                .event(id)
                .map_or_else(|| "event".into(), |e| e.title.clone()),
            Subject::Notifs => "notifications".into(),
        }
    }

    pub fn source_of(&self, s: Subject) -> Option<Source> {
        match s {
            Subject::Overview | Subject::Notifs => None,
            Subject::Source(src) => Some(src),
            Subject::Metric(i) => Some(REGISTRY[i].source),
            Subject::Agent(_) => Some(Source::Fleet),
            Subject::Peer(_) => Some(Source::Net),
            Subject::Held(_) | Subject::Holds => Some(Source::Growlightd),
            Subject::Event(id) => self.event(id).map(|e| e.source),
        }
    }

    /// "softfig › fleet › max ctx"
    pub fn crumb(&self, s: Subject) -> String {
        match (s, self.source_of(s)) {
            (Subject::Overview, _) => "softfig".into(),
            (Subject::Source(src), _) => format!("softfig › {}", src.name()),
            (_, Some(src)) => format!("softfig › {} › {}", src.name(), self.title(s)),
            (_, None) => format!("softfig › {}", self.title(s)),
        }
    }

    /// The stable string a subject persists as. Events don't outlive a run.
    pub fn key(&self, s: Subject) -> Option<String> {
        Some(match s {
            Subject::Overview => "overview".into(),
            Subject::Source(src) => format!("source:{}", src.name()),
            Subject::Metric(i) => format!("metric:{}", REGISTRY[i].id),
            Subject::Agent(id) => format!("agent:{}", self.name(id)),
            Subject::Peer(id) => format!("peer:{}", self.name(id)),
            Subject::Held(id) => format!("held:{}", self.name(id)),
            Subject::Holds => "holds".into(),
            Subject::Event(_) | Subject::Notifs => return None,
        })
    }

    /// The subject behind a [`Model::key`]; `None` for one this build no
    /// longer knows.
    pub fn subject_for(&mut self, key: &str) -> Option<Subject> {
        match key {
            "overview" => return Some(Subject::Overview),
            "holds" => return Some(Subject::Holds),
            _ => {}
        }
        let (kind, rest) = key.split_once(':')?;
        match kind {
            "source" => Source::from_name(rest).map(Subject::Source),
            "metric" => metric_index(rest).map(Subject::Metric),
            "agent" => Some(Subject::Agent(self.intern(rest))),
            "peer" => Some(Subject::Peer(self.intern(rest))),
            "held" => Some(Subject::Held(self.intern(rest))),
            _ => None,
        }
    }

    // ─── events and notifications ───────────────────────────────────

    /// Record an event (a bus message, or an action's reply). `e.id` is
    /// assigned here.
    pub fn push_event(&mut self, mut e: Event) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        e.id = id;
        self.events.push_back(e);
        if self.events.len() > EVENTS_CAP {
            self.events.pop_front();
        }
        id
    }

    pub fn event(&self, id: u64) -> Option<&Event> {
        self.events.iter().find(|e| e.id == id)
    }

    /// The newest `n` events, of one source or of all.
    pub fn events_of(&self, source: Option<Source>, n: usize) -> Vec<&Event> {
        self.events
            .iter()
            .rev()
            .filter(|e| source.is_none_or(|s| e.source == s))
            .take(n)
            .collect()
    }

    /// keeperd refused, or could not answer, a status request.
    pub fn status_failed(&mut self, at: i64, message: &str) {
        self.push_event(Event {
            id: 0,
            at,
            source: Source::Keeperd,
            level: Level::Warn,
            title: "status failed".into(),
            body: message.into(),
            subject: Some(Subject::Source(Source::Keeperd)),
            number: None,
        });
    }

    /// Notifications, newest first.
    pub fn notifs(&self) -> Vec<&Event> {
        self.events.iter().rev().filter(|e| e.notable()).collect()
    }

    fn is_unread(&self, e: &Event) -> bool {
        e.notable() && e.after((self.seen_id, self.seen_bus))
    }

    /// Whether `e` was unread when the notifications were last opened, or has
    /// arrived since.
    pub fn is_new(&self, e: &Event) -> bool {
        e.after(self.listed)
    }

    /// The notifications were opened: all are read, and what was not stays
    /// marked in the list.
    pub fn open_notifs(&mut self) {
        self.listed = (self.seen_id, self.seen_bus);
        self.mark_read();
    }

    pub fn unread(&self) -> usize {
        self.events.iter().filter(|e| self.is_unread(e)).count()
    }

    pub fn unread_max_level(&self) -> Level {
        self.events
            .iter()
            .filter(|e| self.is_unread(e))
            .map(|e| e.level)
            .max()
            .unwrap_or(Level::Ok)
    }

    pub fn mark_read(&mut self) {
        self.seen_id = self.next_id - 1;
        self.seen_bus = self.seen_bus.max(self.bus_high.unwrap_or(0));
    }

    /// The highest bus number marked read: the seen mark that survives a
    /// restart.
    pub fn seen_bus(&self) -> u32 {
        self.seen_bus
    }

    pub fn set_seen_bus(&mut self, n: u32) {
        self.seen_bus = n;
    }
}

fn short_hash(h: &str) -> &str {
    h.get(..7).unwrap_or(h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stage::registry::Feed;
    use serde_json::json;
    use softfig_client::usage::{RateLimits, RateWindow};
    use softfig_protocol_growlightd::BatonReply;
    use std::time::Duration;

    fn at(id: &str) -> usize {
        metric_index(id).unwrap()
    }

    fn status(state: &str, divergence: Option<&str>) -> Value {
        json!({
            "state": state,
            "tip": "0123456789abcdef",
            "garden_root": "/g",
            "protocol_version": 1,
            "shared_key_divergence": divergence,
        })
    }

    fn snapshot(enabled: bool, paused: bool, running: bool, held: usize) -> ClientEvent {
        let held: Vec<Value> = (0..held)
            .map(|i| json!({"queue": "default", "part": format!("task-{i}"), "reason": "no"}))
            .collect();
        let reply: FleetStatusReply = serde_json::from_value(json!({
            "state": "ready",
            "garden_root": "/g",
            "protocol_version": 1,
            "fleet_enabled": enabled,
            "paused": paused,
            "policy": {
                "max_concurrent_agents": 2, "ctx_roll_pct": 50, "ctx_handoff_pct": 60,
                "session_5h_halt_pct": 85, "session_7d_halt_pct": 70
            },
            "agents": [
                {"id": "a", "status": if running { "running" } else { "exited" },
                 "running": running},
                {"id": "d", "status": "idle", "backend": "opencode",
                 "spend": {"micro_usd": 140_000, "steps": 3}},
            ],
            "held": held,
        }))
        .unwrap();
        ClientEvent::Event(FleetEvent::FleetStatus {
            status: Box::new(reply),
        })
    }

    /// A fleet status with agent `a` at `status` and these `(part, reason)`
    /// holds.
    fn holding(status: &str, held: &[(String, &str)]) -> ClientEvent {
        let held: Vec<Value> = held
            .iter()
            .map(|(part, reason)| json!({"queue": "default", "part": part, "reason": reason}))
            .collect();
        let reply: FleetStatusReply = serde_json::from_value(json!({
            "state": "ready",
            "garden_root": "/g",
            "protocol_version": 1,
            "fleet_enabled": true,
            "paused": false,
            "policy": {
                "max_concurrent_agents": 2, "ctx_roll_pct": 50, "ctx_handoff_pct": 60,
                "session_5h_halt_pct": 85, "session_7d_halt_pct": 70
            },
            "agents": [{"id": "a", "status": status, "running": false}],
            "held": held,
        }))
        .unwrap();
        ClientEvent::Event(FleetEvent::FleetStatus {
            status: Box::new(reply),
        })
    }

    #[test]
    fn human_only_holds_take_one_row_after_everything_else() {
        let mut m = Model::new();
        let held: Vec<_> = (0..25)
            .map(|i| (format!("task-{i}"), "human-only (fleet = false)"))
            .collect();
        m.apply_fleet(1, &holding("crashed (exit 1)", &held));
        let a = Subject::Agent(m.intern("a"));
        assert_eq!(
            m.needs_you(1),
            vec![(a, Why::Failed), (Subject::Holds, Why::Held)]
        );
        assert_eq!(m.human_only_holds().len(), 25);
        assert_eq!(m.holds_brief(), "25 parts");
        // Left out of the metric, so a standing choice never reads critical.
        assert_eq!(m.val(at(HELD)), Some(0.0));
        assert_eq!(m.level(at(HELD)), Level::Ok);
    }

    #[test]
    fn a_hold_for_another_reason_keeps_its_own_row() {
        let mut m = Model::new();
        let held = [
            ("task-1".to_string(), "human-only (> Fleet: no)"),
            ("task-2".to_string(), "outside the schedule window"),
        ];
        m.apply_fleet(1, &holding("idle", &held));
        let other = Subject::Held(m.intern("task-2"));
        assert_eq!(
            m.needs_you(1),
            vec![(other, Why::Held), (Subject::Holds, Why::Held)]
        );
        assert_eq!(m.human_only_holds().len(), 1);
        assert_eq!(m.holds_brief(), "1 part");
        assert_eq!(m.val(at(HELD)), Some(1.0));
        assert_eq!(m.level(at(HELD)), Level::Warn);
        // With no human-only hold left, the row goes.
        m.apply_fleet(2, &holding("idle", &held[1..]));
        assert_eq!(m.needs_you(2), vec![(other, Why::Held)]);
    }

    fn ctx(agent: &str, pct: u8) -> ClientEvent {
        ClientEvent::Event(FleetEvent::BudgetChanged {
            agent: Some(agent.into()),
            ctx_pct: Some(pct),
            session_5h_pct: None,
            session_7d_pct: None,
        })
    }

    fn pool(five: Option<u8>, seven: Option<u8>) -> ClientEvent {
        ClientEvent::Event(FleetEvent::BudgetChanged {
            agent: None,
            ctx_pct: None,
            session_5h_pct: five,
            session_7d_pct: seven,
        })
    }

    fn lease(key: &str, holder: Option<&str>) -> ClientEvent {
        ClientEvent::Event(FleetEvent::LeaseChanged {
            lease: key.into(),
            holder: holder.map(str::to_string),
            state: if holder.is_some() {
                "granted".into()
            } else {
                "released".into()
            },
        })
    }

    fn bus(number: u32, from: &str, kind: &str) -> ClientEvent {
        ClientEvent::Event(FleetEvent::bus_message_numbered(
            number, from, "@human", kind, "body",
        ))
    }

    fn usage(five: Option<u8>, resets_at: i64) -> UsageSnapshot {
        UsageSnapshot {
            rate_limits: RateLimits {
                five_hour: RateWindow {
                    used_percentage: five,
                    resets_at: Some(resets_at),
                    status: Some("allowed".into()),
                },
                seven_day: RateWindow {
                    used_percentage: Some(40),
                    resets_at: None,
                    status: None,
                },
            },
            ts: 0.0,
            ..UsageSnapshot::default()
        }
    }

    #[test]
    fn open_counts_are_capped_and_a_new_one_still_gets_in() {
        let mut m = Model::new();
        for i in 0..HABITS_CAP {
            let s = Subject::Agent(m.intern(&format!("a{i}")));
            m.habits.opened(s);
            m.habits.opened(s);
        }
        let late = Subject::Agent(m.intern("late"));
        m.habits.opened(late);
        assert_eq!(m.habits.opens.len(), HABITS_CAP);
        assert_eq!(m.habits.opens.get(&late), Some(&1));
        m.habits.opened(Subject::Event(1));
        assert_eq!(m.habits.opens.len(), HABITS_CAP);
    }

    #[test]
    fn every_registered_metric_is_filled_by_its_feed() {
        for feed in [
            Feed::Status,
            Feed::FleetStatus,
            Feed::AgentBudget,
            Feed::Usage,
        ] {
            let mut m = Model::new();
            match feed {
                Feed::Status => {
                    m.apply_status(1, &status("unlocked", None));
                }
                Feed::FleetStatus => {
                    m.apply_fleet(1, &snapshot(true, false, true, 0));
                }
                Feed::AgentBudget => {
                    m.apply_fleet(1, &ctx("a", 12));
                }
                Feed::Usage => {
                    m.apply_usage(1, &usage(Some(10), 100));
                }
            }
            for (i, d) in REGISTRY.iter().enumerate() {
                if d.feed == feed {
                    assert!(m.val(i).is_some(), "{} not filled by {feed:?}", d.id);
                }
            }
        }
    }

    #[test]
    fn status_replies_drive_the_keeperd_card() {
        let mut m = Model::new();
        assert_eq!(m.summary(Source::Keeperd), "no status yet");
        assert_eq!(m.pill(Source::Keeperd), NO_READING);
        assert!(!m.apply_status(1, &json!({"nope": true})));

        assert!(m.apply_status(1, &status("unlocked", None)));
        assert_eq!(m.val(at(DIVERGENCE)), Some(0.0));
        assert_eq!(m.health(Source::Keeperd), Level::Ok);
        assert_eq!(m.summary(Source::Keeperd), "unlocked · tip 0123456");
        assert_eq!(m.as_of(Source::Keeperd), Some(1));

        m.apply_status(2, &status("unlocked", Some("chain keyed twice")));
        assert_eq!(m.level(at(DIVERGENCE)), Level::Crit);
        assert!(
            m.facts(Source::Keeperd)
                .iter()
                .any(|(k, v, l)| *k == "key split"
                    && v == "chain keyed twice"
                    && *l == Level::Crit)
        );

        m.apply_status(3, &status("locked", None));
        assert_eq!(m.val(at(DIVERGENCE)), None, "locked: no reading");
        assert_eq!(m.health(Source::Keeperd), Level::Crit);
        assert_eq!(m.pill(Source::Keeperd), "LOCKED");
    }

    #[test]
    fn fleet_snapshots_fill_growlightd_and_fleet() {
        let mut m = Model::new();
        m.apply_fleet(1, &ClientEvent::Connected);
        assert!(m.apply_fleet(2, &snapshot(true, false, true, 1)));
        assert_eq!(m.val(at(RUNNING)), Some(1.0));
        assert_eq!(m.val(at(HELD)), Some(1.0));
        assert_eq!(m.level(at(HELD)), Level::Warn);
        assert_eq!(m.text(at(SPEND)), "$0.14");
        assert_eq!(m.val(at(CTX_MAX)), None, "no gauge yet");
        assert_eq!(m.health(Source::Growlightd), Level::Warn);
        assert_eq!(
            m.summary(Source::Growlightd),
            "armed · 1/2 running · 1 held"
        );
        assert_eq!(m.pill(Source::Growlightd), "1/2 run");

        m.apply_fleet(3, &snapshot(false, false, false, 0));
        assert_eq!(m.health(Source::Growlightd), Level::Info);
        assert_eq!(m.pill(Source::Growlightd), "disarmed");
        m.apply_fleet(4, &snapshot(true, true, false, 0));
        assert_eq!(m.health(Source::Growlightd), Level::Warn);
        assert_eq!(m.pill(Source::Growlightd), "paused");
    }

    #[test]
    fn context_gauges_follow_the_policy_and_the_session() {
        let mut m = Model::new();
        m.apply_fleet(1, &snapshot(true, false, true, 0));
        m.apply_fleet(2, &ctx("a", 49));
        assert_eq!(m.level(at(CTX_MAX)), Level::Ok);
        m.apply_fleet(3, &ctx("a", 55));
        assert_eq!(m.level(at(CTX_MAX)), Level::Warn);
        m.apply_fleet(4, &ctx("a", 61));
        assert_eq!(m.level(at(CTX_MAX)), Level::Crit);
        assert_eq!(m.def(at(CTX_MAX)).warn, Some(50.0));
        assert_eq!(m.pill(Source::Fleet), "ctx 61%");
        // The gauge arrives as the session ends, so it outlives the exit...
        m.apply_fleet(5, &snapshot(true, false, false, 0));
        assert_eq!(m.val(at(CTX_MAX)), Some(61.0));
        // ...until the next session starts with nothing reported yet.
        m.apply_fleet(6, &snapshot(true, false, true, 0));
        assert_eq!(m.val(at(CTX_MAX)), None);
    }

    #[test]
    fn usage_is_shown_only_while_it_can_be_vouched_for() {
        let mut m = Model::new();
        m.apply_usage(10, &usage(Some(80), 100));
        assert_eq!(m.val(at(USAGE_5H)), Some(80.0));
        assert_eq!(m.level(at(USAGE_5H)), Level::Warn);
        assert!(!m.expire(99));
        assert!(m.expire(100));
        assert_eq!(m.text(at(USAGE_5H)), NO_READING);
        assert_eq!(m.val(at(USAGE_7D)), Some(40.0));

        // Already reset when read, and a reading with no percentage.
        m.apply_usage(200, &usage(Some(80), 100));
        assert_eq!(m.val(at(USAGE_5H)), None);
        m.apply_usage(201, &usage(None, 900));
        assert_eq!(m.val(at(USAGE_5H)), None);
        assert_eq!(m.summary(Source::Usage), "5h — · 7d 40%");

        // A fleet-wide frame. Its absent 7d clears only the frame's value, so
        // usage.json's 7d still shows.
        assert!(m.apply_fleet(202, &pool(Some(12), None)));
        assert_eq!(m.val(at(USAGE_5H)), Some(12.0));
        assert_eq!(m.val(at(USAGE_7D)), Some(40.0));
        assert!(
            !m.expire(10_000),
            "a usage.json reset leaves the frame's value"
        );

        // The policy's halt points are where usage turns critical.
        m.apply_fleet(203, &snapshot(true, false, true, 0));
        m.apply_fleet(204, &pool(Some(85), Some(70)));
        assert_eq!(m.level(at(USAGE_5H)), Level::Crit);
        assert_eq!(m.level(at(USAGE_7D)), Level::Crit);
        assert_eq!(m.def(at(USAGE_7D)).warn, Some(70.0));
    }

    #[test]
    fn usage_shows_the_higher_of_usage_json_and_the_fleet_frame() {
        let mut m = Model::new();
        m.apply_usage(10, &usage(Some(30), 1_000));
        // The frame reads higher: it shows. Then lower: usage.json shows.
        assert!(m.apply_fleet(11, &pool(Some(60), Some(20))));
        assert_eq!(m.val(at(USAGE_5H)), Some(60.0));
        assert_eq!(m.val(at(USAGE_7D)), Some(40.0), "usage.json's 7d is higher");
        m.apply_fleet(12, &pool(Some(10), Some(20)));
        assert_eq!(m.val(at(USAGE_5H)), Some(30.0));
        // An absent frame window clears only the frame's value.
        m.apply_fleet(13, &pool(None, None));
        assert_eq!(m.val(at(USAGE_5H)), Some(30.0));
        assert_eq!(m.val(at(USAGE_7D)), Some(40.0));
        // usage.json's reset clears its value; a frame value stays.
        m.apply_fleet(14, &pool(Some(5), None));
        assert!(m.expire(1_000));
        assert_eq!(m.val(at(USAGE_5H)), Some(5.0));
        // With neither source vouching, the window has no reading.
        m.apply_fleet(15, &pool(None, None));
        assert_eq!(m.text(at(USAGE_5H)), NO_READING);
    }

    #[test]
    fn a_lost_stream_leaves_no_fleet_readings() {
        let mut m = Model::new();
        m.apply_fleet(1, &snapshot(true, false, true, 0));
        m.apply_fleet(2, &ctx("a", 30));
        m.apply_fleet(3, &lease("default/task-1", Some("a")));
        let lost = ClientEvent::Reconnecting {
            attempt: 1,
            backoff: Duration::ZERO,
        };
        assert!(m.apply_fleet(4, &ClientEvent::Disconnected));
        assert!(!m.apply_fleet(5, &lost), "already down");
        for id in [RUNNING, HELD, CTX_MAX, SPEND] {
            assert_eq!(m.val(at(id)), None, "{id}");
        }
        assert!(m.leases().is_empty());
        assert_eq!(m.health(Source::Growlightd), Level::Warn);
        assert_eq!(m.health(Source::Fleet), Level::Warn);
        assert_eq!(m.summary(Source::Growlightd), "growlightd unreachable");
        assert_eq!(m.pill(Source::Growlightd), "down");
        assert!(m.apply_fleet(6, &snapshot(true, false, true, 0)));
        assert_eq!(m.link(), Link::Up);
        assert_eq!(m.val(at(RUNNING)), Some(1.0));
    }

    #[test]
    fn leases_activity_and_baton_frames() {
        let mut m = Model::new();
        assert!(m.apply_fleet(1, &lease("k", Some("a"))));
        assert!(!m.apply_fleet(2, &lease("k", Some("a"))));
        assert_eq!(m.leases().get("k").map(String::as_str), Some("a"));
        assert!(m.apply_fleet(3, &lease("k", None)));
        assert!(m.leases().is_empty());

        let delta = ClientEvent::Event(FleetEvent::agent_delta(
            "a",
            AgentDeltaKind::ToolCall,
            "Bash",
        ));
        assert!(m.apply_fleet(4, &delta));
        assert_eq!(m.agents()[0].activity.as_ref().unwrap().text, "Bash");

        let ev = ClientEvent::Event(FleetEvent::Baton {
            baton: BatonReply::default(),
        });
        assert!(!m.apply_fleet(5, &ev));
        assert!(!m.apply_fleet(6, &ClientEvent::Undecodable("x".into())));
    }

    #[test]
    fn bus_messages_become_unread_events_once() {
        let mut m = Model::new();
        m.apply_fleet(1, &snapshot(true, false, true, 0));
        assert!(m.apply_fleet(2, &bus(5, "a", "note")));
        assert!(m.apply_fleet(3, &bus(6, "growlightd", "alert")));
        assert!(!m.apply_fleet(4, &bus(6, "growlightd", "alert")), "replay");
        assert_eq!(m.unread(), 2);
        assert_eq!(m.unread_max_level(), Level::Crit);
        let n = m.notifs();
        assert_eq!(n[0].source, Source::Growlightd);
        assert_eq!(n[1].source, Source::Fleet);
        let from_a = n[1].subject.unwrap();
        assert_eq!(m.title(from_a), "agent a");
        assert_eq!(m.events_of(Some(Source::Fleet), 9).len(), 1);

        m.mark_read();
        assert_eq!((m.unread(), m.seen_bus()), (0, 6));

        // A restart replays the bus: the persisted mark keeps it read.
        let mut fresh = Model::new();
        fresh.set_seen_bus(6);
        fresh.apply_fleet(9, &bus(6, "growlightd", "alert"));
        fresh.apply_fleet(9, &bus(7, "growlightd", "note"));
        assert_eq!(fresh.unread(), 1);
    }

    #[test]
    fn trends_compare_against_ten_minutes_ago() {
        let mut m = Model::new();
        let i = at(USAGE_5H);
        assert_eq!(m.trend(i, 0), Trend::Flat);
        m.apply_fleet(0, &pool(Some(20), None));
        assert_eq!(m.trend(i, 100), Trend::Flat, "nothing that old yet");
        m.apply_fleet(700, &pool(Some(40), None));
        assert_eq!(m.trend(i, 700), Trend::Up);
        assert_eq!(m.trend_level(i, 700), Level::Warn);
        m.apply_fleet(1400, &pool(Some(10), None));
        assert_eq!(m.trend_level(i, 1400), Level::Ok);
        assert_eq!(m.trend(i, 5000), Trend::Flat, "it has since held");
    }

    #[test]
    fn history_is_a_step_series_over_time() {
        let mut m = Model::new();
        let i = at(USAGE_5H);
        m.apply_fleet(100, &pool(Some(20), None));
        m.apply_fleet(200, &pool(Some(20), None));
        assert_eq!(m.series(i).len(), 1, "unchanged is not a new sample");
        m.apply_fleet(300, &pool(Some(50), None));
        assert_eq!(
            m.hist(i, 400, 400, 5),
            vec![None, Some(20.0), Some(20.0), Some(50.0), Some(50.0)]
        );
        for k in 0..HIST as i64 + 5 {
            m.apply_fleet(400 + k, &pool(Some((k % 2) as u8), None));
        }
        assert_eq!(m.series(i).len(), HIST);
    }

    #[test]
    fn attention_ranks_trouble_first() {
        let mut m = Model::new();
        m.apply_status(1, &status("locked", None));
        m.apply_fleet(1, &snapshot(true, false, true, 3));
        let keeperd = m.attention(Subject::Source(Source::Keeperd), 1);
        let held = m.attention(Subject::Metric(at(HELD)), 1);
        let fine = m.attention(Subject::Metric(at(RUNNING)), 1);
        assert!(keeperd >= held && held > fine, "{keeperd} {held} {fine}");
        let a = Subject::Agent(m.intern("a"));
        let d = Subject::Agent(m.intern("d"));
        assert!(m.attention(a, 1) > m.attention(d, 1));
    }

    #[test]
    fn subjects_persist_by_stable_keys() {
        let mut m = Model::new();
        m.apply_fleet(1, &snapshot(true, false, true, 1));
        for s in [
            Subject::Overview,
            Subject::Source(Source::Usage),
            Subject::Metric(at(CTX_MAX)),
            Subject::Agent(m.intern("a")),
            Subject::Held(m.intern("task-0")),
            Subject::Holds,
            Subject::Peer(m.intern("phone")),
        ] {
            let key = m.key(s).unwrap();
            assert!(Model::new().subject_for(&key).is_some(), "{key}");
            assert_eq!(m.subject_for(&key), Some(s), "{key}");
        }
        assert_eq!(m.key(Subject::Event(1)), None);
        assert_eq!(m.subject_for("metric:gone.away"), None);
        assert_eq!(
            m.crumb(Subject::Metric(at(CTX_MAX))),
            "softfig › fleet › max ctx"
        );
    }

    #[test]
    fn peers_come_from_pair_list() {
        let mut m = Model::new();
        assert!(m.apply_peers(&json!({"peers": [{
            "fingerprint": "ab", "name": "phone", "transport_pubkey": "cd",
            "endpoints": [], "paired_at": 0
        }]})));
        assert_eq!(m.summary(Source::Net), "1 paired");
        assert_eq!(m.peers()[0].name, "phone");
    }

    #[test]
    fn acts_match_the_fleet_and_lock_state() {
        let mut m = Model::new();
        let fleet = Subject::Source(Source::Growlightd);
        assert!(Act::for_subject(&m, fleet).is_empty(), "state unknown");
        m.apply_fleet(1, &snapshot(false, false, false, 0));
        assert_eq!(Act::for_subject(&m, fleet), [Act::Arm, Act::StopAfter]);
        m.apply_fleet(2, &snapshot(true, false, true, 0));
        assert_eq!(
            Act::for_subject(&m, fleet),
            [Act::Pause, Act::StopAfter, Act::Disarm]
        );
        m.apply_status(3, &status("locked", None));
        assert!(Act::all(&m).contains(&Act::Unlock));
        assert!(!Act::all(&m).contains(&Act::Lock));
    }

    #[test]
    fn habits_track_opens_and_pins() {
        let mut h = Habits::default();
        h.opened(Subject::Overview);
        h.opened(Subject::Source(Source::Fleet));
        h.opened(Subject::Source(Source::Fleet));
        assert_eq!(h.opens[&Subject::Source(Source::Fleet)], 2);
        assert_eq!(h.recent, [Subject::Source(Source::Fleet)]);
        assert!(h.toggle_pin(Subject::Overview));
        assert!(!h.toggle_pin(Subject::Overview));
    }
}
