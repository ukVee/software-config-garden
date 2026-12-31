//! `Daemon` is the long-lived owner of growlightd's state — the bound socket,
//! the policy, and (in later phases) the agent fleet registry. Mirrors the
//! keeperd `Daemon`/`DaemonHandle` split: the accept loop hands `Arc`-shared
//! clones to each connection handler.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use thiserror::Error;

use softfig_ipc::growlightd::{Event, LeaseReply, RestartReply, SetResourcesArgs};

use crate::backend_router::BackendRouter;
use crate::config::{BuildCaps, GrowlightdConfig, Policy};
use crate::control::{Control, LiveKill};
use crate::git_probe::ProbeCache;
use crate::hub::EventHub;
use crate::leases::{DrainOutcome, LeaseDecision, LeaseTable, ReleaseOutcome, ThrashClear};
use crate::persist::ResourcePersister;
use crate::profile_budget::FleetBudget;
use crate::resume::{ItemResumer, ResumeOutcome};
use crate::state::State;
use crate::telemetry_capture::TelemetrySink;

#[derive(Debug, Error)]
pub enum GrowlightdError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, GrowlightdError>;

#[derive(Debug)]
pub struct DaemonInner {
    pub state: State,
    pub config: GrowlightdConfig,
    /// Fleet/agent control intent the control verbs set and the drive loop reads
    /// at safe handoff boundaries (spec §8 / §13 Control). Phase 1 holds no live
    /// agent — see [`crate::control`].
    pub control: Control,
    /// Supervisor-arbitrated leases over dangerous shared actions (spec §4c):
    /// the `request_lease`/`release_lease`/`request_restart` verbs grant/queue
    /// over this table. Pure decision logic lives in [`crate::leases`]; the
    /// daemon methods wire it thin (see [`Daemon::request_lease`]).
    pub leases: LeaseTable,
    /// The fleet config loaded at boot from `config/growlight.toml` (gate +
    /// roster). Stored regardless of the gate so `status` can report the
    /// configured fleet even when it is disarmed (no drive loop assembled).
    /// Defaults to [`FleetConfig::disabled`](crate::fleet::FleetConfig::disabled)
    /// until `main` sets it via [`Daemon::set_fleet_config`].
    pub fleet: crate::fleet::FleetConfig,
    /// Per-member last poll lifecycle, recorded by the drive loop each tick
    /// (task 070) — the classification `status` renders. The health cell alone
    /// latches the raw exit (`crashed (1)`) for a member that died on the quota
    /// wall; this record is what keeps `growlight status` honest about a
    /// rate-limit death (and a transient reconnect). Read in `status`'s snapshot;
    /// empty until the loop's first poll.
    pub member_lifecycles: BTreeMap<String, crate::supervisor::MemberLifecycle>,
    /// The parts the drive loop is leaving for the human (task 068), as of its
    /// last tick — what `status` lists under `held`. Empty until the loop's first
    /// tick, and always empty for a disarmed fleet (no loop runs).
    pub held_parts: Vec<softfig_ipc::growlightd::HeldPartSummary>,
    /// The `[schedule]` block `status` reports (growlight-schedule slice 006),
    /// as the drive loop last evaluated it. `None` until the loop's first tick,
    /// while no schedule is enabled, and always for a disarmed fleet.
    pub schedule_summary: Option<softfig_ipc::growlightd::ScheduleSummary>,
    // The live `claude -p` child *kill* handles do NOT live here under the daemon
    // lock — they are in [`Daemon::kill_handles`], a registry the backend shares
    // by `Arc` and fills on every spawn, so the hard-kill path never has to take
    // `inner`. A clean per-agent SIGKILL is safe because each agent's keeperd
    // writes commit from an in-memory snapshot, never mid-walk (spec §8).
}

impl DaemonInner {
    pub fn new(config: GrowlightdConfig) -> Self {
        Self {
            state: State::Running,
            config,
            control: Control::default(),
            leases: LeaseTable::new(),
            fleet: crate::fleet::FleetConfig::disabled(),
            member_lifecycles: BTreeMap::new(),
            held_parts: Vec::new(),
            schedule_summary: None,
        }
    }
}

/// Thread-safe handle the accept loop and (future) supervisor both share.
#[derive(Debug, Clone)]
pub struct Daemon {
    pub inner: Arc<Mutex<DaemonInner>>,
    /// The event hub backing `subscribe`. Lives *outside* `inner` so a producer
    /// never has to take the daemon lock to publish — and so `publish` can't
    /// contend with anything holding `inner` (the hub has its own brief lock).
    pub hub: EventHub,
    /// The bounded git probes behind `queue_show` (F7). Its own cache, not the
    /// drive loop's: that one's clock and answers advance only when the loop
    /// ticks, and a human reading the list must not put a repo on hold for the
    /// scheduler. Lives *outside* `inner` (like `hub`) so a probe's deadline is
    /// waited out without the daemon lock.
    pub surface_probes: ProbeCache,
    /// The §4d rung-2 thrash hook, invoked when a lease is granted over a
    /// contended target. Lives *outside* `inner` (like `hub`) so it is called
    /// without the daemon lock held — the production impl reaches keeperd over
    /// the bus bridge and may block, so holding the mutex across it would
    /// reintroduce the keeperd deadlock class (incident 20260622). `None` until
    /// that bridge is wired (phase 6); a test installs a spy.
    pub thrash_clear: Option<Arc<dyn ThrashClear>>,
    /// The item-resume hook (`resume_item` verb, fleet-member-model slice 004):
    /// reads keeperd's backlog, guards on the current status, and flips a blocked
    /// item back to `queued`. Lives *outside* `inner` (like `thrash_clear`) so it
    /// is called WITHOUT the daemon lock — it reaches keeperd over the socket and
    /// may block, so holding the mutex across it would reintroduce the keeperd
    /// deadlock class (incident 20260622). `None` until `main` installs the live
    /// [`crate::resume::KeeperdItemResumer`]; a test installs a spy.
    pub resumer: Option<Arc<dyn ItemResumer>>,
    /// The build-cap persist hook (peer-isolation slice 003a-persist): after a
    /// live `set_resources`, write the new caps default into the in-garden
    /// `config/growlight.toml` `[build_caps]` via keeperd so it survives a restart.
    /// Lives *outside* `inner` (like `resumer`) so it is called WITHOUT the daemon
    /// lock — it reaches keeperd over the socket and may block, so holding the
    /// mutex across it would reintroduce the keeperd deadlock class (incident
    /// 20260622). `None` until `main` installs the live
    /// [`crate::persist::KeeperdResourcePersister`]; a test installs a spy, and a
    /// `None` simply skips the persist (the live adjust still succeeds).
    pub persister: Option<Arc<dyn ResourcePersister>>,
    /// The live GENTLE per-agent build-resource caps (peer-isolation slice 003) the
    /// NEXT spawned agent's scope is throttled with. Shared *by `Arc`* with the
    /// [`crate::claude_backend::ClaudeBackend`] (which reads it at each spawn), so
    /// the `set_resources` verb adjusts the throttle without a restart. Lives
    /// *outside* `inner` (like `hub`) so a spawn reads it without contending on the
    /// daemon lock. Seeded from the loaded fleet config via
    /// [`set_fleet_config`](Daemon::set_fleet_config).
    pub build_caps: Arc<Mutex<BuildCaps>>,
    /// The live agent→running-scope-unit registry (slice 002), shared *by `Arc`*
    /// with the [`crate::claude_backend::ClaudeBackend`]: a spawn records its
    /// generation-suffixed `.scope` unit here, the reader thread removes it on
    /// exit. `set_resources` reads it ([`live_scope_units`](Daemon::live_scope_units))
    /// to push live `set-property` onto exactly the *running* scopes — never a
    /// re-derived roster name (which a unique per-spawn unit would no longer match).
    /// Lives *outside* `inner` (like `build_caps`) so a spawn records without
    /// contending on the daemon lock. Empty on a disarmed fleet.
    pub live_scopes: Arc<Mutex<BTreeMap<String, String>>>,
    /// The live agent→kill-handle registry (audit slice 005) — the registry the
    /// running fleet actually populates, and the one `force_stop --hard-kill` /
    /// `request_restart` reach. Shared *by `Arc`* with the
    /// [`crate::claude_backend::ClaudeBackend`]: each spawn records its
    /// [`LiveKill`] here (keyed by agent, latest re-roll wins), the per-agent
    /// reader thread removes it on exit (guarded by the entry's `scope_token`, so
    /// a re-roll's newer handle is never clobbered), and
    /// [`hard_kill_agent`](Daemon::hard_kill_agent) takes the handle OUT under
    /// this registry's lock and `kill`s it OUTSIDE the lock. Lives *outside*
    /// `inner` (like `live_scopes`) so the kill path never contends on the daemon
    /// lock. Empty on a disarmed fleet.
    ///
    /// This replaces the old per-agent handle on `Control`, which only the unit
    /// tests ever filled — so for every real supervised agent the hard kill was a
    /// silent no-op (the audit-005 finding). The handles now live where the live
    /// backend writes them.
    pub kill_handles: Arc<Mutex<BTreeMap<String, LiveKill>>>,
    /// The live agent→backend routing table (opencode-fleet-backend slice 005),
    /// registered by [`assemble_fleet`](crate::fleet::assemble_fleet) — the SAME
    /// `Arc` the drive loop routes spawn/health/stderr/budget through, so the
    /// `status` verb observes exactly what the fleet is running rather than a
    /// second reconstruction of the roster that could drift from it.
    ///
    /// `None` while the fleet is DISARMED: nothing is assembled then, so there is
    /// no live state and `status` reports the configured roster alone. Lives
    /// *outside* `inner` (like `kill_handles`) so the read never contends on the
    /// daemon lock. Read-only from here — the daemon never routes, it only looks.
    pub backends: Arc<Mutex<Option<Arc<BackendRouter>>>>,
    /// The queue-v2 member-verb mirror (queue-v2-scheduling slices 008–009):
    /// the drive loop's assignments, copied here at the end of every tick so
    /// the member verbs can run the §6.3 assignment-match check from a
    /// connection thread, plus the handoffs the verbs committed that the loop
    /// has not yet ended. The drive loop owns the authoritative assignments
    /// (`&mut self`, never behind the daemon lock). Lives *outside* `inner`
    /// (like `kill_handles`) so a verb never contends on the daemon lock.
    /// Empty on a legacy or disarmed fleet — every member verb then refuses
    /// `not_your_session`.
    pub v2_mirror: Arc<Mutex<V2Mirror>>,
    /// The handshake's server-side seams (queue-v2-scheduling slice 009):
    /// keeperd's v2 write ops and the per-entry baton store. `None` until
    /// `main` installs them; a verb that validates without them errors and
    /// leaves the session running.
    pub v2_handoff: Option<Arc<crate::member_handoff::HandoffSeams>>,
    /// Where every backend's token-telemetry rows go (token-telemetry-p1
    /// slice 004): the recorder `main` feeds the flush thread from, plus the
    /// price table. `None` until `main` installs it; the fleet then builds its
    /// backends on the default sink, which drops every row. Lives *outside*
    /// `inner` (like `backends`) so assembly reads it without the daemon lock.
    pub telemetry: Arc<Mutex<Option<TelemetrySink>>>,
    /// The last fleet-wide budget frame the drive loop published (report 207),
    /// or `None` before its first tick. Lives *outside* `inner` (like `hub`):
    /// the drive loop writes it once per tick and `subscribe` reads it for a
    /// new subscriber's snapshot.
    pub fleet_budget: Arc<Mutex<Option<FleetBudget>>>,
}

/// One member's handoff as the mirror tracks it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandoffState {
    /// A verb is executing for this member: its assignment is out of the
    /// mirror, so a second verb is refused while the first commits.
    InFlight,
    /// Committed; the drive loop ends the session and picks (§6.3 steps 4–5).
    Committed(Box<crate::member_handoff::V2Handoff>),
}

/// The v2 member-verb mirror: see [`Daemon::v2_mirror`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct V2Mirror {
    /// Each running member's v2 assignment, as of the loop's last tick, minus
    /// the members with a handoff.
    pub assignments: BTreeMap<String, crate::drive_loop::V2Assignment>,
    /// Handoffs not yet ended by the loop, by member.
    pub handoffs: BTreeMap<String, HandoffState>,
    /// The loop's runtime overlay as of its last tick (who holds which entry,
    /// the accepted model changes) — what `queue pick` applies to its own read
    /// of the v2 list (slice 012).
    pub overlay: crate::drive_loop::V2Overlay,
    /// Entries the loop is claiming right now: marked before the keeperd claim
    /// and cleared once the assignment is recorded or the start failed. The
    /// overlay above is published at the end of a tick, so without this an
    /// entry keeperd already shows `active` would read holder-less across the
    /// spawn (report 172).
    pub claiming: BTreeSet<String>,
}

/// `frame` as the fleet-wide `BudgetChanged`: `agent: None`, no context %,
/// and both windows, where `None` means no vouched reading.
fn fleet_budget_event(frame: FleetBudget) -> Event {
    Event::BudgetChanged {
        agent: None,
        ctx_pct: None,
        session_5h_pct: frame.five_hour,
        session_7d_pct: frame.seven_day,
    }
}

impl Daemon {
    pub fn new(config: GrowlightdConfig) -> Self {
        Self {
            inner: Arc::new(Mutex::new(DaemonInner::new(config))),
            hub: EventHub::new(),
            surface_probes: ProbeCache::new(),
            thrash_clear: None,
            resumer: None,
            persister: None,
            build_caps: Arc::new(Mutex::new(BuildCaps::default())),
            live_scopes: Arc::new(Mutex::new(BTreeMap::new())),
            kill_handles: Arc::new(Mutex::new(BTreeMap::new())),
            backends: Arc::new(Mutex::new(None)),
            v2_mirror: Arc::new(Mutex::new(V2Mirror::default())),
            v2_handoff: None,
            telemetry: Arc::new(Mutex::new(None)),
            fleet_budget: Arc::new(Mutex::new(None)),
        }
    }

    /// Record the fleet-wide budget frame and publish it as
    /// `BudgetChanged { agent: None }` only when it differs from the last one
    /// (the first call always publishes). Returns whether it published.
    pub fn publish_fleet_budget(&self, frame: FleetBudget) -> bool {
        let mut last = self.fleet_budget.lock().unwrap();
        if *last == Some(frame) {
            return false;
        }
        *last = Some(frame);
        drop(last);
        self.hub.publish(fleet_budget_event(frame));
        true
    }

    /// The current fleet-wide budget frame as an event, for a new subscriber's
    /// snapshot: `None` until the drive loop's first tick has computed one.
    pub fn fleet_budget_event(&self) -> Option<Event> {
        self.fleet_budget.lock().unwrap().map(fleet_budget_event)
    }

    /// Install the handshake's server-side seams (builder-style, slice 009).
    /// `main` binds keeperd's live v2 ops and the runtime entry-baton store; a
    /// test installs a spy keeper.
    pub fn with_v2_handoff(mut self, seams: crate::member_handoff::HandoffSeams) -> Self {
        self.v2_handoff = Some(Arc::new(seams));
        self
    }

    /// The handshake seams, if installed.
    pub fn v2_handoff_seams(&self) -> Option<Arc<crate::member_handoff::HandoffSeams>> {
        self.v2_handoff.clone()
    }

    /// Mirror the drive loop's v2 assignments (the drive loop calls this once
    /// per tick, after its scheduling pass). Replaces the whole copy, so an
    /// exited or retired member's row is gone the same tick — except a member
    /// with a handoff, whose session is already handed off: the loop may still
    /// hold its assignment until it ends the session, and re-publishing it
    /// would let a second verb validate against work the first one moved.
    pub fn publish_v2_assignments(
        &self,
        assignments: &BTreeMap<String, crate::drive_loop::V2Assignment>,
    ) {
        let mut mirror = self.v2_mirror.lock().unwrap();
        let live: BTreeMap<String, crate::drive_loop::V2Assignment> = assignments
            .iter()
            .filter(|(agent, _)| !mirror.handoffs.contains_key(*agent))
            .map(|(agent, a)| (agent.clone(), a.clone()))
            .collect();
        if mirror.assignments != live {
            mirror.assignments = live;
        }
    }

    /// Mirror the drive loop's runtime overlay (slice 012): published every
    /// tick, read by `queue pick` so its pick sees the loop's holders.
    pub fn publish_v2_overlay(&self, overlay: crate::drive_loop::V2Overlay) {
        let mut mirror = self.v2_mirror.lock().unwrap();
        if mirror.overlay != overlay {
            mirror.overlay = overlay;
        }
    }

    /// The drive loop's runtime overlay as of its last tick — empty before the
    /// first tick and on a legacy loop.
    pub fn v2_overlay(&self) -> crate::drive_loop::V2Overlay {
        self.v2_mirror.lock().unwrap().overlay.clone()
    }

    /// Mark `entry` as being claimed: from before the keeperd claim until the
    /// assignment is recorded or the start fails ([`claim_ended`](Self::claim_ended)).
    pub fn claim_started(&self, entry: &str) {
        self.v2_mirror
            .lock()
            .unwrap()
            .claiming
            .insert(entry.to_string());
    }

    /// The claim of `entry` is over: it is held through the overlay now, or
    /// nothing holds it.
    pub fn claim_ended(&self, entry: &str) {
        self.v2_mirror.lock().unwrap().claiming.remove(entry);
    }

    /// The v2 entry ids a live member holds right now (report 172): every hold
    /// in the loop's overlay except a paused entry's remembered pauser (that
    /// session is over), plus the claims in flight. Sorted, deduplicated. Empty
    /// on a legacy or disarmed fleet, which publishes no holds.
    pub fn v2_live(&self) -> Vec<String> {
        use softfig_ipc::queue_v2::EntryStatus;
        let mirror = self.v2_mirror.lock().unwrap();
        let mut held: BTreeSet<String> = mirror
            .overlay
            .holds
            .iter()
            .filter(|h| h.status != Some(EntryStatus::Paused))
            // A sub-milestone's slice holds `<parent>/<sub>`; the queue row is
            // the parent's.
            .map(|h| h.entry.split('/').next().unwrap_or(&h.entry).to_string())
            .collect();
        held.extend(mirror.claiming.iter().cloned());
        held.into_iter().collect()
    }

    /// `agent`'s live v2 assignment, if it holds one — the member verbs'
    /// assignment-match source (§6.3 step 2).
    pub fn v2_assignment(&self, agent: &str) -> Option<crate::drive_loop::V2Assignment> {
        self.v2_mirror
            .lock()
            .unwrap()
            .assignments
            .get(agent)
            .cloned()
    }

    /// Start `agent`'s handoff (§6.3 step 3): atomically take its assignment
    /// out of the mirror, provided it is still exactly the one the call was
    /// validated against and no other handoff is under way. `false` means the
    /// session no longer holds that work — a concurrent or repeated verb.
    pub fn begin_v2_handoff(
        &self,
        agent: &str,
        expected: &crate::drive_loop::V2Assignment,
    ) -> bool {
        let mut mirror = self.v2_mirror.lock().unwrap();
        if mirror.handoffs.contains_key(agent) || mirror.assignments.get(agent) != Some(expected) {
            return false;
        }
        mirror.assignments.remove(agent);
        mirror
            .handoffs
            .insert(agent.to_string(), HandoffState::InFlight);
        true
    }

    /// Undo [`begin_v2_handoff`](Self::begin_v2_handoff) after a commit that
    /// never landed: the session keeps its assignment and keeps running.
    pub fn abort_v2_handoff(&self, agent: &str, assignment: crate::drive_loop::V2Assignment) {
        let mut mirror = self.v2_mirror.lock().unwrap();
        if mirror.handoffs.get(agent) == Some(&HandoffState::InFlight) {
            mirror.handoffs.remove(agent);
            mirror.assignments.insert(agent.to_string(), assignment);
        }
    }

    /// Record `agent`'s committed handoff for the drive loop.
    pub fn commit_v2_handoff(&self, agent: &str, handoff: crate::member_handoff::V2Handoff) {
        self.v2_mirror.lock().unwrap().handoffs.insert(
            agent.to_string(),
            HandoffState::Committed(Box::new(handoff)),
        );
    }

    /// `agent`'s committed handoff, if any (an in-flight one is not yet the
    /// loop's to act on).
    pub fn v2_handoff(&self, agent: &str) -> Option<crate::member_handoff::V2Handoff> {
        match self.v2_mirror.lock().unwrap().handoffs.get(agent) {
            Some(HandoffState::Committed(handoff)) => Some((**handoff).clone()),
            _ => None,
        }
    }

    /// Clear `agent`'s committed handoff once the loop ended its session.
    pub fn take_v2_handoff(&self, agent: &str) -> Option<crate::member_handoff::V2Handoff> {
        let mut mirror = self.v2_mirror.lock().unwrap();
        match mirror.handoffs.get(agent) {
            Some(HandoffState::Committed(_)) => match mirror.handoffs.remove(agent) {
                Some(HandoffState::Committed(handoff)) => Some(*handoff),
                _ => None,
            },
            _ => None,
        }
    }

    /// The roll grace (§6.3 step 4) from the loaded fleet config.
    pub fn roll_grace_secs(&self) -> u64 {
        self.inner.lock().unwrap().fleet.roll_grace_secs
    }

    /// Register the assembled fleet's backend router, so `status` can read each
    /// member's live health + metered spend off the very backend serving it.
    /// Called by [`assemble_fleet`](crate::fleet::assemble_fleet) with the one
    /// `Arc` it also hands the drive loop — never built separately, or the two
    /// views could disagree about which backend a member runs on.
    pub fn set_backend_router(&self, router: Arc<BackendRouter>) {
        *self.backends.lock().unwrap() = Some(router);
    }

    /// The assembled fleet's backend router, or `None` on a disarmed fleet.
    /// Brief-lock clone of the `Arc` — callers must not hold the registry lock
    /// across a backend read.
    pub fn backend_router(&self) -> Option<Arc<BackendRouter>> {
        self.backends.lock().unwrap().clone()
    }

    /// Install the sink the fleet's backends record token-telemetry rows into
    /// (token-telemetry-p1 slice 004). Called by `main` BEFORE
    /// [`spawn_fleet`](crate::fleet::spawn_fleet): the backends take their copy
    /// at assembly, so a later call reaches none of them.
    pub fn set_telemetry(&self, sink: TelemetrySink) {
        *self.telemetry.lock().unwrap() = Some(sink);
    }

    /// The installed telemetry sink, or the default (drop-every-row) sink when
    /// `main` installed none.
    pub fn telemetry(&self) -> TelemetrySink {
        self.telemetry.lock().unwrap().clone().unwrap_or_default()
    }

    /// Install the §4d thrash-clear hook (builder-style). Phase 6 binds this to
    /// keeperd's `ThrashDetector::clear_flag` over the bus bridge; tests pass a
    /// spy to prove a granted lease over a flagged target clears that flag.
    pub fn with_thrash_clear(mut self, hook: Arc<dyn ThrashClear>) -> Self {
        self.thrash_clear = Some(hook);
        self
    }

    /// Install the item-resume hook (builder-style). `main` binds the live
    /// [`crate::resume::KeeperdItemResumer`] over the keeperd socket; a test
    /// installs a spy to drive the `resume_item` verb without a live keeperd.
    pub fn with_item_resumer(mut self, hook: Arc<dyn ItemResumer>) -> Self {
        self.resumer = Some(hook);
        self
    }

    /// Install the build-cap persist hook (builder-style). `main` binds the live
    /// [`crate::persist::KeeperdResourcePersister`] over the keeperd socket so a
    /// live `set_resources` is written back to `config/growlight.toml`; a test
    /// installs a spy (or none, to skip the persist) to drive the verb without a
    /// live keeperd.
    pub fn with_resource_persister(mut self, hook: Arc<dyn ResourcePersister>) -> Self {
        self.persister = Some(hook);
        self
    }

    /// Bind the socket and run the accept loop. Returns a handle that stays
    /// live until [`DaemonHandle::shutdown`] is called.
    pub fn start(self) -> Result<DaemonHandle> {
        crate::server::start(self)
    }

    pub fn state(&self) -> State {
        self.inner.lock().unwrap().state
    }

    pub fn socket_path(&self) -> PathBuf {
        self.inner.lock().unwrap().config.socket_path.clone()
    }

    /// The growlight runtime dir the default baton lives in
    /// ([`GrowlightdConfig::runtime_dir`]). Brief-lock clone.
    pub fn runtime_dir(&self) -> PathBuf {
        self.inner.lock().unwrap().config.runtime_dir.clone()
    }

    /// The garden root growlightd serves — derived from the keeperd `status`
    /// handshake at boot (never a literal). The fleet assembler reads it to anchor
    /// each agent's pre-approval (the `Edit`/`Write` garden-deny rules + the
    /// `protocol.md` the SessionStart hook injects). Brief-lock clone.
    pub fn garden_root(&self) -> PathBuf {
        self.inner.lock().unwrap().config.garden_root.clone()
    }

    /// Record the fleet config loaded at boot so `status` can report the gate +
    /// roster (config-in-garden slice 3). Set once in `main` after
    /// [`load_fleet_config`](crate::fleet::load_fleet_config), before the drive
    /// loop is spawned. Brief-lock store.
    pub fn set_fleet_config(&self, fleet: crate::fleet::FleetConfig) {
        // Seed the live build-caps cell from the config's `[build_caps]` so `status`
        // reports the configured throttle even while disarmed, and a gate-on
        // assembly shares this same value with the backend (peer-isolation slice
        // 003). Done before the cell is moved into the backend at `assemble_fleet`.
        *self.build_caps.lock().unwrap() = fleet.build_caps.clone();
        self.inner.lock().unwrap().fleet = fleet;
    }

    /// The fleet's `[schedule]` (growlight-schedule slice 003), read by the drive
    /// loop once per tick. `None` when the table is absent. Brief-lock clone.
    pub fn schedule(&self) -> Option<crate::schedule::ScheduleConfig> {
        self.inner.lock().unwrap().fleet.schedule.clone()
    }

    /// The current runtime per-device [`Policy`] — the single source of truth the
    /// `set_policy` verb mutates, `status` echoes, and the drive loop refreshes
    /// its admission governor from each tick. Brief-lock read (`Policy` is `Copy`).
    pub fn policy(&self) -> Policy {
        self.inner.lock().unwrap().config.policy
    }

    /// Which queue model the drive loop schedules from — the §11 switch
    /// (`config/growlight.toml` `queue`), set at boot with the fleet config and
    /// read each tick like [`policy`](Self::policy) so a future live switch takes
    /// effect at the next boundary (queue-v2-scheduling slice 006). Brief-lock
    /// read ([`QueueMode`](crate::fleet::QueueMode) is `Copy`).
    pub fn queue_mode(&self) -> crate::fleet::QueueMode {
        self.inner.lock().unwrap().fleet.queue
    }

    /// Replace the runtime per-device [`Policy`] (the `set_policy` verb). The
    /// caller validates the value first ([`Policy::from_summary`]); this stores it
    /// under the daemon lock so `status` and the drive loop's next admission
    /// boundary both observe it (no restart).
    pub fn set_policy(&self, policy: Policy) {
        self.inner.lock().unwrap().config.policy = policy;
    }

    /// The current live GENTLE build-resource caps — what the NEXT spawn throttles
    /// with, echoed by `status` and the `set_resources` reply. Brief-lock clone.
    pub fn build_caps(&self) -> BuildCaps {
        self.build_caps.lock().unwrap().clone()
    }

    /// Apply a partial [`SetResourcesArgs`] update to the live build-resource caps
    /// (the `set_resources` verb, slice 003): merge the provided knobs onto the
    /// current caps, validate every set value against its sane range
    /// ([`BuildCaps::with_update`] — reject, never clamp), and store the result so
    /// the NEXT spawn uses it. Returns the merged [`BuildCaps`] (the next-spawn
    /// default) on success, or the validation message on a nonsense value.
    ///
    /// This updates only the next-spawn default; pushing the live `MemoryHigh`/
    /// `CPUWeight` onto already-running scopes is the caller's job (it shells
    /// `systemctl set-property` OUTSIDE the daemon lock — see
    /// [`roster_scope_units`](Daemon::roster_scope_units)).
    pub fn apply_resources(
        &self,
        args: &SetResourcesArgs,
    ) -> std::result::Result<BuildCaps, String> {
        let mut cell = self.build_caps.lock().unwrap();
        let merged = cell.with_update(args)?;
        *cell = merged.clone();
        Ok(merged)
    }

    /// The transient-scope unit names of every CURRENTLY-RUNNING agent — the
    /// generation-suffixed `growlight-agent-<id>-<gen>.scope` each live spawn
    /// recorded in the shared registry (slice 002). This is the candidate set the
    /// live `set_resources` `set-property` is pushed onto. Replaces the old
    /// roster-derived names, which a unique per-spawn unit would no longer match:
    /// a member whose scope isn't running has no entry (no wasted push), and a
    /// disarmed fleet yields an empty list. Brief-lock clone of the registry; the
    /// caller shells `systemctl` OUTSIDE the lock.
    pub fn live_scope_units(&self) -> Vec<String> {
        self.live_scopes.lock().unwrap().values().cloned().collect()
    }

    /// The per-device short-window TPM/RPM limits (spec §7 admission's second
    /// window). Static per-device config, read once by the fleet assembler to
    /// build the live [`crate::drive_loop::LiveRate`] source — not a `set_policy`
    /// /`status` wire knob in this slice. Brief-lock read (`RateLimits` is `Copy`).
    pub fn rate_limits(&self) -> crate::config::RateLimits {
        self.inner.lock().unwrap().config.rate_limits
    }

    /// Graceful teardown shared by every shutdown trigger — the IPC `shutdown`
    /// op, a caught SIGTERM/SIGINT, and [`DaemonHandle`]'s `Drop`. Marks the
    /// daemon `Stopping`; the accept loop notices on its next poll and exits.
    ///
    /// Full fleet teardown-on-shutdown (drain [`kill_handles`](Daemon::kill_handles)
    /// and SIGKILL each child OUTSIDE the registry lock — never hold a mutex across
    /// a blocking child wait, the lock-ordering lesson from keeperd's
    /// `request_shutdown`) is a separate deferred finding; this method only flips
    /// the state. The per-agent SIGKILL is safe per spec §8 because each agent's
    /// garden writes commit from an in-memory snapshot. Idempotent.
    pub fn request_shutdown(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.state = State::Stopping;
    }

    /// Hard-kill one agent (`force_stop` `hard_kill` / the urgent
    /// interrupt-and-reroll, spec §8) under the kill-safety discipline.
    ///
    /// Routes at [`kill_handles`](Daemon::kill_handles) — the registry the live
    /// fleet's backend fills on every spawn — NOT the old `Control` map, which
    /// only tests ever filled (so every real agent's kill silently no-op'd; the
    /// audit-005 finding).
    ///
    /// The ordering is the load-bearing contract (keeperd incident 20260622): the
    /// handle is taken OUT of the registry **under** its lock, the lock is
    /// released, and only THEN is the (potentially blocking) kill run — never
    /// while holding the mutex. The same lesson behind keeperd's
    /// `force_release_mount` and commit-from-memory. The kill is safe per spec §8
    /// because each agent's garden writes commit from an in-memory snapshot, so a
    /// SIGKILL can never corrupt the garden mid-commit.
    ///
    /// Returns `true` iff a live child was present and killed — the `performed`
    /// signal callers report (a `false` is a NO-OP kill: no live agent behind the
    /// id, or it had already exited). Taking the handle out means a second
    /// hard-kill of the same agent no-ops.
    pub fn hard_kill_agent(&self, agent: &str) -> bool {
        // Take the handle out UNDER the registry lock; the guard is a temporary
        // that drops at the end of this statement, so the lock is released before
        // `kill`. Note: this lock is `kill_handles`, never `inner` — the kill path
        // never contends on the daemon lock.
        let entry = self.kill_handles.lock().unwrap().remove(agent);
        // OUTSIDE the lock: run the (possibly blocking) kill.
        match entry {
            Some(entry) => {
                entry.child.kill();
                true
            }
            None => false,
        }
    }

    /// Drive-loop boundary accessor: read **and clear** an agent's pending stop
    /// intent at a handoff. Honoured exactly once (spec §8 boundary semantics).
    pub fn take_pending_stop(&self, agent: &str) -> Option<softfig_ipc::growlightd::StopLevel> {
        self.inner.lock().unwrap().control.take_pending_stop(agent)
    }

    /// Drive-loop boundary accessor: drain an agent's inject lane, delivering its
    /// queued messages at the agent's next baton (spec §8 boundary-async).
    pub fn drain_inject_lane(&self, agent: &str) -> Vec<String> {
        self.inner.lock().unwrap().control.drain_inject_lane(agent)
    }

    /// Whether the fleet admission gate is engaged (`pause`/`resume`).
    pub fn is_paused(&self) -> bool {
        self.inner.lock().unwrap().control.paused
    }

    /// Record `agent`'s latest poll lifecycle (task 070) — the drive loop calls
    /// this after each health-pass classification, and `status` renders it in
    /// place of a verdict re-derived from the raw (latched) health cell. A brief
    /// lock write, never held across a poll.
    pub fn record_member_lifecycle(
        &self,
        agent: &str,
        lifecycle: crate::supervisor::MemberLifecycle,
    ) {
        self.inner
            .lock()
            .unwrap()
            .member_lifecycles
            .insert(agent.to_string(), lifecycle);
    }

    /// `agent`'s last recorded poll lifecycle (task 070), or `None` if the loop
    /// has not classified it yet (a fresh/unpolled member).
    pub fn member_lifecycle(&self, agent: &str) -> Option<crate::supervisor::MemberLifecycle> {
        self.inner
            .lock()
            .unwrap()
            .member_lifecycles
            .get(agent)
            .copied()
    }

    /// Replace the held-parts list `status` reports (task 068). The drive loop
    /// calls this once per tick with the holds it has journaled, still `queued`.
    /// A brief lock write, like [`record_member_lifecycle`](Self::record_member_lifecycle).
    pub fn record_held_parts(&self, held: Vec<softfig_ipc::growlightd::HeldPartSummary>) {
        self.inner.lock().unwrap().held_parts = held;
    }

    /// Replace the `[schedule]` block `status` reports (growlight-schedule
    /// slice 006). The drive loop calls this once per tick; `None` while no
    /// schedule is enabled.
    pub fn record_schedule_summary(
        &self,
        summary: Option<softfig_ipc::growlightd::ScheduleSummary>,
    ) {
        self.inner.lock().unwrap().schedule_summary = summary;
    }

    /// `request_lease` (spec §4c): arbitrate a lease over the shared resource
    /// `key` for `agent`. Free → granted; held by another → queued (FIFO); held
    /// by `agent` → idempotently granted. On a grant, any thrash flag keeper
    /// raised on the target is cleared (the §4d ladder rung 2) — OUTSIDE the
    /// daemon lock, since the hook may reach keeperd. Emits a `LeaseChanged`
    /// event either way.
    pub fn request_lease(&self, agent: &str, key: &str) -> LeaseReply {
        // Decide under the lock; release it before any side effect (the hook may
        // block on keeperd; the kill-safety lock-ordering lesson, §8).
        let decision = self.inner.lock().unwrap().leases.request(key, agent);
        match decision {
            LeaseDecision::Granted => {
                // §4d rung 2: a granted lease resolves the contention → clear the
                // thrash flag. Done lock-free; no-op until the bridge is wired.
                if let Some(hook) = &self.thrash_clear {
                    hook.clear_flag(key);
                }
                self.hub.publish(Event::LeaseChanged {
                    lease: key.to_string(),
                    holder: Some(agent.to_string()),
                    state: "granted".to_string(),
                });
                LeaseReply {
                    key: key.to_string(),
                    state: "granted".to_string(),
                    holder: Some(agent.to_string()),
                    position: None,
                    reason: None,
                }
            }
            LeaseDecision::Queued { position } => {
                let holder = self
                    .inner
                    .lock()
                    .unwrap()
                    .leases
                    .holder(key)
                    .map(str::to_string);
                self.hub.publish(Event::LeaseChanged {
                    lease: key.to_string(),
                    holder: holder.clone(),
                    state: "waiting".to_string(),
                });
                LeaseReply {
                    key: key.to_string(),
                    state: "waiting".to_string(),
                    holder,
                    position: Some(position),
                    reason: None,
                }
            }
        }
    }

    /// `release_lease` (spec §4c): release the lease `key` held by `agent`,
    /// promoting the head waiter (if any) to holder. A release by a non-holder
    /// is refused (`state == "denied"`). Emits a `LeaseChanged` on a real
    /// release.
    pub fn release_lease(&self, agent: &str, key: &str) -> LeaseReply {
        let outcome = self.inner.lock().unwrap().leases.release(key, agent);
        match outcome {
            ReleaseOutcome::Released { next_holder } => {
                self.hub.publish(Event::LeaseChanged {
                    lease: key.to_string(),
                    holder: next_holder.clone(),
                    state: "released".to_string(),
                });
                LeaseReply {
                    key: key.to_string(),
                    state: "released".to_string(),
                    holder: next_holder,
                    position: None,
                    reason: None,
                }
            }
            ReleaseOutcome::NotHolder => LeaseReply {
                key: key.to_string(),
                state: "denied".to_string(),
                holder: self
                    .inner
                    .lock()
                    .unwrap()
                    .leases
                    .holder(key)
                    .map(str::to_string),
                position: None,
                reason: Some("only the lease holder may release it".to_string()),
            },
        }
    }

    /// `request_restart` (spec §4c/§8): `requester` asks growlightd to restart
    /// `target`. Self-restart is denied (use `force_stop`). Otherwise the
    /// restart is arbitrated through a lease over the target: granted → the
    /// DAEMON performs the kill via [`Daemon::hard_kill_agent`] (the kill-safety
    /// path — child taken under the lock, SIGKILL outside it) and then DRAINS the
    /// lease (an *action* lease is removed outright, never handed to a queued
    /// waiter), so a later restart of the same target is admitted again (the
    /// restart is repeatable, not one-shot); a truly-concurrent second restart
    /// still in flight → queued. Agents never kill each other — only the
    /// supervisor does.
    pub fn request_restart(&self, requester: &str, target: &str) -> RestartReply {
        if requester == target {
            return RestartReply {
                target: target.to_string(),
                state: "denied".to_string(),
                performed: false,
                reason: Some("an agent cannot restart itself — use force_stop".to_string()),
            };
        }
        let key = restart_key(target);
        let decision = self.inner.lock().unwrap().leases.request(&key, requester);
        match decision {
            LeaseDecision::Granted => {
                // DAEMON-executed restart, OUTSIDE the lock (hard_kill_agent
                // enforces the take-under-lock / kill-outside ordering itself).
                let performed = self.hard_kill_agent(target);
                // DRAIN the restart lease now that the kill is issued. A restart
                // lease models an IN-FLIGHT ACTION, not a poll-wait queue: a
                // truly-concurrent second restart of this target got a `Queued`
                // reply and walked away with no poll/retry contract, so it must
                // NOT be promoted to holder. The generic `release` (promote the
                // head waiter) would strand `restart:<target>` under that phantom
                // holder forever — every later restart then queuing indefinitely,
                // the exact one-shot-per-target failure this path exists to retire
                // (audit slice 005 discarded the outcome and used `release`, which
                // only masked it when no waiter was queued). `drain` removes the
                // entry outright; the requester just held the lease, so the drain
                // always succeeds. Brief lock; the publish below stays lock-free.
                let drained = self.inner.lock().unwrap().leases.drain(&key, requester);
                debug_assert!(
                    matches!(drained, DrainOutcome::Drained { .. }),
                    "the requester just held the restart lease, so its drain must succeed",
                );
                // Mirror `release_lease`'s event shape: an action lease drained on
                // completion is `"released"` with NO holder — never the old
                // misleading `"granted"`/holder=requester (which matched neither
                // the released nor the promoted reality).
                self.hub.publish(Event::LeaseChanged {
                    lease: key,
                    holder: None,
                    state: "released".to_string(),
                });
                RestartReply {
                    target: target.to_string(),
                    state: "restarted".to_string(),
                    performed,
                    reason: None,
                }
            }
            LeaseDecision::Queued { .. } => RestartReply {
                target: target.to_string(),
                state: "queued".to_string(),
                performed: false,
                reason: Some("a restart of this agent is already in flight".to_string()),
            },
        }
    }

    /// `resume_item` (fleet-member-model slice 004): un-block a human-parked
    /// backlog item (`blocked → queued`) so the scheduler re-picks it — the
    /// inverse of the drive loop's item-park. Delegates to the installed
    /// [`ItemResumer`] hook (the live [`crate::resume::KeeperdItemResumer`] reads
    /// keeperd's backlog, guards on the current status, and writes `queued`),
    /// called WITHOUT the daemon lock since it reaches keeperd and may block.
    /// Returns the typed [`ResumeOutcome`]; the server maps it to the wire reply /
    /// a guard error. With no hook installed (no keeperd binding) the un-park is
    /// unavailable, reported as [`ResumeOutcome::Unreachable`].
    pub fn resume_item(&self, item: &str, queue: Option<&str>) -> ResumeOutcome {
        match &self.resumer {
            Some(hook) => hook.resume_item(item, queue),
            None => ResumeOutcome::Unreachable {
                reason: "item-resume is not wired (growlightd has no keeperd binding)".to_string(),
            },
        }
    }
}

/// The lease key a restart is arbitrated under — namespaced so it never collides
/// with a garden-target lease key. Held by the requester only across the kill and
/// DRAINED immediately after (within [`Daemon::request_restart`] — an action
/// lease is removed outright, never promoted to a queued waiter), so a
/// *truly-concurrent* second `request_restart` of the same target queues rather
/// than double-killing, while a *later* restart is admitted again (repeatable,
/// not one-shot).
fn restart_key(target: &str) -> String {
    format!("restart:{target}")
}

/// Handle to a running daemon. Owns the accept-thread join handle and the bound
/// socket path so it can clean up on drop.
#[derive(Debug)]
pub struct DaemonHandle {
    pub daemon: Daemon,
    pub thread: Option<JoinHandle<Result<()>>>,
    pub socket_path: PathBuf,
}

impl DaemonHandle {
    pub fn socket_path(&self) -> &std::path::Path {
        &self.socket_path
    }

    /// Request orderly shutdown: the accept loop notices `Stopping` on its next
    /// poll iteration and exits.
    pub fn shutdown(&self) {
        self.daemon.request_shutdown();
    }

    /// Block until the accept loop exits. Returns its result.
    pub fn join(mut self) -> Result<()> {
        if let Some(t) = self.thread.take() {
            t.join()
                .map_err(|_| GrowlightdError::Other("accept thread panicked".into()))?
        } else {
            Ok(())
        }
    }
}

impl Drop for DaemonHandle {
    fn drop(&mut self) {
        // Best-effort cleanup if the caller forgot to shutdown.
        self.shutdown();
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::{AgentChild, LiveKill};
    use std::sync::Weak;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn test_daemon() -> Daemon {
        Daemon::new(GrowlightdConfig::new(
            "/run/g.sock".into(),
            "/garden".into(),
        ))
    }

    #[test]
    fn the_fleet_budget_frame_publishes_only_on_change_and_seeds_the_snapshot() {
        let daemon = test_daemon();
        assert_eq!(
            daemon.fleet_budget_event(),
            None,
            "no frame before the first tick"
        );
        let sub = daemon.hub.subscribe();
        let frame = FleetBudget {
            five_hour: Some(40),
            seven_day: None,
        };
        let sent = Event::BudgetChanged {
            agent: None,
            ctx_pct: None,
            session_5h_pct: Some(40),
            session_7d_pct: None,
        };
        assert!(
            daemon.publish_fleet_budget(frame),
            "the first frame always goes out"
        );
        assert_eq!(sub.try_recv().ok(), Some(sent.clone()));
        assert!(
            !daemon.publish_fleet_budget(frame),
            "an unchanged frame is not resent"
        );
        assert!(sub.try_recv().is_err());
        assert_eq!(daemon.fleet_budget_event(), Some(sent));
        // A window losing its reading is a change: it goes out absent.
        assert!(daemon.publish_fleet_budget(FleetBudget::default()));
        assert_eq!(
            sub.try_recv().ok(),
            Some(Event::BudgetChanged {
                agent: None,
                ctx_pct: None,
                session_5h_pct: None,
                session_7d_pct: None,
            })
        );
    }

    #[test]
    fn v2_live_lists_holds_and_claims_in_flight_but_not_a_pausers_memory() {
        use crate::drive_loop::{V2Hold, V2Overlay};
        use softfig_ipc::queue_v2::EntryStatus;
        let daemon = test_daemon();
        assert!(daemon.v2_live().is_empty(), "no loop, no holds");

        let hold = |entry: &str, status| V2Hold {
            entry: entry.to_string(),
            agent: "c".to_string(),
            status,
        };
        daemon.publish_v2_overlay(V2Overlay {
            holds: vec![
                hold("running", None),
                hold("sub-parent/sub", None),
                hold("rolled", Some(EntryStatus::Active)),
                // A paused entry remembers who paused it; that session is over.
                hold("paused", Some(EntryStatus::Paused)),
            ],
            model_overrides: vec![],
        });
        assert_eq!(daemon.v2_live(), ["rolled", "running", "sub-parent"]);

        // A claim in flight is held before the overlay knows of it, and is gone
        // once the claim ends.
        daemon.claim_started("claiming");
        assert_eq!(
            daemon.v2_live(),
            ["claiming", "rolled", "running", "sub-parent"]
        );
        daemon.claim_ended("claiming");
        assert_eq!(daemon.v2_live(), ["rolled", "running", "sub-parent"]);
    }

    /// A fake agent child that, when killed, checks whether the kill-registry lock
    /// was free at the moment of the kill — the safety contract `hard_kill_agent`
    /// must uphold (take the handle out under the lock, kill OUTSIDE it).
    #[derive(Debug)]
    struct SpyChild {
        registry: Weak<Mutex<BTreeMap<String, LiveKill>>>,
        killed: Arc<AtomicBool>,
        killed_lock_free: Arc<AtomicBool>,
    }

    impl AgentChild for SpyChild {
        fn kill(&self) {
            // `try_lock` succeeds only if no one holds the kill-registry lock (the
            // lock the handle was taken out under). A non-reentrant std `Mutex`
            // returns `WouldBlock` if THIS thread still held it — exactly the
            // violation we want to catch.
            let lock_free = self
                .registry
                .upgrade()
                .map(|m| m.try_lock().is_ok())
                .unwrap_or(true);
            self.killed_lock_free.store(lock_free, Ordering::SeqCst);
            self.killed.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn hard_kill_takes_the_child_under_the_lock_and_kills_outside_it() {
        let daemon = test_daemon();
        let killed = Arc::new(AtomicBool::new(false));
        let killed_lock_free = Arc::new(AtomicBool::new(false));

        // Register a spy child in the LIVE kill registry (what the backend does on
        // spawn) — NOT the old test-only control path.
        daemon.kill_handles.lock().unwrap().insert(
            "a1".to_string(),
            LiveKill::new(
                "growlight-agent-a1-1.scope",
                Box::new(SpyChild {
                    registry: Arc::downgrade(&daemon.kill_handles),
                    killed: Arc::clone(&killed),
                    killed_lock_free: Arc::clone(&killed_lock_free),
                }),
            ),
        );

        assert!(
            daemon.hard_kill_agent("a1"),
            "a live child was present + killed"
        );
        assert!(
            killed.load(Ordering::SeqCst),
            "the child was actually killed"
        );
        assert!(
            killed_lock_free.load(Ordering::SeqCst),
            "the kill ran OUTSIDE the registry lock (kill-safety contract)",
        );

        // The handle is gone now — a second hard-kill finds nothing (non-success).
        assert!(!daemon.hard_kill_agent("a1"), "child only killed once");
    }

    #[test]
    fn hard_kill_on_an_agent_with_no_child_is_a_safe_no_op() {
        let daemon = test_daemon();
        assert!(
            !daemon.hard_kill_agent("nobody"),
            "nothing to kill, no panic"
        );
    }

    /// The strongest proof: a child spawned through the SUPERVISOR (via a backend
    /// that registers its kill handle in the daemon-shared registry, exactly like
    /// the live [`crate::claude_backend::ClaudeBackend`]) is reachable + killed by
    /// `hard_kill_agent` — the registry the live fleet uses, not the dead control
    /// path.
    #[test]
    fn hard_kill_reaches_a_supervised_agents_live_child() {
        use crate::admission::{AdmissionGovernor, BudgetUsage, RateState};
        use crate::config::Policy;
        use crate::supervisor::{AgentBackend, AgentSpec, SpawnKind, StartOutcome, Supervisor};

        /// A backend mirroring `ClaudeBackend`: every spawn records a kill handle
        /// in the daemon-shared registry (and hands the supervisor its own). The
        /// registry's handle flips `registry_killed` when killed.
        #[derive(Debug)]
        struct RegisteringBackend {
            kill_handles: Arc<Mutex<BTreeMap<String, LiveKill>>>,
            registry_killed: Arc<AtomicBool>,
        }
        impl AgentBackend for RegisteringBackend {
            fn spawn(
                &self,
                spec: &AgentSpec,
            ) -> std::result::Result<Box<dyn AgentChild>, SpawnKind> {
                self.kill_handles.lock().unwrap().insert(
                    spec.agent.clone(),
                    LiveKill::new(
                        format!("growlight-agent-{}-1.scope", spec.agent),
                        Box::new(RecordingChild {
                            killed: Arc::clone(&self.registry_killed),
                        }),
                    ),
                );
                // The supervisor's own handle (its retire/crash path); a separate
                // flag is unnecessary — this test only hard-kills.
                Ok(Box::new(RecordingChild {
                    killed: Arc::new(AtomicBool::new(false)),
                }))
            }
        }

        let daemon = test_daemon();
        let registry_killed = Arc::new(AtomicBool::new(false));
        let backend = RegisteringBackend {
            kill_handles: Arc::clone(&daemon.kill_handles),
            registry_killed: Arc::clone(&registry_killed),
        };
        let mut supervisor =
            Supervisor::new(Box::new(backend), AdmissionGovernor::new(Policy::default()));
        let rate = RateState {
            tpm_used: 0,
            rpm_used: 0,
            tpm_limit: 100_000,
            rpm_limit: 100,
            tpm_per_agent: 20_000,
            rpm_per_agent: 10,
        };

        // Spawn through the supervisor → the backend registers the kill handle in
        // the daemon's live registry.
        assert_eq!(
            supervisor.start(
                AgentSpec::new("a1", "/cfg/a1/loop.json", "/cfg/a1/mcp.json"),
                BudgetUsage::new(10, 5),
                rate,
                0,
            ),
            StartOutcome::Started,
        );
        assert!(supervisor.is_running("a1"));

        // The emergency lever reaches the SUPERVISED agent's child.
        assert!(
            daemon.hard_kill_agent("a1"),
            "the live supervised child is reachable + killed",
        );
        assert!(
            registry_killed.load(Ordering::SeqCst),
            "the supervised agent's child was actually killed",
        );
        assert!(
            !daemon.hard_kill_agent("a1"),
            "the handle was taken out — a second kill no-ops",
        );
    }

    #[test]
    fn boundary_accessors_reach_the_control_state() {
        use softfig_ipc::growlightd::StopLevel;
        let daemon = test_daemon();
        assert!(!daemon.is_paused());

        daemon.inner.lock().unwrap().control.pause();
        assert!(daemon.is_paused());

        daemon
            .inner
            .lock()
            .unwrap()
            .control
            .request_stop("a1", StopLevel::AfterIteration);
        assert_eq!(
            daemon.take_pending_stop("a1"),
            Some(StopLevel::AfterIteration)
        );
        assert_eq!(daemon.take_pending_stop("a1"), None, "honoured once");

        daemon
            .inner
            .lock()
            .unwrap()
            .control
            .queue_inject("a1", "ping".into());
        assert_eq!(daemon.drain_inject_lane("a1"), vec!["ping".to_string()]);
        assert!(daemon.drain_inject_lane("a1").is_empty());
    }

    /// A fake child that just records that it was killed — enough to prove the
    /// restart was DAEMON-executed (the lock-safety is covered by `SpyChild`).
    #[derive(Debug)]
    struct RecordingChild {
        killed: Arc<AtomicBool>,
    }
    impl AgentChild for RecordingChild {
        fn kill(&self) {
            self.killed.store(true, Ordering::SeqCst);
        }
    }

    /// A spy thrash hook recording the keys it was asked to clear.
    #[derive(Debug, Default)]
    struct SpyThrashClear {
        cleared: Mutex<Vec<String>>,
    }
    impl ThrashClear for SpyThrashClear {
        fn clear_flag(&self, key: &str) -> bool {
            self.cleared.lock().unwrap().push(key.to_string());
            true
        }
    }

    /// Audit-hardening slice 003 regression: a restart lease is an IN-FLIGHT
    /// ACTION lease, so on completion it must be DRAINED (the key freed), never
    /// handed to a queued waiter. We reproduce the exact concurrent interleaving
    /// deterministically — A's restart of "b" is in flight (A holds `restart:b`)
    /// with a second, truly-concurrent restart (C) queued behind it — then drive
    /// A to completion and require the key to be FREE (not stranded under a
    /// phantom holder) AND the published event to be `"released"` (holder `None`),
    /// not the old misleading `"granted"`. The prior test never queued a waiter,
    /// so the buggy `release` (promote-head-waiter) passed it while leaking the
    /// lease under concurrency.
    #[test]
    fn request_restart_drains_its_lease_and_publishes_released_under_a_queued_waiter() {
        let daemon = test_daemon();
        let events = daemon.hub.subscribe();
        let killed = Arc::new(AtomicBool::new(false));
        // The live backend registers the target's real child in the kill registry
        // on spawn; here a fake stands in.
        daemon.kill_handles.lock().unwrap().insert(
            "b".to_string(),
            LiveKill::new(
                "growlight-agent-b-1.scope",
                Box::new(RecordingChild {
                    killed: Arc::clone(&killed),
                }),
            ),
        );

        // Seed the exact mid-flight state a true concurrent race produces: A's
        // restart of "b" is in flight (A holds `restart:b`), and a second restart
        // by C arrived while it was in flight → C is QUEUED and walked away with
        // only a `"queued"` reply (no poll/retry contract, nobody to promote to).
        let key = restart_key("b");
        {
            let mut inner = daemon.inner.lock().unwrap();
            assert_eq!(inner.leases.request(&key, "a"), LeaseDecision::Granted);
            assert_eq!(
                inner.leases.request(&key, "c"),
                LeaseDecision::Queued { position: 1 },
            );
        }

        // A completes its restart: it re-acquires idempotently (A is the holder),
        // the DAEMON kills the target, and the lease must DRAIN — NOT promote C.
        let reply = daemon.request_restart("a", "b");
        assert_eq!(reply.state, "restarted");
        assert!(reply.performed, "a live child was present and killed");
        assert!(
            killed.load(Ordering::SeqCst),
            "the DAEMON killed the target"
        );

        // THE FIX: the key is FREE. The buggy `release` would have promoted C to a
        // phantom holder (C already left), stranding `restart:b` forever.
        assert!(
            !daemon.inner.lock().unwrap().leases.is_held(&key),
            "the restart lease was drained, not handed to the queued waiter",
        );

        // Event-stream assertion: A's completion published `"released"` + holder
        // None (mirroring `release_lease`), NOT the old `"granted"`/holder=A.
        match events
            .try_recv()
            .expect("request_restart published a LeaseChanged")
        {
            Event::LeaseChanged {
                lease,
                holder,
                state,
            } => {
                assert_eq!(lease, key);
                assert_eq!(
                    state, "released",
                    "an action lease drains → released, not granted"
                );
                assert_eq!(
                    holder, None,
                    "drained → no holder (never a promoted phantom)"
                );
            }
            other => panic!("expected a LeaseChanged event, got {other:?}"),
        }

        // Repeatable, not one-shot-per-target: a LATER restart of "b" is ADMITTED
        // ("restarted"), never "queued forever". Re-register a child so the
        // arbitration has a live target to kill.
        let killed_again = Arc::new(AtomicBool::new(false));
        daemon.kill_handles.lock().unwrap().insert(
            "b".to_string(),
            LiveKill::new(
                "growlight-agent-b-2.scope",
                Box::new(RecordingChild {
                    killed: Arc::clone(&killed_again),
                }),
            ),
        );
        let again = daemon.request_restart("d", "b");
        assert_eq!(
            again.state, "restarted",
            "the lease was drained → repeatable"
        );
        assert!(again.performed, "the re-registered child was killed");
        assert!(
            killed_again.load(Ordering::SeqCst),
            "the later restart killed the fresh child"
        );
    }

    #[test]
    fn request_restart_of_self_is_denied() {
        let daemon = test_daemon();
        let reply = daemon.request_restart("a", "a");
        assert_eq!(reply.state, "denied");
        assert!(!reply.performed);
        assert!(reply.reason.unwrap().contains("itself"));
    }

    #[test]
    fn restart_with_no_live_child_still_arbitrates_but_kills_nothing() {
        let daemon = test_daemon();
        // No child registered for "b" (production today): the lease is granted and
        // the restart is "performed" as a no-op kill — the arbitration still ran.
        let reply = daemon.request_restart("a", "b");
        assert_eq!(reply.state, "restarted");
        assert!(!reply.performed, "nothing live to kill");
    }

    #[test]
    fn a_granted_lease_clears_the_thrash_flag_a_queued_one_does_not() {
        let spy = Arc::new(SpyThrashClear::default());
        let daemon = test_daemon().with_thrash_clear(Arc::clone(&spy) as Arc<dyn ThrashClear>);
        let key = "dock.rs §Layout";

        // Grant → the §4d rung-2 hook fires for this target.
        let granted = daemon.request_lease("a", key);
        assert_eq!(granted.state, "granted");
        assert_eq!(granted.holder.as_deref(), Some("a"));
        assert_eq!(*spy.cleared.lock().unwrap(), vec![key.to_string()]);

        // A second agent is queued, NOT granted — so the flag hook does not fire
        // again (only the agent that won the lease resolves the contention).
        let queued = daemon.request_lease("b", key);
        assert_eq!(queued.state, "waiting");
        assert_eq!(queued.position, Some(1));
        assert_eq!(
            queued.holder.as_deref(),
            Some("a"),
            "the holder is reported"
        );
        assert_eq!(
            spy.cleared.lock().unwrap().len(),
            1,
            "a queued request clears nothing new",
        );
    }

    #[test]
    fn apply_resources_merges_validates_and_stores_the_live_caps() {
        use softfig_ipc::growlightd::SetResourcesArgs;
        let daemon = test_daemon();
        // Seeded with the conservative defaults.
        assert_eq!(daemon.build_caps(), BuildCaps::default());

        // A partial update merges onto the live caps + becomes the next-spawn default.
        let merged = daemon
            .apply_resources(&SetResourcesArgs {
                memory_high: Some("6G".into()),
                ..Default::default()
            })
            .expect("a valid update");
        assert_eq!(merged.memory_high.as_deref(), Some("6G"));
        assert_eq!(merged.cargo_build_jobs, Some(2), "untouched knob kept");
        assert_eq!(daemon.build_caps(), merged, "stored as the live default");

        // A nonsense value is rejected AND leaves the live caps unchanged.
        let before = daemon.build_caps();
        assert!(
            daemon
                .apply_resources(&SetResourcesArgs {
                    cpu_weight: Some(0),
                    ..Default::default()
                })
                .is_err()
        );
        assert_eq!(
            daemon.build_caps(),
            before,
            "a rejected update changes nothing"
        );
    }

    #[test]
    fn live_scope_units_reflect_the_running_registry_not_the_roster() {
        let daemon = test_daemon();
        // Nothing running ⇒ nothing live to push (slice 002 — the candidate set is
        // the actually-running scopes, not the configured roster).
        assert!(daemon.live_scope_units().is_empty());

        // A live spawn records its generation-suffixed scope unit; `set_resources`
        // pushes onto exactly these. (The backend does this on spawn; here we drive
        // the shared registry directly, no real `claude`.)
        {
            let mut scopes = daemon.live_scopes.lock().unwrap();
            scopes.insert("builder".into(), "growlight-agent-builder-3.scope".into());
            scopes.insert("reviewer".into(), "growlight-agent-reviewer-4.scope".into());
        }
        let mut units = daemon.live_scope_units();
        units.sort();
        assert_eq!(
            units,
            vec![
                "growlight-agent-builder-3.scope".to_string(),
                "growlight-agent-reviewer-4.scope".to_string(),
            ],
        );
    }

    #[test]
    fn release_through_the_daemon_promotes_the_waiter_then_frees_the_key() {
        let daemon = test_daemon();
        let key = "shared.rs";
        assert_eq!(daemon.request_lease("a", key).state, "granted");
        assert_eq!(daemon.request_lease("b", key).state, "waiting");

        // a releases → b is promoted to holder.
        let rel = daemon.release_lease("a", key);
        assert_eq!(rel.state, "released");
        assert_eq!(rel.holder.as_deref(), Some("b"));

        // A non-holder release is denied and changes nothing.
        let denied = daemon.release_lease("a", key);
        assert_eq!(denied.state, "denied");
        assert_eq!(denied.holder.as_deref(), Some("b"), "b still holds it");

        // b releases the last claim → the key is free again.
        let freed = daemon.release_lease("b", key);
        assert_eq!(freed.state, "released");
        assert_eq!(freed.holder, None);
        assert!(!daemon.inner.lock().unwrap().leases.is_held(key));
    }
}
